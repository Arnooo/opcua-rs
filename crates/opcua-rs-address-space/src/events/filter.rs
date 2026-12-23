//! `EventFilter` validation and evaluation (Part 4 §7.22.3 and §7.7, port of
//! node-opcua-service-filter).
//!
//! [`CompiledEventFilter::compile`] validates a client filter against the event types of an
//! address space, once; the compiled filter is then evaluated on anything implementing
//! [`FilterTarget`] ([`Event`](super::Event), or stored events of a historian) without
//! needing the address space any more.
//!
//! The where clause uses a three-valued logic: an operand that has no value for an event is
//! NULL, comparisons with NULL are NULL, `And` / `Or` / `Not` follow the truth tables of Part
//! 4, and an event is reported only when the first element is TRUE.

use std::borrow::Cow;
use std::cmp::Ordering;

use opcua_rs_types::{
    AttributeId, AttributeOperand, BinaryEncode, ContentFilter, ContentFilterElementResult,
    ContentFilterResult, DecodingOptions, ElementOperand, EventFilter, EventFilterResult, ExtensionObject,
    FilterOperator, LiteralOperand, NodeClass, NodeId, ObjectTypeId, QualifiedName, SimpleAttributeOperand,
    StatusCode, UaStructure, Variant, VariantTypeId,
};

use super::convert::{
    Budget, Compared, LikePattern, as_boolean, bitwise, compare, convert, cost, equals, is_null, like_text,
};
use crate::address_space::AddressSpace;
use crate::range::IndexRange;

/// Something an event filter can be evaluated on.
pub trait FilterTarget {
    /// `true` if the event type is `type_definition` or one of its subtypes.
    fn is_of_type(&self, type_definition: &NodeId) -> bool;

    /// The value of a field (`browse_path` relative to the event, e.g. `["ActiveState",
    /// "Id"]`). An empty path with [`AttributeId::NodeId`] is the ConditionId. `None` when
    /// the event has no such field.
    fn field(&self, browse_path: &[QualifiedName], attribute: AttributeId) -> Option<Cow<'_, Variant>>;
}

/// Bounds applied to client filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventFilterLimits {
    /// Select clauses.
    pub max_select_clauses: usize,
    /// Elements of the where clause.
    pub max_where_elements: usize,
    /// Operands of all the elements.
    pub max_operands: usize,
    /// Elements of a browse path.
    pub max_browse_path: usize,
    /// Encoded size of all the literals (bytes).
    pub max_literal_bytes: usize,
    /// Work units of one evaluation (comparisons, characters matched by `Like`...); when
    /// exhausted the remaining operators resolve to NULL.
    pub max_evaluation_cost: usize,
}

impl Default for EventFilterLimits {
    fn default() -> Self {
        Self {
            max_select_clauses: 1024,
            max_where_elements: 256,
            max_operands: 2048,
            max_browse_path: 16,
            max_literal_bytes: 256 * 1024,
            max_evaluation_cost: 200_000,
        }
    }
}

/// Outcome of [`CompiledEventFilter::compile`].
#[derive(Debug, Clone)]
pub struct FilterCompilation {
    /// The usable filter, or the operation status (`BadEventFilterInvalid`,
    /// `BadTooManyOperations`).
    pub filter: Result<CompiledEventFilter, StatusCode>,
    /// Per clause / element / operand results, to return to the client.
    pub result: EventFilterResult,
}

/// A validated `SimpleAttributeOperand`.
#[derive(Debug, Clone, PartialEq)]
struct Field {
    /// `None`: BaseEventType, the browse path applies to any event.
    type_definition: Option<NodeId>,
    path: Vec<QualifiedName>,
    attribute: AttributeId,
    range: Option<IndexRange>,
}

impl Field {
    fn value<'a>(&self, target: &'a dyn FilterTarget) -> Cow<'a, Variant> {
        if let Some(t) = &self.type_definition
            && !target.is_of_type(t)
        {
            return Cow::Owned(Variant::Empty);
        }
        let Some(v) = target.field(&self.path, self.attribute) else {
            return Cow::Owned(Variant::Empty);
        };
        match &self.range {
            Some(r) => Cow::Owned(r.read(&v).unwrap_or_default()),
            None => v,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Operand {
    Field(Field),
    Literal(Variant),
    Element(usize),
}

#[derive(Debug, Clone, PartialEq)]
enum Operator {
    Basic(FilterOperator),
    OfType(NodeId),
    Cast(VariantTypeId),
    /// `Like` with a literal pattern (`None`: malformed pattern, never matches).
    Like(Option<LikePattern>),
}

#[derive(Debug, Clone, PartialEq)]
struct Element {
    /// Index in the client filter.
    index: usize,
    operator: Operator,
    operands: Vec<Operand>,
}

/// A validated event filter, evaluated without the address space.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledEventFilter {
    /// `None` for an invalid select clause (its field is null).
    select: Vec<Option<Field>>,
    /// Reachable elements, operands before the elements using them; the last one is the
    /// starting element. Empty: every event matches.
    elements: Vec<Element>,
    element_count: usize,
    max_cost: usize,
}

const BASE_EVENT_TYPE: NodeId = ObjectTypeId::BaseEventType.node_id();

impl CompiledEventFilter {
    /// Validates `filter`.
    ///
    /// * Select clauses are checked one by one (`BadTypeDefinitionInvalid`,
    ///   `BadNodeIdUnknown`: no event type declares the path, `BadBrowseNameInvalid`,
    ///   `BadAttributeIdInvalid`, `BadIndexRangeInvalid`). An invalid clause does not
    ///   invalidate the filter, its field is always null; a filter without any valid clause
    ///   is refused with `BadEventFilterInvalid`.
    /// * Any error in the elements of the where clause that can be reached from the first one
    ///   refuses the filter with `BadEventFilterInvalid`; the elements that cannot be
    ///   reached are ignored (Part 4 §7.7.1).
    ///
    /// `options` bounds the decoding of the operands.
    pub fn compile(
        space: &AddressSpace,
        filter: &EventFilter,
        limits: &EventFilterLimits,
        options: &DecodingOptions,
    ) -> FilterCompilation {
        let mut result = EventFilterResult::default();
        let clauses = filter.select_clauses.as_deref().unwrap_or(&[]);
        let elements = filter.where_clause.elements.as_deref().unwrap_or(&[]);
        let operands: usize = elements
            .iter()
            .map(|e| e.filter_operands.as_ref().map_or(0, Vec::len))
            .sum();
        if clauses.len() > limits.max_select_clauses
            || elements.len() > limits.max_where_elements
            || operands > limits.max_operands
        {
            return FilterCompilation {
                filter: Err(StatusCode::BAD_TOO_MANY_OPERATIONS),
                result,
            };
        }
        let mut select = Vec::with_capacity(clauses.len());
        let mut statuses = Vec::with_capacity(clauses.len());
        for c in clauses {
            match compile_field(space, c, limits) {
                Ok(f) => {
                    select.push(Some(f));
                    statuses.push(StatusCode::GOOD);
                }
                Err(s) => {
                    select.push(None);
                    statuses.push(s);
                }
            }
        }
        let select_ok = select.iter().any(Option::is_some);
        result.select_clause_results = Some(statuses);
        let (compiled, where_result) = compile_where(space, &filter.where_clause, limits, options);
        result.where_clause_result = where_result;
        let filter = match compiled {
            Some(compiled) if select_ok => Ok(CompiledEventFilter {
                select,
                elements: compiled,
                element_count: elements.len(),
                max_cost: limits.max_evaluation_cost,
            }),
            _ => Err(StatusCode::BAD_EVENT_FILTER_INVALID),
        };
        FilterCompilation { filter, result }
    }

    /// Number of select clauses (length of [`select`](Self::select)).
    pub fn select_count(&self) -> usize {
        self.select.len()
    }

    /// `true` when the where clause accepts the event.
    pub fn matches(&self, target: &dyn FilterTarget) -> bool {
        if self.elements.is_empty() {
            return true;
        }
        let budget = Budget::new(self.max_cost);
        // results of the elements already evaluated, by index of the client filter
        let mut results: Vec<Variant> = vec![Variant::Empty; self.element_count];
        let mut last = Variant::Empty;
        for e in &self.elements {
            let value = e.evaluate(target, &results, &budget);
            last = match results.get_mut(e.index) {
                Some(slot) => {
                    *slot = value;
                    Variant::Boolean(as_boolean(slot) == Some(true))
                }
                None => Variant::Empty,
            };
        }
        last == Variant::Boolean(true)
    }

    /// The values of the select clauses, in order (null for the fields the event does not
    /// have and for invalid clauses).
    pub fn select(&self, target: &dyn FilterTarget) -> Vec<Variant> {
        self.select
            .iter()
            .map(|f| {
                f.as_ref()
                    .map_or(Variant::Empty, |f| f.value(target).into_owned())
            })
            .collect()
    }
}

impl Element {
    fn evaluate(&self, target: &dyn FilterTarget, results: &[Variant], budget: &Budget) -> Variant {
        let operand = |i: usize| -> Cow<'_, Variant> {
            match self.operands.get(i) {
                Some(Operand::Literal(v)) => Cow::Borrowed(v),
                Some(Operand::Element(e)) => {
                    results.get(*e).map_or(Cow::Owned(Variant::Empty), Cow::Borrowed)
                }
                Some(Operand::Field(f)) => f.value(target),
                None => Cow::Owned(Variant::Empty),
            }
        };
        let boolean = |v: Option<bool>| v.map_or(Variant::Empty, Variant::Boolean);
        let ordered = |a: usize, b: usize, accept: &dyn Fn(Ordering) -> bool| -> Option<bool> {
            match compare(&operand(a), &operand(b), budget) {
                Compared::Null => None,
                Compared::Unordered => Some(false),
                Compared::Ordered(o) => Some(accept(o)),
            }
        };
        let op = match &self.operator {
            Operator::OfType(t) => return Variant::Boolean(target.is_of_type(t)),
            Operator::Cast(t) => {
                let v = operand(0);
                if is_null(&v) || !budget.charge(cost(&v)) {
                    return Variant::Empty;
                }
                return convert(&v, *t, true).unwrap_or_default();
            }
            Operator::Like(pattern) => {
                let Some(text) = like_text(&operand(0)) else {
                    return Variant::Empty;
                };
                return match pattern {
                    Some(p) => boolean(p.matches(text.as_str(), budget)),
                    None => Variant::Boolean(false),
                };
            }
            Operator::Basic(op) => *op,
        };
        match op {
            FilterOperator::Equals => boolean(equals(&operand(0), &operand(1), budget)),
            FilterOperator::IsNull => Variant::Boolean(is_null(&operand(0))),
            FilterOperator::GreaterThan => boolean(ordered(0, 1, &Ordering::is_gt)),
            FilterOperator::LessThan => boolean(ordered(0, 1, &Ordering::is_lt)),
            FilterOperator::GreaterThanOrEqual => boolean(ordered(0, 1, &Ordering::is_ge)),
            FilterOperator::LessThanOrEqual => boolean(ordered(0, 1, &Ordering::is_le)),
            FilterOperator::Like => {
                // the pattern is computed from the event
                let (Some(text), Some(pattern)) = (like_text(&operand(0)), like_text(&operand(1))) else {
                    return Variant::Empty;
                };
                if !budget.charge(pattern.len()) {
                    return Variant::Empty;
                }
                match LikePattern::parse(pattern.as_str()) {
                    Some(p) => boolean(p.matches(text.as_str(), budget)),
                    None => Variant::Boolean(false),
                }
            }
            FilterOperator::Not => boolean(as_boolean(&operand(0)).map(|b| !b)),
            FilterOperator::Between => boolean(and(
                ordered(0, 1, &Ordering::is_ge),
                ordered(0, 2, &Ordering::is_le),
            )),
            FilterOperator::InList => {
                let first = operand(0);
                if is_null(&first) {
                    return Variant::Empty;
                }
                let found =
                    (1..self.operands.len()).any(|i| equals(&first, &operand(i), budget) == Some(true));
                Variant::Boolean(found)
            }
            FilterOperator::And => boolean(and(as_boolean(&operand(0)), as_boolean(&operand(1)))),
            FilterOperator::Or => boolean(or(as_boolean(&operand(0)), as_boolean(&operand(1)))),
            FilterOperator::BitwiseAnd => bitwise(&operand(0), &operand(1), true),
            FilterOperator::BitwiseOr => bitwise(&operand(0), &operand(1), false),
            // refused by `compile`, or handled above
            FilterOperator::Cast
            | FilterOperator::OfType
            | FilterOperator::InView
            | FilterOperator::RelatedTo => Variant::Empty,
        }
    }
}

fn and(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

fn or(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

fn compile_field(
    space: &AddressSpace,
    o: &SimpleAttributeOperand,
    limits: &EventFilterLimits,
) -> Result<Field, StatusCode> {
    let attribute =
        AttributeId::try_from(o.attribute_id).map_err(|_| StatusCode::BAD_ATTRIBUTE_ID_INVALID)?;
    let base = o.type_definition_id.is_null() || o.type_definition_id == BASE_EVENT_TYPE;
    if !base && !space.is_event_type(&o.type_definition_id) {
        return Err(StatusCode::BAD_TYPE_DEFINITION_INVALID);
    }
    let path = o.browse_path.clone().unwrap_or_default();
    if path.len() > limits.max_browse_path || path.iter().any(|n| n.name.is_empty()) {
        return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
    }
    let range = IndexRange::from_option(Some(&o.index_range))?;
    if path.is_empty() {
        // the event itself: only its NodeId (ConditionId) exists
        if attribute != AttributeId::NodeId || range.is_some() {
            return Err(StatusCode::BAD_ATTRIBUTE_ID_INVALID);
        }
    } else {
        let classes = space.event_field_classes(&o.type_definition_id, base, &path);
        if classes.is_empty() {
            return Err(StatusCode::BAD_NODE_ID_UNKNOWN);
        }
        let ok = match attribute {
            AttributeId::Value => classes.contains(&NodeClass::Variable),
            AttributeId::NodeId => range.is_none(),
            _ => false,
        };
        if !ok {
            return Err(StatusCode::BAD_ATTRIBUTE_ID_INVALID);
        }
    }
    Ok(Field {
        type_definition: (!base).then(|| o.type_definition_id.clone()),
        path,
        attribute,
        range,
    })
}

/// Minimum and maximum number of operands (Part 4, FilterOperator tables). `InList` accepts an
/// empty list, like node-opcua: the result is FALSE.
fn operand_count(op: FilterOperator) -> (usize, usize) {
    match op {
        FilterOperator::IsNull | FilterOperator::Not | FilterOperator::InView | FilterOperator::OfType => {
            (1, 1)
        }
        FilterOperator::Between => (3, 3),
        FilterOperator::InList => (1, usize::MAX),
        FilterOperator::RelatedTo => (6, 6),
        _ => (2, 2),
    }
}

/// Compiles the elements reachable from the first one, operands first. `None` on error.
fn compile_where(
    space: &AddressSpace,
    filter: &ContentFilter,
    limits: &EventFilterLimits,
    options: &DecodingOptions,
) -> (Option<Vec<Element>>, ContentFilterResult) {
    let elements = filter.elements.as_deref().unwrap_or(&[]);
    if elements.is_empty() {
        return (Some(Vec::new()), ContentFilterResult::default());
    }
    let mut results = vec![ContentFilterElementResult::default(); elements.len()];
    let mut out: Vec<Element> = Vec::new();
    let mut literal_bytes = 0usize;
    let mut ok = true;

    // iterative depth-first search: 0 = unvisited, 1 = on the current path, 2 = done
    let mut color = vec![0u8; elements.len()];
    let mut compiled: Vec<Option<Element>> = vec![None; elements.len()];
    // (element, next operand to follow)
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    while let Some((index, position)) = stack.pop() {
        if position == 0 {
            if let Some(c) = color.get_mut(index) {
                *c = 1;
            }
            let Some(e) = elements.get(index) else { continue };
            let operands = e.filter_operands.as_deref().unwrap_or(&[]);
            let (element, result) = compile_element(
                space,
                index,
                e.filter_operator,
                operands,
                elements.len(),
                limits,
                options,
                &mut literal_bytes,
            );
            ok &= element.is_some();
            if let Some(slot) = results.get_mut(index) {
                *slot = result;
            }
            if let Some(slot) = compiled.get_mut(index) {
                *slot = element;
            }
        }
        let next = compiled.get(index).and_then(Option::as_ref).and_then(|e| {
            e.operands
                .iter()
                .enumerate()
                .skip(position)
                .find_map(|(i, o)| match o {
                    Operand::Element(t) => Some((i, *t)),
                    _ => None,
                })
        });
        match next {
            Some((i, target)) => {
                stack.push((index, i + 1));
                match color.get(target) {
                    Some(0) => stack.push((target, 0)),
                    Some(1) => {
                        // back edge: a loop
                        ok = false;
                        if let Some(r) = results.get_mut(index) {
                            r.status_code = StatusCode::BAD_FILTER_ELEMENT_INVALID;
                            if let Some(s) = r.operand_status_codes.as_mut().and_then(|s| s.get_mut(i)) {
                                *s = StatusCode::BAD_FILTER_OPERAND_INVALID;
                            }
                        }
                    }
                    _ => {}
                }
            }
            None => {
                if let Some(c) = color.get_mut(index) {
                    *c = 2;
                }
                if let Some(e) = compiled.get_mut(index).and_then(Option::take) {
                    out.push(e);
                }
            }
        }
    }
    let result = ContentFilterResult {
        element_results: Some(results),
        element_diagnostic_infos: None,
    };
    (ok.then_some(out), result)
}

#[allow(clippy::too_many_arguments)]
fn compile_element(
    space: &AddressSpace,
    index: usize,
    operator: FilterOperator,
    operands: &[ExtensionObject],
    element_count: usize,
    limits: &EventFilterLimits,
    options: &DecodingOptions,
    literal_bytes: &mut usize,
) -> (Option<Element>, ContentFilterElementResult) {
    let failed = |status_code, operand_status_codes| {
        (
            None,
            ContentFilterElementResult {
                status_code,
                operand_status_codes,
                operand_diagnostic_infos: None,
            },
        )
    };
    // the operators on views and references need more than the event (Part 4 §7.22.3)
    if matches!(operator, FilterOperator::InView | FilterOperator::RelatedTo) {
        return failed(StatusCode::BAD_FILTER_OPERATOR_UNSUPPORTED, None);
    }
    let (min, max) = operand_count(operator);
    if operands.len() < min || operands.len() > max {
        return failed(StatusCode::BAD_FILTER_OPERAND_COUNT_MISMATCH, None);
    }
    let mut out = Vec::with_capacity(operands.len());
    let mut statuses = Vec::with_capacity(operands.len());
    for o in operands {
        match compile_operand(space, o, element_count, limits, options, literal_bytes) {
            Ok(op) => {
                out.push(op);
                statuses.push(StatusCode::GOOD);
            }
            Err(s) => statuses.push(s),
        }
    }
    if out.len() != operands.len() {
        return failed(StatusCode::BAD_FILTER_OPERAND_INVALID, Some(statuses));
    }
    // literals the operator needs to be known now
    let mut invalid = |i: usize, s: StatusCode| {
        if let Some(slot) = statuses.get_mut(i) {
            *slot = s;
        }
        failed(StatusCode::BAD_FILTER_OPERAND_INVALID, Some(statuses.clone()))
    };
    let compiled = match operator {
        FilterOperator::OfType => match out.first().and_then(literal_node_id) {
            Some(t) if space.is_event_type(&t) => Operator::OfType(t),
            Some(t) if space.contains(&t) => return invalid(0, StatusCode::BAD_TYPE_DEFINITION_INVALID),
            Some(_) => return invalid(0, StatusCode::BAD_NODE_ID_UNKNOWN),
            None => return invalid(0, StatusCode::BAD_FILTER_LITERAL_INVALID),
        },
        FilterOperator::Cast => match out.get(1).and_then(literal_node_id) {
            Some(t) => match space.builtin_type_of(&t) {
                Some(t) => Operator::Cast(t),
                None => return invalid(1, StatusCode::BAD_FILTER_LITERAL_INVALID),
            },
            None => return invalid(1, StatusCode::BAD_FILTER_LITERAL_INVALID),
        },
        FilterOperator::Like => match out.get(1) {
            Some(Operand::Literal(v)) if !is_null(v) => {
                Operator::Like(like_text(v).and_then(|p| LikePattern::parse(p.as_str())))
            }
            _ => Operator::Basic(operator),
        },
        _ => Operator::Basic(operator),
    };
    (
        Some(Element {
            index,
            operator: compiled,
            operands: out,
        }),
        ContentFilterElementResult {
            status_code: StatusCode::GOOD,
            operand_status_codes: Some(statuses),
            operand_diagnostic_infos: None,
        },
    )
}

fn literal_node_id(o: &Operand) -> Option<NodeId> {
    match o {
        Operand::Literal(Variant::NodeId(n)) => Some((**n).clone()),
        Operand::Literal(Variant::ExpandedNodeId(n)) if n.server_index == 0 && n.namespace_uri.is_empty() => {
            Some(n.node_id.clone())
        }
        _ => None,
    }
}

fn compile_operand(
    space: &AddressSpace,
    o: &ExtensionObject,
    element_count: usize,
    limits: &EventFilterLimits,
    options: &DecodingOptions,
    literal_bytes: &mut usize,
) -> Result<Operand, StatusCode> {
    fn decode<T: UaStructure>(o: &ExtensionObject, options: &DecodingOptions) -> Result<T, StatusCode> {
        o.decode_inner(options)
            .map_err(|_| StatusCode::BAD_FILTER_OPERAND_INVALID)
    }
    let id = &o.type_id;
    if *id == LiteralOperand::binary_encoding_id() {
        let l: LiteralOperand = decode(o, options)?;
        *literal_bytes = literal_bytes.saturating_add(l.value.byte_len());
        if *literal_bytes > limits.max_literal_bytes {
            return Err(StatusCode::BAD_ENCODING_LIMITS_EXCEEDED);
        }
        Ok(Operand::Literal(l.value))
    } else if *id == ElementOperand::binary_encoding_id() {
        let e: ElementOperand = decode(o, options)?;
        match usize::try_from(e.index) {
            Ok(i) if i < element_count => Ok(Operand::Element(i)),
            _ => Err(StatusCode::BAD_FILTER_OPERAND_INVALID),
        }
    } else if *id == SimpleAttributeOperand::binary_encoding_id() {
        let s: SimpleAttributeOperand = decode(o, options)?;
        compile_field(space, &s, limits).map(Operand::Field)
    } else if *id == AttributeOperand::binary_encoding_id() {
        // only for queries
        Err(StatusCode::BAD_NOT_SUPPORTED)
    } else {
        Err(StatusCode::BAD_FILTER_OPERAND_INVALID)
    }
}
