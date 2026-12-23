//! Events, propagation, receivers and event filters.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_address_space::*;
use opcua_rs_types::*;
use proptest::prelude::*;

const SERVER: NodeId = ObjectId::Server.node_id();

struct Fixture {
    space: AddressSpace,
    area: NodeId,
    pump: NodeId,
    speed: NodeId,
    pump_event: NodeId,
}

fn fixture() -> Fixture {
    let mut space = AddressSpace::new_standard().unwrap();
    let ns = space.register_namespace("urn:events");
    let mut n = space.namespace(ns);
    let object = |n: &mut NamespaceBuilder<'_>, name: &str| {
        n.add_object(ObjectOptions {
            browse_name: name.into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })
        .unwrap()
    };
    let area = object(&mut n, "Area");
    let pump = object(&mut n, "Pump");
    let speed = n
        .add_variable(VariableOptions {
            browse_name: "Speed".into(),
            component_of: Some(pump.clone()),
            data_type: DataTypeId::Double.into(),
            value: VariableValue::Static(DataValue::new(1.0)),
            ..Default::default()
        })
        .unwrap();
    space.add_notifier(&area, &pump).unwrap();
    space.add_event_source(&pump, &speed).unwrap();
    let pump_event = space
        .add_event_type(
            ns,
            "PumpEventType",
            &ObjectTypeId::BaseEventType.into(),
            &[
                ("PumpId", DataTypeId::UInt32.into()),
                ("Phases", DataTypeId::Double.into()),
            ],
        )
        .unwrap();
    Fixture {
        space,
        area,
        pump,
        speed,
        pump_event,
    }
}

fn next(r: &EventReceiver) -> std::sync::Arc<Event> {
    match r.try_recv() {
        Some(EventDelivery::Event(e)) => e,
        other => panic!("no event: {other:?}"),
    }
}

// ---------------------------------------------------------------- raising

#[test]
fn defaults_and_propagation() {
    let f = fixture();
    let rx = f.space.subscribe_events(10);
    let e = f
        .space
        .raise_event(
            &f.speed,
            &f.pump_event,
            EventFields::new()
                .message("too fast")
                .severity(700)
                .set("1:PumpId", 7u32),
        )
        .unwrap();
    assert_eq!(next(&rx), e);
    assert_eq!(e.event_id().len(), 16);
    assert_eq!(e.event_type(), &f.pump_event);
    assert_eq!(e.source_node(), &f.speed);
    assert_eq!(e.get("SourceNode"), Some(&Variant::from(f.speed.clone())));
    assert_eq!(e.get("SourceName"), Some(&Variant::from("Speed")));
    assert_eq!(e.severity(), 700);
    assert_eq!(e.message().text, "too fast");
    assert_eq!(e.get("1:PumpId"), Some(&Variant::UInt32(7)));
    assert_eq!(e.get("Time"), e.get("ReceiveTime"));
    for node in [&f.speed, &f.pump, &f.area, &SERVER] {
        assert!(e.is_notified_by(node), "{node}");
    }
    // not notified upwards by its own source
    let e = f
        .space
        .raise_event(&f.area, &ObjectTypeId::BaseEventType.into(), EventFields::new())
        .unwrap();
    assert!(!e.is_notified_by(&f.pump) && e.is_notified_by(&SERVER));
    assert_eq!(e.severity(), 1);
    assert_eq!(f.space.accepts_event_subscriptions(&f.pump), Some(true));
    assert_eq!(f.space.accepts_event_subscriptions(&f.speed), None);
    assert_eq!(
        f.space
            .accepts_event_subscriptions(&ObjectId::ObjectsFolder.into()),
        Some(false)
    );
}

#[test]
fn invalid_events_are_refused() {
    let f = fixture();
    let raise = |source: &NodeId, ty: NodeId| f.space.raise_event(source, &ty, EventFields::new());
    assert!(matches!(
        raise(&NodeId::numeric(1, 9999), f.pump_event.clone()),
        Err(AddressSpaceError::NodeNotFound(_))
    ));
    assert!(matches!(
        raise(&f.pump, ObjectTypeId::FolderType.into()),
        Err(AddressSpaceError::InvalidArgument(_))
    ));
    assert_eq!(f.space.last_event_sequence(), 0);
}

#[test]
fn notifier_cycles_terminate() {
    let mut f = fixture();
    f.space.add_notifier(&f.pump, &f.area).unwrap();
    assert_eq!(f.space.notifiers_of(&f.speed).len(), 4);
}

#[test]
fn receivers_are_bounded_and_independent() {
    let f = fixture();
    let small = f.space.subscribe_events(3);
    let large = f.space.subscribe_events(100);
    for i in 0..10u32 {
        f.space
            .raise_event(&f.pump, &f.pump_event, EventFields::new().set("1:PumpId", i))
            .unwrap();
    }
    assert_eq!(small.dropped(), 7);
    let ids: Vec<_> = (0..3)
        .map(|_| next(&small).get("1:PumpId").cloned().unwrap())
        .collect();
    assert_eq!(ids, [7u32, 8, 9].map(Variant::UInt32));
    assert_eq!(large.drain(100).len(), 10);
    assert_eq!(large.dropped(), 0);
}

#[tokio::test]
async fn emitter_works_under_the_read_lock() {
    let f = fixture();
    let space = std::sync::Arc::new(parking_lot::RwLock::new(f.space));
    let rx = space.read().subscribe_events(10);
    let writer = space.clone();
    let task = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        writer
            .read()
            .raise_event(&f.pump, &f.pump_event, EventFields::new())
            .unwrap();
    });
    // held during the emission
    let received = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .unwrap();
    assert!(matches!(received, EventDelivery::Event(_)));
    task.join().unwrap();
}

// ---------------------------------------------------------------- filters

fn select(path: &str) -> SimpleAttributeOperand {
    SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::BaseEventType.into(),
        browse_path: (!path.is_empty()).then(|| parse_field_path(path)),
        attribute_id: AttributeId::Value.as_u32(),
        index_range: UaString::null(),
    }
}

fn field(path: &str) -> ExtensionObject {
    ExtensionObject::from_value(select(path))
}

fn lit(v: impl Into<Variant>) -> ExtensionObject {
    ExtensionObject::from_value(LiteralOperand { value: v.into() })
}

fn elem(index: u32) -> ExtensionObject {
    ExtensionObject::from_value(ElementOperand { index })
}

fn element(op: FilterOperator, operands: Vec<ExtensionObject>) -> ContentFilterElement {
    ContentFilterElement {
        filter_operator: op,
        filter_operands: Some(operands),
    }
}

fn filter(elements: Vec<ContentFilterElement>) -> EventFilter {
    EventFilter {
        select_clauses: Some(vec![select("EventId")]),
        where_clause: ContentFilter {
            elements: Some(elements),
        },
    }
}

fn compile(space: &AddressSpace, f: &EventFilter) -> FilterCompilation {
    CompiledEventFilter::compile(
        space,
        f,
        &EventFilterLimits::default(),
        &DecodingOptions::default(),
    )
}

/// Evaluates a where clause on a PumpEventType event.
fn check(elements: Vec<ContentFilterElement>) -> bool {
    let f = fixture();
    let e = f
        .space
        .raise_event(
            &f.pump,
            &f.pump_event,
            EventFields::new()
                .message("pump 7 stopped")
                .severity(500)
                .set("1:PumpId", 7u32)
                .set("1:Phases", vec![1.0, 2.0, 3.0]),
        )
        .unwrap();
    let c = compile(&f.space, &filter(elements));
    let c = c.filter.unwrap_or_else(|s| panic!("{s}: {:?}", c.result));
    c.matches(&*e)
}

#[test]
fn select_clauses() {
    let f = fixture();
    let bad_type = SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::FolderType.into(),
        ..select("Message")
    };
    let of_pump = SimpleAttributeOperand {
        type_definition_id: f.pump_event.clone(),
        ..select("Severity")
    };
    let of_audit = SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::AuditEventType.into(),
        ..select("Severity")
    };
    let condition_id = SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::ConditionType.into(),
        attribute_id: AttributeId::NodeId.as_u32(),
        ..select("")
    };
    let range = |r: &str| SimpleAttributeOperand {
        index_range: r.into(),
        ..select("1:Phases")
    };
    let attribute = |attribute_id| SimpleAttributeOperand {
        attribute_id,
        ..select("Message")
    };
    let clauses = vec![
        (select("Message"), StatusCode::GOOD),
        (select("NoSuchField"), StatusCode::BAD_NODE_ID_UNKNOWN),
        (bad_type, StatusCode::BAD_TYPE_DEFINITION_INVALID),
        (of_pump, StatusCode::GOOD),
        (of_audit, StatusCode::GOOD),
        (condition_id, StatusCode::GOOD),
        (range("0:1"), StatusCode::GOOD),
        (range("9"), StatusCode::GOOD),
        (range("3:1"), StatusCode::BAD_INDEX_RANGE_INVALID),
        (attribute(999), StatusCode::BAD_ATTRIBUTE_ID_INVALID),
        (
            attribute(AttributeId::DisplayName.as_u32()),
            StatusCode::BAD_ATTRIBUTE_ID_INVALID,
        ),
        (select(""), StatusCode::BAD_ATTRIBUTE_ID_INVALID),
        (select("Message."), StatusCode::BAD_BROWSE_NAME_INVALID),
        (select("EnabledState.Id"), StatusCode::GOOD),
        (select("ShelvingState.CurrentState.Id"), StatusCode::GOOD),
    ];
    let (operands, expected): (Vec<_>, Vec<_>) = clauses.into_iter().unzip();
    let c = compile(
        &f.space,
        &EventFilter {
            select_clauses: Some(operands),
            where_clause: ContentFilter::default(),
        },
    );
    assert_eq!(c.result.select_clause_results, Some(expected));
    let c = c.filter.unwrap();
    let e = f
        .space
        .raise_event(
            &f.pump,
            &f.pump_event,
            EventFields::new()
                .message("m")
                .severity(3)
                .set("1:Phases", vec![1.0, 2.0, 3.0]),
        )
        .unwrap();
    let values = c.select(&*e);
    assert_eq!(values.len(), c.select_count());
    assert_eq!(values[0], Variant::from(LocalizedText::text("m")));
    assert_eq!(values[3], Variant::UInt16(3));
    assert_eq!(values[4], Variant::Empty, "not an audit event");
    assert_eq!(values[6], Variant::from(vec![1.0, 2.0]));
    for i in [1, 2, 5, 7, 8, 9, 10, 11, 12, 13, 14] {
        assert_eq!(values[i], Variant::Empty, "clause {i}");
    }
}

#[test]
fn filters_without_valid_clause_are_refused() {
    let f = fixture();
    for clauses in [None, Some(vec![]), Some(vec![select("Nope")])] {
        let c = compile(
            &f.space,
            &EventFilter {
                select_clauses: clauses,
                where_clause: ContentFilter::default(),
            },
        );
        assert_eq!(c.filter, Err(StatusCode::BAD_EVENT_FILTER_INVALID));
    }
}

#[test]
fn field_index_follows_new_types() {
    let mut f = fixture();
    let filter = EventFilter {
        select_clauses: Some(vec![select("1:Late"), select("Message")]),
        where_clause: ContentFilter::default(),
    };
    let first = |s: &AddressSpace| compile(s, &filter).result.select_clause_results.unwrap()[0];
    assert_eq!(first(&f.space), StatusCode::BAD_NODE_ID_UNKNOWN);
    f.space
        .add_event_type(
            1,
            "LateType",
            &f.pump_event,
            &[("Late", DataTypeId::String.into())],
        )
        .unwrap();
    assert_eq!(first(&f.space), StatusCode::GOOD);
}

#[test]
fn comparison_operators() {
    use FilterOperator as O;
    let severity = || field("Severity");
    // implicit conversions UInt16 / Int32 / Double / String
    assert!(check(vec![element(O::Equals, vec![severity(), lit(500i32)])]));
    assert!(check(vec![element(O::Equals, vec![severity(), lit("500")])]));
    assert!(!check(vec![element(
        O::Equals,
        vec![severity(), lit(DateTime::now())]
    )]));
    assert!(check(vec![element(O::GreaterThan, vec![severity(), lit(499.5)])]));
    assert!(!check(vec![element(
        O::GreaterThan,
        vec![severity(), lit(500u16)]
    )]));
    assert!(check(vec![element(
        O::GreaterThanOrEqual,
        vec![severity(), lit(500u16)]
    )]));
    assert!(check(vec![element(O::LessThan, vec![severity(), lit(501u16)])]));
    assert!(check(vec![element(
        O::LessThanOrEqual,
        vec![severity(), lit(500u16)]
    )]));
    assert!(check(vec![element(
        O::Between,
        vec![severity(), lit(1i32), lit(500i32)]
    )]));
    assert!(!check(vec![element(
        O::Between,
        vec![severity(), lit(1i32), lit(499i32)]
    )]));
    assert!(check(vec![element(
        O::InList,
        vec![severity(), lit(1i32), lit(500i32)]
    )]));
    assert!(!check(vec![element(O::InList, vec![severity()])]));
    assert!(check(vec![element(
        O::Like,
        vec![field("Message"), lit("pump [0-9]%")]
    )]));
    assert!(!check(vec![element(
        O::Like,
        vec![field("Message"), lit("pump")]
    )]));
    assert!(!check(vec![element(
        O::Like,
        vec![field("Message"), lit("pump [")]
    )]));
    assert!(check(vec![element(
        O::Like,
        vec![field("Message"), field("Message")]
    )]));
}

#[test]
fn null_semantics() {
    use FilterOperator as O;
    // AckedState.Id is null for a pump event
    let null = || field("AckedState.Id");
    let compare = |op| element(op, vec![null(), lit(true)]);
    assert!(check(vec![element(O::IsNull, vec![null()])]));
    assert!(!check(vec![element(O::IsNull, vec![field("Severity")])]));
    assert!(!check(vec![compare(O::Equals)]));
    // NOT(NULL) is NULL
    assert!(!check(vec![element(O::Not, vec![elem(1)]), compare(O::Equals)]));
    assert!(check(vec![element(O::Not, vec![lit(false)])]));
    // OR(NULL, TRUE) is TRUE, AND(NULL, TRUE) is NULL, NOT(AND(NULL, FALSE)) is TRUE
    assert!(check(vec![
        element(O::Or, vec![elem(1), lit(true)]),
        compare(O::Equals)
    ]));
    assert!(!check(vec![
        element(O::And, vec![elem(1), lit(true)]),
        compare(O::Equals)
    ]));
    assert!(check(vec![
        element(O::Not, vec![elem(1)]),
        element(O::And, vec![elem(2), lit(false)]),
        compare(O::Equals),
    ]));
}

#[test]
fn of_type_cast_and_bitwise() {
    use FilterOperator as O;
    let of_type = |t: NodeId| check(vec![element(O::OfType, vec![lit(t)])]);
    assert!(of_type(ObjectTypeId::BaseEventType.into()));
    assert!(!of_type(ObjectTypeId::ConditionType.into()));
    // Cast(Severity, String) Like "5%"
    assert!(check(vec![
        element(O::Like, vec![elem(1), lit("5%")]),
        element(
            O::Cast,
            vec![field("Severity"), lit(NodeId::from(DataTypeId::String))]
        ),
    ]));
    // (PumpId & 4) == 4
    assert!(check(vec![
        element(O::Equals, vec![elem(1), lit(4u32)]),
        element(O::BitwiseAnd, vec![field("1:PumpId"), lit(4u32)]),
    ]));
    assert!(check(vec![
        element(O::Equals, vec![elem(1), lit(15u32)]),
        element(O::BitwiseOr, vec![field("1:PumpId"), lit(8u32)]),
    ]));
}

#[test]
fn where_clause_errors() {
    use FilterOperator as O;
    let f = fixture();
    let run = |elements: Vec<ContentFilterElement>| {
        let c = compile(&f.space, &filter(elements));
        assert_eq!(c.filter, Err(StatusCode::BAD_EVENT_FILTER_INVALID));
        c.result.where_clause_result.element_results.unwrap()
    };
    let status = |op, operands| run(vec![element(op, operands)])[0].status_code;
    assert_eq!(
        status(O::Equals, vec![lit(1i32)]),
        StatusCode::BAD_FILTER_OPERAND_COUNT_MISMATCH
    );
    assert_eq!(
        status(O::Not, vec![lit(true), lit(true)]),
        StatusCode::BAD_FILTER_OPERAND_COUNT_MISMATCH
    );
    assert_eq!(
        status(O::InView, vec![lit(1i32)]),
        StatusCode::BAD_FILTER_OPERATOR_UNSUPPORTED
    );
    assert_eq!(
        status(O::RelatedTo, vec![]),
        StatusCode::BAD_FILTER_OPERATOR_UNSUPPORTED
    );
    let r = run(vec![element(O::And, vec![elem(9), field("Nope")])]);
    assert_eq!(r[0].status_code, StatusCode::BAD_FILTER_OPERAND_INVALID);
    assert_eq!(
        r[0].operand_status_codes,
        Some(vec![
            StatusCode::BAD_FILTER_OPERAND_INVALID,
            StatusCode::BAD_NODE_ID_UNKNOWN
        ])
    );
    let attribute = ExtensionObject::from_value(AttributeOperand::default());
    let r = run(vec![element(O::IsNull, vec![attribute])]);
    assert_eq!(
        r[0].operand_status_codes,
        Some(vec![StatusCode::BAD_NOT_SUPPORTED])
    );
    for t in [ObjectTypeId::FolderType.node_id(), NodeId::numeric(1, 424_242)] {
        assert_eq!(
            status(O::OfType, vec![lit(t)]),
            StatusCode::BAD_FILTER_OPERAND_INVALID
        );
    }
    // loops: on itself, and through another element
    let r = run(vec![element(O::Not, vec![elem(0)])]);
    assert_eq!(r[0].status_code, StatusCode::BAD_FILTER_ELEMENT_INVALID);
    let r = run(vec![
        element(O::Not, vec![elem(1)]),
        element(O::Or, vec![lit(true), elem(0)]),
    ]);
    assert_eq!(r[0].status_code, StatusCode::GOOD);
    assert_eq!(r[1].status_code, StatusCode::BAD_FILTER_ELEMENT_INVALID);
    // elements that are not reachable from the first one are ignored
    assert!(check(vec![
        element(O::Equals, vec![lit(1i32), lit(1i32)]),
        element(O::Not, vec![])
    ]));
}

#[test]
fn limits() {
    let f = fixture();
    let limits = EventFilterLimits {
        max_select_clauses: 2,
        max_where_elements: 2,
        max_operands: 3,
        max_browse_path: 2,
        max_literal_bytes: 100,
        max_evaluation_cost: 50,
    };
    let compile =
        |f0: &EventFilter| CompiledEventFilter::compile(&f.space, f0, &limits, &DecodingOptions::default());
    let not = || element(FilterOperator::Not, vec![lit(false)]);
    let too_many = Err(StatusCode::BAD_TOO_MANY_OPERATIONS);
    assert_eq!(compile(&filter(vec![not(), not(), not()])).filter, too_many);
    let in_list = element(FilterOperator::InList, vec![lit(1i32); 4]);
    assert_eq!(compile(&filter(vec![in_list])).filter, too_many);
    let clauses = EventFilter {
        select_clauses: Some(vec![select("Message"); 3]),
        ..Default::default()
    };
    assert_eq!(compile(&clauses).filter, too_many);
    let long = element(FilterOperator::IsNull, vec![lit("x".repeat(200).as_str())]);
    let c = compile(&filter(vec![long]));
    assert_eq!(c.filter, Err(StatusCode::BAD_EVENT_FILTER_INVALID));
    // evaluation budget: the operator resolves to NULL
    let like = element(FilterOperator::Like, vec![field("Message"), lit("%z")]);
    let c = compile(&filter(vec![element(FilterOperator::Not, vec![elem(1)]), like]))
        .filter
        .unwrap();
    let raise = |m: &str| {
        f.space
            .raise_event(&f.pump, &f.pump_event, EventFields::new().message(m))
            .unwrap()
    };
    assert!(c.matches(&*raise("short")));
    assert!(!c.matches(&*raise(&"y".repeat(500))));
}

/// A chain where each element uses the next one twice is linear, not exponential.
#[test]
fn shared_elements_are_evaluated_once() {
    let mut elements: Vec<_> = (1..200u32)
        .map(|i| element(FilterOperator::And, vec![elem(i), elem(i)]))
        .collect();
    elements.push(element(FilterOperator::Not, vec![lit(false)]));
    assert!(check(elements));
}

// ---------------------------------------------------------------- properties

fn any_literal() -> impl Strategy<Value = Variant> {
    prop_oneof![
        Just(Variant::Empty),
        any::<bool>().prop_map(Variant::from),
        any::<i32>().prop_map(Variant::from),
        any::<u16>().prop_map(Variant::from),
        any::<u64>().prop_map(Variant::from),
        any::<f64>().prop_map(Variant::from),
        ".{0,12}".prop_map(Variant::from),
        ".{0,6}".prop_map(|s| Variant::from(LocalizedText::text(s))),
        (0u32..3000).prop_map(|i| Variant::from(NodeId::from(i))),
        proptest::collection::vec(any::<f64>(), 0..4).prop_map(Variant::from),
        any::<i64>().prop_map(|t| Variant::from(DateTime::from_ticks(t))),
    ]
}

fn any_operand() -> impl Strategy<Value = ExtensionObject> {
    prop_oneof![
        3 => any_literal().prop_map(lit),
        3 => (0u32..12).prop_map(elem),
        3 => prop_oneof![Just("Severity"), Just("Message"), Just("Time"), Just("1:PumpId"), Just("AckedState.Id"), Just("Nope")].prop_map(field),
        1 => Just(ExtensionObject::null()),
        1 => proptest::collection::vec(any::<u8>(), 0..20).prop_map(|b| ExtensionObject::from_binary(<ElementOperand as UaStructure>::binary_encoding_id(), b)),
    ]
}

fn any_element() -> impl Strategy<Value = ContentFilterElement> {
    (0i32..18, proptest::collection::vec(any_operand(), 0..4))
        .prop_map(|(op, operands)| element(FilterOperator::try_from(op).unwrap(), operands))
}

fn shared() -> &'static (Fixture, std::sync::Arc<Event>) {
    static S: std::sync::OnceLock<(Fixture, std::sync::Arc<Event>)> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        let f = fixture();
        let e = f
            .space
            .raise_event(
                &f.pump,
                &f.pump_event,
                EventFields::new()
                    .message("pump 7")
                    .severity(500)
                    .set("1:PumpId", 7u32),
            )
            .unwrap();
        (f, e)
    })
}

/// Runs a well-formed where clause on the shared event.
fn eval(elements: Vec<ContentFilterElement>) -> bool {
    let (f, e) = shared();
    compile(&f.space, &filter(elements)).filter.unwrap().matches(&**e)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever the filter: no panic, consistent results, terminates.
    #[test]
    fn arbitrary_filters(elements in proptest::collection::vec(any_element(), 0..12)) {
        let (f, e) = shared();
        let n = elements.len();
        let c = compile(&f.space, &filter(elements));
        let results = c.result.where_clause_result.element_results.unwrap_or_default();
        prop_assert_eq!(results.len(), n);
        let bad = results.iter().any(|r| r.status_code.is_bad());
        prop_assert_eq!(c.filter.is_err(), bad);
        if let Ok(c) = c.filter {
            let first = c.matches(&**e);
            prop_assert_eq!(first, c.matches(&**e));
            prop_assert_eq!(c.select(&**e).len(), 1);
        }
    }

    /// De Morgan holds in three-valued logic; NOT(NOT(x)) = x.
    #[test]
    fn three_valued_logic(a in proptest::option::of(any::<bool>()), b in proptest::option::of(any::<bool>())) {
        use FilterOperator as O;
        let not_and = eval(vec![
            element(O::Not, vec![elem(1)]),
            element(O::And, vec![lit(a), lit(b)]),
        ]);
        let or_nots = eval(vec![
            element(O::Or, vec![elem(1), elem(2)]),
            element(O::Not, vec![lit(a)]),
            element(O::Not, vec![lit(b)]),
        ]);
        prop_assert_eq!(not_and, or_nots);
        let twice = eval(vec![element(O::Not, vec![elem(1)]), element(O::Not, vec![lit(a)])]);
        prop_assert_eq!(twice, a == Some(true));
    }

    /// The comparisons agree with the numbers whatever the integer types.
    #[test]
    fn integer_comparisons(a in any::<i32>(), b in any::<i16>()) {
        use FilterOperator as O;
        let run = |op| eval(vec![element(op, vec![lit(a), lit(b)])]);
        prop_assert_eq!(run(O::Equals), a == i32::from(b));
        prop_assert_eq!(run(O::LessThan), a < i32::from(b));
        prop_assert_eq!(run(O::GreaterThanOrEqual), a >= i32::from(b));
        let between = eval(vec![element(O::Between, vec![lit(b), lit(a), lit(i32::MAX)])]);
        prop_assert_eq!(between, i32::from(b) >= a);
    }

    /// `prefix%` and `%suffix` match like starts_with / ends_with.
    #[test]
    fn like_prefix_suffix(text in "[a-c]{0,8}", part in "[a-c]{0,3}") {
        use FilterOperator as O;
        let run = |p: String| eval(vec![element(O::Like, vec![lit(text.as_str()), lit(p)])]);
        prop_assert_eq!(run(format!("{part}%")), text.starts_with(&part));
        prop_assert_eq!(run(format!("%{part}")), text.ends_with(&part));
        prop_assert_eq!(run(format!("%{part}%")), text.contains(&part));
    }
}
