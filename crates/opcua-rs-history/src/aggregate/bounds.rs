//! Bounding values (Part 13 §3.1.7 - 3.1.9).

use opcua_rs_types::{DataValue, StatusCode, Variant};

use super::value::{Num, can_slope};
use super::{AggregateOptions, Series, time_of};

/// A bounding value.
#[derive(Debug, Clone)]
pub(crate) struct Bound {
    /// `None` when the status is bad.
    pub value: Option<Variant>,
    /// Status without historian bits (the raw status when `raw`).
    pub status: StatusCode,
    /// A raw value exists at this time.
    pub raw: bool,
}

impl Bound {
    fn no_data() -> Self {
        Self {
            value: None,
            status: StatusCode::BAD_NO_DATA,
            raw: false,
        }
    }

    fn estimated(value: Option<Variant>, uncertain: bool) -> Self {
        Self {
            value,
            status: if uncertain {
                StatusCode::UNCERTAIN_DATA_SUB_NORMAL
            } else {
                StatusCode::GOOD
            },
            raw: false,
        }
    }
}

/// Status class of a raw value under TreatUncertainAsBad.
pub(crate) fn is_bad(status: StatusCode, o: &AggregateOptions) -> bool {
    status.is_bad() || (o.treat_uncertain_as_bad && status.is_uncertain())
}

/// The point at `t` of the line through two points; `None` when the type cannot be sloped.
fn line(p0: &DataValue, p1: &DataValue, t: i64) -> Option<Variant> {
    let (v0, v1) = (p0.value.as_ref()?, p1.value.as_ref()?);
    if !can_slope(v0) || !can_slope(v1) {
        return None;
    }
    let (y0, y1) = (Num::of(v0)?.as_f64(), Num::of(v1)?.as_f64());
    let (t0, t1) = (time_of(p0), time_of(p1));
    #[allow(clippy::cast_precision_loss)]
    let ratio = if t1 == t0 {
        0.0
    } else {
        t.saturating_sub(t0) as f64 / t1.saturating_sub(t0) as f64
    };
    Num::Float(y0 + (y1 - y0) * ratio).into_variant_like(v0)
}

impl Series<'_> {
    /// Last non-bad point before index `end`.
    pub(crate) fn good_before(&self, end: usize, o: &AggregateOptions) -> Option<(usize, &DataValue)> {
        self.points
            .get(..end)?
            .iter()
            .enumerate()
            .rev()
            .find(|(_, p)| !is_bad(p.status(), o))
    }

    fn good_after(&self, start: usize, o: &AggregateOptions) -> Option<(usize, &DataValue)> {
        self.points
            .get(start..)?
            .iter()
            .enumerate()
            .find(|(_, p)| !is_bad(p.status(), o))
            .map(|(i, p)| (start + i, p))
    }

    /// Simple bounding value: from the points next to `t`, even bad ones.
    pub(crate) fn simple_bound(&self, t: i64, o: &AggregateOptions) -> Bound {
        let i = self.index_at(t);
        let next = self.points.get(i);
        if let Some(p) = next.filter(|p| time_of(p) == t) {
            if is_bad(p.status(), o) {
                return Bound {
                    raw: true,
                    ..Bound::no_data()
                };
            }
            return Bound {
                value: p.value.clone(),
                status: p.status(),
                raw: true,
            };
        }
        // no extrapolation beyond the last point
        if self.extent.is_none_or(|(_, last)| t > last) {
            return Bound::no_data();
        }
        let Some(before) = i.checked_sub(1).and_then(|j| self.points.get(j)) else {
            return Bound::no_data();
        };
        if is_bad(before.status(), o) {
            return Bound::no_data();
        }
        let mut uncertain = before.status().is_uncertain();
        if o.stepped {
            return Bound::estimated(before.value.clone(), uncertain);
        }
        let sloped = next
            .filter(|p| !is_bad(p.status(), o))
            .and_then(|p| Some((line(before, p, t)?, p.status())));
        match sloped {
            Some((v, status)) => {
                uncertain |= status.is_uncertain();
                Bound::estimated(Some(v), uncertain)
            }
            None => {
                // the value after is bad (or the type cannot be sloped): hold the value
                let steppable = before.value.as_ref().is_some_and(|v| !can_slope(v));
                Bound::estimated(before.value.clone(), uncertain || !steppable)
            }
        }
    }

    /// Interpolated bounding value: from the nearest non-bad points, extrapolated after the end
    /// of the data.
    pub(crate) fn interpolated_bound(&self, t: i64, o: &AggregateOptions) -> Bound {
        let i = self.index_at(t);
        let at = self.points.get(i).filter(|p| time_of(p) == t);
        if let Some(p) = at.filter(|p| !is_bad(p.status(), o)) {
            return Bound {
                value: p.value.clone(),
                status: p.status(),
                raw: true,
            };
        }
        let Some((ib, before)) = self.good_before(i, o) else {
            return Bound::no_data();
        };
        let after = self.good_after(i, o);
        let beyond = self.extent.is_none_or(|(_, last)| t > last);
        // bad points between `before` and `t`, or at `t`
        let skipped = ib + 1 < i || at.is_some();
        let steppable = before.value.as_ref().is_some_and(|v| !can_slope(v));
        if beyond || (after.is_none() && !o.stepped && !steppable) {
            // extrapolation: always uncertain
            let v = if o.use_sloped_extrapolation {
                self.good_before(ib, o).and_then(|(_, p)| line(p, before, t))
            } else {
                None
            };
            return Bound::estimated(v.or_else(|| before.value.clone()), true);
        }
        let uncertain = skipped || before.status().is_uncertain();
        match after {
            Some((ia, p)) if !o.stepped => match line(before, p, t) {
                Some(v) => Bound::estimated(Some(v), uncertain || ib + 1 < ia || p.status().is_uncertain()),
                None => Bound::estimated(before.value.clone(), uncertain),
            },
            _ => Bound::estimated(before.value.clone(), uncertain),
        }
    }
}
