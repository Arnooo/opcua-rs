//! Conditions and alarms: builders, transitions, methods, refresh.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use opcua_rs_address_space::*;
use opcua_rs_types::*;
use parking_lot::RwLock;

struct Plant {
    space: AddressSpace,
    tank: NodeId,
    level: NodeId,
    rx: EventReceiver,
}

fn variable(space: &mut AddressSpace, parent: &NodeId, name: &str, value: impl Into<Variant>) -> NodeId {
    let value = value.into();
    space
        .namespace(1)
        .add_variable(VariableOptions {
            browse_name: name.into(),
            component_of: Some(parent.clone()),
            data_type: value.type_id().data_type_id(),
            value: VariableValue::Static(DataValue::new(value)),
            access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
            ..Default::default()
        })
        .unwrap()
}

fn plant() -> Plant {
    let mut space = AddressSpace::new_standard().unwrap();
    let ns = space.register_namespace("urn:alarms");
    let tank = space
        .namespace(ns)
        .add_object(ObjectOptions {
            browse_name: "Tank".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })
        .unwrap();
    let level = variable(&mut space, &tank, "Level", 50.0);
    space.add_event_source(&tank, &level).unwrap();
    let rx = space.subscribe_events(100);
    Plant {
        space,
        tank,
        level,
        rx,
    }
}

fn condition(p: &Plant) -> ConditionOptions {
    ConditionOptions {
        browse_name: QualifiedName::new(1, "LevelAlarm"),
        condition_source: p.level.clone(),
        component_of: Some(p.tank.clone()),
        confirmable: true,
        shelvable: true,
        suppressible: true,
        ..Default::default()
    }
}

fn limits(p: &Plant) -> LimitAlarmOptions {
    LimitAlarmOptions {
        condition: condition(p),
        input_node: p.level.clone(),
        high_high_limit: Some(90.0),
        high_limit: Some(80.0),
        low_limit: Some(20.0),
        low_low_limit: Some(10.0),
        severities: LimitSeverities {
            high_high: Some(900),
            low_low: Some(900),
            ..Default::default()
        },
        ..Default::default()
    }
}

impl Plant {
    fn set(&mut self, node: &NodeId, v: impl Into<Variant>) {
        assert!(self.space.set_value(node, DataValue::new(v)).is_good());
    }

    fn level(&mut self, v: f64) {
        let node = self.level.clone();
        self.set(&node, v);
    }

    fn events(&self) -> Vec<Arc<Event>> {
        self.rx
            .drain(1000)
            .into_iter()
            .map(|d| match d {
                EventDelivery::Event(e) => e,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn one(&self) -> Arc<Event> {
        let mut e = self.events();
        assert_eq!(e.len(), 1, "{e:#?}");
        e.remove(0)
    }
}

fn boolean(e: &Event, path: &str) -> bool {
    match e.get(path) {
        Some(Variant::Boolean(b)) => *b,
        other => panic!("{path}: {other:?}"),
    }
}

fn text(e: &Event, path: &str) -> String {
    match e.get(path) {
        Some(Variant::LocalizedText(t)) => t.text.as_str().to_owned(),
        other => panic!("{path}: {other:?}"),
    }
}

fn comment(s: &str) -> LocalizedText {
    LocalizedText::new("en", s)
}

#[test]
fn exclusive_limit_lifecycle() {
    let mut p = plant();
    let o = limits(&p);
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    assert!(p.events().is_empty(), "normal: no event");
    let st = p.space.condition_state(&id).unwrap();
    assert!(st.enabled && !st.retain);
    assert_eq!(
        (st.active, st.acked, st.confirmed),
        (Some(false), Some(true), Some(true))
    );

    p.level(85.0);
    let high = p.one();
    assert_eq!(
        high.event_type(),
        &ObjectTypeId::ExclusiveLevelAlarmType.node_id()
    );
    assert_eq!(high.condition_id(), Some(&id));
    assert_eq!(high.source_node(), &p.level);
    assert!(high.is_notified_by(&p.tank));
    assert!(boolean(&high, "ActiveState.Id") && !boolean(&high, "AckedState.Id") && boolean(&high, "Retain"));
    assert_eq!(text(&high, "ActiveState"), "Active");
    assert_eq!(text(&high, "LimitState.CurrentState"), "High");
    assert_eq!(
        high.get("LimitState.CurrentState.Id"),
        Some(&Variant::from(
            ObjectId::ExclusiveLimitStateMachineType_High.node_id()
        ))
    );
    assert_eq!(high.severity(), 500);
    assert_eq!(high.get("ConditionName"), Some(&Variant::from("LevelAlarm")));
    assert_eq!(high.get("InputNode"), Some(&Variant::from(p.level.clone())));
    assert_eq!(high.get("HighLimit"), Some(&Variant::Double(80.0)));

    // same state: nothing; escalation: new occurrence
    p.level(86.0);
    assert!(p.events().is_empty());
    p.level(95.0);
    let hh = p.one();
    assert_eq!(text(&hh, "LimitState.CurrentState"), "HighHigh");
    assert_eq!(hh.severity(), 900);
    assert_eq!(hh.get("LastSeverity"), Some(&Variant::UInt16(500)));

    // the event of the previous state can no longer be acknowledged
    let c = comment("seen");
    assert_eq!(
        p.space.acknowledge_condition(&id, high.event_id(), &c, None),
        Err(StatusCode::BAD_EVENT_ID_UNKNOWN)
    );
    assert_eq!(
        p.space.confirm_condition(&id, hh.event_id(), &c, None),
        Err(StatusCode::BAD_CONDITION_BRANCH_ALREADY_CONFIRMED)
    );
    p.space
        .acknowledge_condition(&id, hh.event_id(), &c, Some("bob"))
        .unwrap();
    let acked = p.one();
    assert!(boolean(&acked, "AckedState.Id") && !boolean(&acked, "ConfirmedState.Id"));
    assert_eq!(text(&acked, "Comment"), "seen");
    assert_eq!(acked.get("ClientUserId"), Some(&Variant::from("bob")));
    assert_eq!(
        p.space.acknowledge_condition(&id, hh.event_id(), &c, None),
        Err(StatusCode::BAD_CONDITION_BRANCH_ALREADY_ACKED)
    );

    // de-escalation keeps the acknowledgement
    p.level(85.0);
    assert!(boolean(&p.one(), "AckedState.Id"));

    p.level(50.0);
    let normal = p.one();
    assert!(!boolean(&normal, "ActiveState.Id") && boolean(&normal, "Retain"));
    assert_eq!(
        normal.get("LimitState.CurrentState.Id"),
        Some(&Variant::from(NodeId::NULL))
    );
    p.space
        .confirm_condition(&id, acked.event_id(), &LocalizedText::null(), None)
        .unwrap();
    let confirmed = p.one();
    assert!(boolean(&confirmed, "ConfirmedState.Id") && !boolean(&confirmed, "Retain"));
    assert_eq!(text(&confirmed, "Comment"), "seen", "a null comment is ignored");

    // the state is readable in the address space
    let active = p.space.find_child(&id, &"ActiveState".into()).unwrap().clone();
    assert_eq!(
        p.space.current_value(&active).unwrap().value,
        Some(Variant::from(comment("Inactive")))
    );
}

#[test]
fn low_side_and_deadband() {
    let mut p = plant();
    let id = {
        let o = LimitAlarmOptions {
            deadband: 2.0,
            ..limits(&p)
        };
        p.space
            .instantiate_exclusive_limit_alarm(LimitAlarmKind::Limit, o)
            .unwrap()
    };
    let limits = |p: &Plant| p.space.condition_state(&id).unwrap().limits;
    for (v, expected) in [
        (81.0, vec!["High"]),
        (79.0, vec!["High"]),
        (77.0, vec![]),
        (15.0, vec!["Low"]),
        (5.0, vec!["LowLow"]),
        (11.0, vec!["LowLow"]),
        (13.0, vec!["Low"]),
        (21.0, vec!["Low"]),
        (23.0, vec![]),
        (80.0, vec![]),
        (f64::NAN, vec![]),
    ] {
        p.level(v);
        assert_eq!(limits(&p), expected, "{v}");
    }
}

#[test]
fn non_exclusive_limit_states() {
    let mut p = plant();
    let o = LimitAlarmOptions {
        low_low_limit: None,
        ..limits(&p)
    };
    let id = p
        .space
        .instantiate_non_exclusive_limit_alarm(LimitAlarmKind::Limit, o)
        .unwrap();
    p.level(95.0);
    let e = p.one();
    assert!(boolean(&e, "HighState.Id") && boolean(&e, "HighHighState.Id") && !boolean(&e, "LowState.Id"));
    assert_eq!(text(&e, "HighHighState"), "HighHigh active");
    assert_eq!(e.get("LowLowState.Id"), None, "limit not configured");
    assert_eq!(p.space.condition_state(&id).unwrap().limits, ["HighHigh", "High"]);
    p.level(85.0);
    let e = p.one();
    assert!(boolean(&e, "HighState.Id") && !boolean(&e, "HighHighState.Id"));
}

#[test]
fn changing_a_limit_evaluates_the_alarm() {
    let mut p = plant();
    let o = limits(&p);
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Limit, o)
        .unwrap();
    let high = p.space.find_child(&id, &"HighLimit".into()).unwrap().clone();
    p.set(&high, 40.0);
    assert!(boolean(&p.one(), "ActiveState.Id"));
}

#[test]
fn deviation_and_rate_of_change() {
    let mut p = plant();
    let tank = p.tank.clone();
    let setpoint = variable(&mut p.space, &tank, "Setpoint", 50.0);
    let base = |p: &Plant, name: &str| LimitAlarmOptions {
        condition: ConditionOptions {
            browse_name: QualifiedName::new(1, name),
            condition_source: p.level.clone(),
            ..Default::default()
        },
        input_node: p.level.clone(),
        high_limit: Some(10.0),
        low_limit: Some(-10.0),
        ..Default::default()
    };
    let missing = base(&p, "NoSetpoint");
    assert!(
        p.space
            .instantiate_exclusive_limit_alarm(LimitAlarmKind::Deviation, missing)
            .is_err()
    );
    let o = LimitAlarmOptions {
        setpoint_node: Some(setpoint.clone()),
        ..base(&p, "Deviation")
    };
    let dev = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Deviation, o)
        .unwrap();
    p.set(&setpoint, 65.0);
    let e = p.one();
    assert_eq!(text(&e, "LimitState.CurrentState"), "Low");
    assert_eq!(e.get("SetpointNode"), Some(&Variant::from(setpoint.clone())));
    p.level(64.0);
    assert!(!boolean(&p.one(), "ActiveState.Id"));

    p.space.delete_node_recursive(&dev).unwrap();
    assert_eq!(p.space.conditions().count(), 0);
    let o = base(&p, "Rate");
    p.space
        .instantiate_non_exclusive_limit_alarm(LimitAlarmKind::RateOfChange, o)
        .unwrap();
    let level = p.level.clone();
    let t0 = DateTime::now().ticks() + 10_000_000;
    let at = |p: &mut Plant, seconds: f64, v: f64| {
        #[allow(clippy::cast_possible_truncation)]
        let t = DateTime::from_ticks(t0 + (seconds * 1e7) as i64);
        p.space
            .set_value(&level, DataValue::new(v).with_source_timestamp(t));
    };
    at(&mut p, 0.0, 64.0);
    at(&mut p, 1.0, 70.0); // 6 / s
    p.events();
    at(&mut p, 2.0, 100.0); // 30 / s
    assert!(boolean(&p.one(), "HighState.Id"));
    at(&mut p, 2.0, 0.0); // same timestamp: ignored
    assert!(p.events().is_empty());
    at(&mut p, 4.0, 101.0);
    assert!(!boolean(&p.one(), "HighState.Id"));
}

#[test]
fn off_normal_and_discrete() {
    let mut p = plant();
    let tank = p.tank.clone();
    let running = variable(&mut p.space, &tank, "Running", true);
    let normal = variable(&mut p.space, &tank, "Normal", true);
    let mode = variable(&mut p.space, &tank, "Mode", 0i32);
    let options = |source: &NodeId, name: &str| ConditionOptions {
        browse_name: QualifiedName::new(1, name),
        condition_source: source.clone(),
        severity: 300,
        ..Default::default()
    };
    p.space
        .instantiate_off_normal_alarm(OffNormalAlarmOptions {
            condition: ConditionOptions {
                type_definition: Some(ObjectTypeId::TripAlarmType.into()),
                ..options(&running, "Trip")
            },
            input_node: running.clone(),
            normal_state_node: normal.clone(),
        })
        .unwrap();
    p.set(&running, false);
    let e = p.one();
    assert!(boolean(&e, "ActiveState.Id"));
    assert_eq!(e.event_type(), &ObjectTypeId::TripAlarmType.node_id());
    assert_eq!(e.severity(), 300);
    p.set(&normal, false);
    assert!(!boolean(&p.one(), "ActiveState.Id"));

    p.space
        .instantiate_discrete_alarm(DiscreteAlarmOptions {
            condition: options(&mode, "Fault"),
            input_node: Some(mode.clone()),
            active_values: vec![Variant::Int32(3), Variant::UInt16(4)],
        })
        .unwrap();
    p.set(&mode, 1i32);
    assert!(p.events().is_empty());
    p.set(&mode, 3i32);
    assert!(boolean(&p.one(), "ActiveState.Id"));
    p.set(&mode, 4i32);
    assert!(p.events().is_empty());
    p.set(&mode, 0i32);
    assert!(!boolean(&p.one(), "ActiveState.Id"));
}

#[test]
fn quality_follows_the_input() {
    let mut p = plant();
    let o = limits(&p);
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    p.level(85.0);
    p.events();
    let level = p.level.clone();
    p.space.set_value(
        &level,
        DataValue::from_status(StatusCode::BAD_COMMUNICATION_ERROR),
    );
    let e = p.one();
    assert_eq!(
        e.get("Quality"),
        Some(&Variant::from(StatusCode::BAD_COMMUNICATION_ERROR))
    );
    assert!(boolean(&e, "ActiveState.Id"), "the state is kept");
    p.level(86.0);
    assert_eq!(p.one().get("Quality"), Some(&Variant::from(StatusCode::GOOD)));
    assert_eq!(p.space.condition_state(&id).unwrap().quality, StatusCode::GOOD);
}

#[test]
fn enable_disable() {
    let mut p = plant();
    let o = limits(&p);
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    assert_eq!(
        p.space.set_condition_enabled(&id, true),
        Err(StatusCode::BAD_CONDITION_ALREADY_ENABLED)
    );
    p.level(85.0);
    let e = p.one();
    p.space.set_condition_enabled(&id, false).unwrap();
    let off = p.one();
    assert!(!boolean(&off, "EnabledState.Id") && !boolean(&off, "Retain"));
    assert_eq!(
        p.space.set_condition_enabled(&id, false),
        Err(StatusCode::BAD_CONDITION_ALREADY_DISABLED)
    );
    for r in [
        p.space
            .acknowledge_condition(&id, e.event_id(), &comment("x"), None),
        p.space
            .add_condition_comment(&id, e.event_id(), &comment("x"), None),
        p.space.one_shot_shelve(&id),
    ] {
        assert_eq!(r, Err(StatusCode::BAD_CONDITION_DISABLED));
    }
    // no event while disabled; evaluated again when enabled
    p.level(95.0);
    assert!(p.events().is_empty());
    p.space.set_condition_enabled(&id, true).unwrap();
    let on = p.one();
    assert!(boolean(&on, "EnabledState.Id") && boolean(&on, "Retain"));
    assert_eq!(text(&on, "LimitState.CurrentState"), "HighHigh");
}

#[test]
fn shelving() {
    let mut p = plant();
    let mut o = limits(&p);
    o.condition.max_time_shelved = Some(Duration::from_secs(60));
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    p.level(85.0);
    p.events();
    assert_eq!(p.space.unshelve(&id), Err(StatusCode::BAD_CONDITION_NOT_SHELVED));
    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, 60_001.0] {
        assert_eq!(
            p.space.timed_shelve(&id, bad),
            Err(StatusCode::BAD_SHELVING_TIME_OUT_OF_RANGE),
            "{bad}"
        );
    }
    p.space.timed_shelve(&id, 30_000.0).unwrap();
    let e = p.one();
    assert!(boolean(&e, "SuppressedOrShelved"));
    assert_eq!(text(&e, "ShelvingState.CurrentState"), "Timed Shelved");
    let Some(Variant::Double(left)) = e.get("ShelvingState.UnshelveTime") else {
        panic!("no UnshelveTime")
    };
    assert!(*left > 25_000.0 && *left <= 30_000.0);
    assert_eq!(
        p.space.timed_shelve(&id, 10.0),
        Err(StatusCode::BAD_CONDITION_ALREADY_SHELVED)
    );
    p.space.unshelve(&id).unwrap();
    assert!(!boolean(&p.one(), "SuppressedOrShelved"));

    // one shot: until the alarm is inactive
    p.space.one_shot_shelve(&id).unwrap();
    p.level(95.0);
    assert_eq!(
        p.space.condition_state(&id).unwrap().shelving,
        Shelving::OneShotShelved
    );
    p.level(50.0);
    assert_eq!(
        p.space.condition_state(&id).unwrap().shelving,
        Shelving::Unshelved
    );
    p.events();

    // end of a timed shelving
    p.space.timed_shelve(&id, 20.0).unwrap();
    p.events();
    std::thread::sleep(Duration::from_millis(40));
    let shared = RwLock::new(std::mem::take(&mut p.space));
    AddressSpace::poll_alarms(&shared);
    assert_eq!(text(&p.one(), "ShelvingState.CurrentState"), "Unshelved");
}

#[test]
fn suppression() {
    let mut p = plant();
    let o = limits(&p);
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    p.space.set_alarm_suppressed(&id, true).unwrap();
    let e = p.one();
    assert!(boolean(&e, "SuppressedState.Id") && boolean(&e, "SuppressedOrShelved"));
    p.space.set_alarm_suppressed(&id, true).unwrap();
    assert!(p.events().is_empty());
    assert_eq!(
        p.space.set_alarm_out_of_service(&id, true),
        Err(StatusCode::BAD_NOT_SUPPORTED)
    );
}

#[test]
fn application_driven_conditions() {
    let mut p = plant();
    let o = ConditionOptions {
        type_definition: Some(ObjectTypeId::AlarmConditionType.into()),
        ..condition(&p)
    };
    let alarm = p.space.instantiate_condition(o).unwrap();
    p.space
        .set_alarm_active(&alarm, true, "door open", Some(400))
        .unwrap();
    let e = p.one();
    assert_eq!(e.message().text, "door open");
    p.space.set_alarm_active(&alarm, true, "again", None).unwrap();
    assert!(p.events().is_empty());

    let o = ConditionOptions {
        browse_name: QualifiedName::new(1, "Note"),
        ..condition(&p)
    };
    let note = p.space.instantiate_condition(o).unwrap();
    assert_eq!(
        p.space.set_alarm_active(&note, true, "x", None),
        Err(StatusCode::BAD_NOT_SUPPORTED)
    );
    p.space
        .raise_condition_event(&note, "check the filter", 200, true)
        .unwrap();
    assert!(boolean(&p.one(), "Retain"));
    let unknown = NodeId::numeric(1, 1);
    assert_eq!(
        p.space.set_alarm_active(&unknown, true, "x", None),
        Err(StatusCode::BAD_NODE_ID_INVALID)
    );
}

#[test]
fn dialog() {
    let mut p = plant();
    let o = ConditionOptions {
        confirmable: false,
        shelvable: false,
        suppressible: false,
        ..condition(&p)
    };
    let id = p
        .space
        .instantiate_dialog(DialogOptions {
            condition: o,
            responses: vec!["Yes".into(), "No".into()],
            ok_response: 0,
            cancel_response: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        p.space.respond_to_dialog(&id, 0, None),
        Err(StatusCode::BAD_DIALOG_NOT_ACTIVE)
    );
    p.space.activate_dialog(&id, "Continue?", 100).unwrap();
    let e = p.one();
    assert!(boolean(&e, "DialogState.Id") && boolean(&e, "Retain"));
    for bad in [-1, 2] {
        assert_eq!(
            p.space.respond_to_dialog(&id, bad, None),
            Err(StatusCode::BAD_DIALOG_RESPONSE_INVALID)
        );
    }
    p.space.respond_to_dialog(&id, 1, Some("eve")).unwrap();
    let e = p.one();
    assert_eq!(e.get("LastResponse"), Some(&Variant::Int32(1)));
    assert!(!boolean(&e, "Retain"));
}

#[test]
fn builder_errors() {
    let mut p = plant();
    let run = |p: &mut Plant, f: &dyn Fn(&mut LimitAlarmOptions)| {
        let mut o = limits(p);
        f(&mut o);
        let before = p.space.node_count();
        let r = p
            .space
            .instantiate_exclusive_limit_alarm(LimitAlarmKind::Limit, o);
        assert_eq!(p.space.node_count(), before);
        r.unwrap_err()
    };
    run(&mut p, &|o| o.high_limit = Some(95.0));
    run(&mut p, &|o| o.high_limit = Some(f64::NAN));
    run(&mut p, &|o| o.deadband = -1.0);
    run(&mut p, &|o| {
        o.high_high_limit = None;
        o.high_limit = None;
        o.low_limit = None;
        o.low_low_limit = None;
    });
    run(&mut p, &|o| o.input_node = NodeId::numeric(1, 1));
    run(&mut p, &|o| o.input_node = ObjectId::Server.into());
    run(&mut p, &|o| o.condition.condition_source = NodeId::NULL);
    run(&mut p, &|o| {
        o.condition.type_definition = Some(ObjectTypeId::DiscreteAlarmType.into())
    });
}

#[test]
fn alarm_cascades() {
    // the input of an alarm is the state of another one
    let mut p = plant();
    let tank = p.tank.clone();
    let pressure = variable(&mut p.space, &tank, "Pressure", 50.0);
    let o = LimitAlarmOptions {
        input_node: pressure.clone(),
        ..limits(&p)
    };
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Limit, o)
        .unwrap();
    let retain = p.space.find_child(&id, &"Retain".into()).unwrap().clone();
    p.space
        .instantiate_discrete_alarm(DiscreteAlarmOptions {
            condition: ConditionOptions {
                browse_name: QualifiedName::new(1, "Meta"),
                condition_source: tank,
                ..Default::default()
            },
            input_node: Some(retain),
            active_values: vec![Variant::Boolean(true)],
        })
        .unwrap();
    p.set(&pressure, 99.0);
    assert!(p.events().len() == 2);
}

// ---------------------------------------------------------------- refresh, methods, polling

#[test]
fn condition_refresh() {
    let mut p = plant();
    let o = limits(&p);
    p.space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    let other = p.space.subscribe_events(10);
    assert_eq!(p.space.condition_refresh(&other, None), Ok(0));
    other.drain(10);
    p.level(85.0);
    let e = p.one();
    other.drain(10);
    assert_eq!(p.space.condition_refresh(&other, Some(7)), Ok(1));
    assert_eq!(
        p.space.condition_refresh(&other, None),
        Err(StatusCode::BAD_REFRESH_IN_PROGRESS)
    );
    let Some(EventDelivery::Refresh { tag, events }) = other.try_recv() else {
        panic!("no refresh")
    };
    assert_eq!(tag, Some(7));
    let types: Vec<_> = events.iter().map(|e| e.event_type().clone()).collect();
    assert_eq!(
        types,
        [
            ObjectTypeId::RefreshStartEventType.node_id(),
            ObjectTypeId::ExclusiveLevelAlarmType.node_id(),
            ObjectTypeId::RefreshEndEventType.node_id()
        ]
    );
    assert_eq!(events[1], e, "same event, same EventId");
    assert!(events[0].bypasses_where_clause() && !events[1].bypasses_where_clause());
    assert!(p.events().is_empty(), "only for the requesting receiver");
}

fn call(
    space: &Arc<RwLock<AddressSpace>>,
    object: &NodeId,
    method: MethodId,
    args: Vec<Variant>,
) -> Result<Vec<Variant>, StatusCode> {
    let ctx = AccessContext {
        user_is_admin: false,
        user_name: Some("alice".into()),
        ..Default::default()
    };
    let (handler, inputs, _) = space.read().method_handler_for(object, &method.node_id(), &ctx)?;
    assert_eq!(inputs.len(), args.len(), "{method:?}");
    handler(&MethodContext::new(object.clone(), method.node_id(), &ctx), args)
}

#[test]
fn methods() {
    let mut p = plant();
    let o = limits(&p);
    let id = p
        .space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    p.level(85.0);
    let e = p.one();
    let shelving = p.space.find_child(&id, &"ShelvingState".into()).unwrap().clone();
    let space = Arc::new(RwLock::new(std::mem::take(&mut p.space)));
    AddressSpace::bind_condition_methods(&space).unwrap();
    let ack = MethodId::AcknowledgeableConditionType_Acknowledge;
    let args = |id: &ByteString| vec![Variant::from(id.clone()), Variant::from(comment("ok"))];
    assert_eq!(
        call(&space, &id, ack, args(&ByteString::from(vec![1u8]))),
        Err(StatusCode::BAD_EVENT_ID_UNKNOWN)
    );
    // the methods cannot be called on the type
    assert_eq!(
        call(
            &space,
            &ObjectTypeId::AcknowledgeableConditionType.into(),
            ack,
            args(e.event_id())
        ),
        Err(StatusCode::BAD_NODE_ID_INVALID)
    );
    assert_eq!(call(&space, &id, ack, args(e.event_id())), Ok(vec![]));
    assert_eq!(
        call(&space, &id, ack, args(e.event_id())),
        Err(StatusCode::BAD_CONDITION_BRANCH_ALREADY_ACKED)
    );
    let event = p.one();
    assert_eq!(event.get("ClientUserId"), Some(&Variant::from("alice")));
    assert_eq!(
        call(
            &space,
            &id,
            MethodId::AcknowledgeableConditionType_Confirm,
            args(event.event_id())
        ),
        Ok(vec![])
    );
    assert_eq!(
        call(
            &space,
            &id,
            MethodId::ConditionType_AddComment,
            args(event.event_id())
        ),
        Ok(vec![])
    );
    assert_eq!(
        call(&space, &id, MethodId::ConditionType_Enable, vec![]),
        Err(StatusCode::BAD_CONDITION_ALREADY_ENABLED)
    );
    let timed = MethodId::ShelvedStateMachineType_TimedShelve;
    assert_eq!(
        call(&space, &shelving, timed, vec![Variant::Double(5000.0)]),
        Ok(vec![])
    );
    assert_eq!(
        call(&space, &shelving, timed, vec![Variant::Double(5000.0)]),
        Err(StatusCode::BAD_CONDITION_ALREADY_SHELVED)
    );
    assert_eq!(
        call(
            &space,
            &shelving,
            MethodId::ShelvedStateMachineType_Unshelve,
            vec![]
        ),
        Ok(vec![])
    );
    let suppress = MethodId::AlarmConditionType_Suppress;
    assert_eq!(call(&space, &id, suppress, vec![]), Ok(vec![]));
    let state = space.read().condition_state(&id).unwrap();
    assert_eq!(state.suppressed, Some(true));
    assert_eq!(state.confirmed, Some(true));
}

#[test]
fn bound_inputs_are_polled() {
    let mut p = plant();
    let value = Arc::new(AtomicI32::new(10));
    let v = value.clone();
    let input = p
        .space
        .namespace(1)
        .add_variable(VariableOptions {
            browse_name: "Bound".into(),
            component_of: Some(p.tank.clone()),
            data_type: DataTypeId::Int32.into(),
            value: VariableValue::Bound {
                get: Arc::new(move || DataValue::new_now(v.load(Ordering::Relaxed))),
                set: None,
            },
            ..Default::default()
        })
        .unwrap();
    let o = LimitAlarmOptions {
        input_node: input,
        ..limits(&p)
    };
    p.space
        .instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, o)
        .unwrap();
    let space = RwLock::new(std::mem::take(&mut p.space));
    AddressSpace::poll_alarms(&space);
    assert_eq!(
        text(&p.one(), "LimitState.CurrentState"),
        "Low",
        "10 is not below LowLow"
    );
    value.store(85, Ordering::Relaxed);
    AddressSpace::poll_alarms(&space);
    AddressSpace::poll_alarms(&space);
    assert_eq!(text(&p.one(), "LimitState.CurrentState"), "High");
}
