// Generated from node-opcua 2.197.1 / node-opcua-json 2.197.1 outputs (see the module docs).
fn node_opcua_vectors() -> Vec<Vector> {
    vec![
        (
            "variant/null",
            JsonEncoding::Compact,
            "{\"UaType\":0}",
            Box::new(|node| check(&Variant::Empty, node, JsonEncoding::Compact)),
        ),
        (
            "variant/null",
            JsonEncoding::Verbose,
            "{\"UaType\":0,\"Value\":null}",
            Box::new(|node| check(&Variant::Empty, node, JsonEncoding::Verbose)),
        ),
        (
            "variant/null",
            JsonEncoding::Reversible,
            "null",
            Box::new(|node| check(&Variant::Empty, node, JsonEncoding::Reversible)),
        ),
        (
            "variant/null",
            JsonEncoding::NonReversible,
            "null",
            Box::new(|node| check(&Variant::Empty, node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/bool_true",
            JsonEncoding::Compact,
            "{\"UaType\":1,\"Value\":true}",
            Box::new(|node| check(&Variant::Boolean(true), node, JsonEncoding::Compact)),
        ),
        (
            "variant/bool_true",
            JsonEncoding::Verbose,
            "{\"UaType\":1,\"Value\":true}",
            Box::new(|node| check(&Variant::Boolean(true), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/bool_true",
            JsonEncoding::Reversible,
            "{\"Type\":1,\"Body\":true}",
            Box::new(|node| check(&Variant::Boolean(true), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/bool_true",
            JsonEncoding::NonReversible,
            "true",
            Box::new(|node| check(&Variant::Boolean(true), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/bool_false",
            JsonEncoding::Compact,
            "{\"UaType\":1}",
            Box::new(|node| check(&Variant::Boolean(false), node, JsonEncoding::Compact)),
        ),
        (
            "variant/bool_false",
            JsonEncoding::Verbose,
            "{\"UaType\":1,\"Value\":false}",
            Box::new(|node| check(&Variant::Boolean(false), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/bool_false",
            JsonEncoding::Reversible,
            "{\"Type\":1,\"Body\":false}",
            Box::new(|node| check(&Variant::Boolean(false), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/bool_false",
            JsonEncoding::NonReversible,
            "false",
            Box::new(|node| check(&Variant::Boolean(false), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/sbyte",
            JsonEncoding::Compact,
            "{\"UaType\":2,\"Value\":-5}",
            Box::new(|node| check(&Variant::SByte(-5), node, JsonEncoding::Compact)),
        ),
        (
            "variant/sbyte",
            JsonEncoding::Verbose,
            "{\"UaType\":2,\"Value\":-5}",
            Box::new(|node| check(&Variant::SByte(-5), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/sbyte",
            JsonEncoding::Reversible,
            "{\"Type\":2,\"Body\":-5}",
            Box::new(|node| check(&Variant::SByte(-5), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/sbyte",
            JsonEncoding::NonReversible,
            "-5",
            Box::new(|node| check(&Variant::SByte(-5), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/byte",
            JsonEncoding::Compact,
            "{\"UaType\":3,\"Value\":200}",
            Box::new(|node| check(&Variant::Byte(200), node, JsonEncoding::Compact)),
        ),
        (
            "variant/byte",
            JsonEncoding::Verbose,
            "{\"UaType\":3,\"Value\":200}",
            Box::new(|node| check(&Variant::Byte(200), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/byte",
            JsonEncoding::Reversible,
            "{\"Type\":3,\"Body\":200}",
            Box::new(|node| check(&Variant::Byte(200), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/byte",
            JsonEncoding::NonReversible,
            "200",
            Box::new(|node| check(&Variant::Byte(200), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/byte0",
            JsonEncoding::Compact,
            "{\"UaType\":3}",
            Box::new(|node| check(&Variant::Byte(0), node, JsonEncoding::Compact)),
        ),
        (
            "variant/byte0",
            JsonEncoding::Verbose,
            "{\"UaType\":3,\"Value\":0}",
            Box::new(|node| check(&Variant::Byte(0), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/byte0",
            JsonEncoding::Reversible,
            "{\"Type\":3,\"Body\":0}",
            Box::new(|node| check(&Variant::Byte(0), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/byte0",
            JsonEncoding::NonReversible,
            "0",
            Box::new(|node| check(&Variant::Byte(0), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/int16",
            JsonEncoding::Compact,
            "{\"UaType\":4,\"Value\":-300}",
            Box::new(|node| check(&Variant::Int16(-300), node, JsonEncoding::Compact)),
        ),
        (
            "variant/int16",
            JsonEncoding::Verbose,
            "{\"UaType\":4,\"Value\":-300}",
            Box::new(|node| check(&Variant::Int16(-300), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/int16",
            JsonEncoding::Reversible,
            "{\"Type\":4,\"Body\":-300}",
            Box::new(|node| check(&Variant::Int16(-300), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/int16",
            JsonEncoding::NonReversible,
            "-300",
            Box::new(|node| check(&Variant::Int16(-300), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/uint16",
            JsonEncoding::Compact,
            "{\"UaType\":5,\"Value\":60000}",
            Box::new(|node| check(&Variant::UInt16(60000), node, JsonEncoding::Compact)),
        ),
        (
            "variant/uint16",
            JsonEncoding::Verbose,
            "{\"UaType\":5,\"Value\":60000}",
            Box::new(|node| check(&Variant::UInt16(60000), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/uint16",
            JsonEncoding::Reversible,
            "{\"Type\":5,\"Body\":60000}",
            Box::new(|node| check(&Variant::UInt16(60000), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/uint16",
            JsonEncoding::NonReversible,
            "60000",
            Box::new(|node| check(&Variant::UInt16(60000), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/int32",
            JsonEncoding::Compact,
            "{\"UaType\":6,\"Value\":-123456}",
            Box::new(|node| check(&Variant::Int32(-123456), node, JsonEncoding::Compact)),
        ),
        (
            "variant/int32",
            JsonEncoding::Verbose,
            "{\"UaType\":6,\"Value\":-123456}",
            Box::new(|node| check(&Variant::Int32(-123456), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/int32",
            JsonEncoding::Reversible,
            "{\"Type\":6,\"Body\":-123456}",
            Box::new(|node| check(&Variant::Int32(-123456), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/int32",
            JsonEncoding::NonReversible,
            "-123456",
            Box::new(|node| check(&Variant::Int32(-123456), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/uint32",
            JsonEncoding::Compact,
            "{\"UaType\":7,\"Value\":4000000000}",
            Box::new(|node| check(&Variant::UInt32(4000000000), node, JsonEncoding::Compact)),
        ),
        (
            "variant/uint32",
            JsonEncoding::Verbose,
            "{\"UaType\":7,\"Value\":4000000000}",
            Box::new(|node| check(&Variant::UInt32(4000000000), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/uint32",
            JsonEncoding::Reversible,
            "{\"Type\":7,\"Body\":4000000000}",
            Box::new(|node| check(&Variant::UInt32(4000000000), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/uint32",
            JsonEncoding::NonReversible,
            "4000000000",
            Box::new(|node| check(&Variant::UInt32(4000000000), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/int64",
            JsonEncoding::Compact,
            "{\"UaType\":8,\"Value\":\"-2\"}",
            Box::new(|node| check(&Variant::Int64(-2), node, JsonEncoding::Compact)),
        ),
        (
            "variant/int64",
            JsonEncoding::Verbose,
            "{\"UaType\":8,\"Value\":\"-2\"}",
            Box::new(|node| check(&Variant::Int64(-2), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/int64",
            JsonEncoding::Reversible,
            "{\"Type\":8,\"Body\":\"-2\"}",
            Box::new(|node| check(&Variant::Int64(-2), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/int64",
            JsonEncoding::NonReversible,
            "\"-2\"",
            Box::new(|node| check(&Variant::Int64(-2), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/uint64",
            JsonEncoding::Compact,
            "{\"UaType\":9,\"Value\":\"4294967298\"}",
            Box::new(|node| check(&Variant::UInt64(4294967298), node, JsonEncoding::Compact)),
        ),
        (
            "variant/uint64",
            JsonEncoding::Verbose,
            "{\"UaType\":9,\"Value\":\"4294967298\"}",
            Box::new(|node| check(&Variant::UInt64(4294967298), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/uint64",
            JsonEncoding::Reversible,
            "{\"Type\":9,\"Body\":\"4294967298\"}",
            Box::new(|node| check(&Variant::UInt64(4294967298), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/uint64",
            JsonEncoding::NonReversible,
            "\"4294967298\"",
            Box::new(|node| check(&Variant::UInt64(4294967298), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/float",
            JsonEncoding::Compact,
            "{\"UaType\":10,\"Value\":1.5}",
            Box::new(|node| check(&Variant::Float(1.5), node, JsonEncoding::Compact)),
        ),
        (
            "variant/float",
            JsonEncoding::Verbose,
            "{\"UaType\":10,\"Value\":1.5}",
            Box::new(|node| check(&Variant::Float(1.5), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/float",
            JsonEncoding::Reversible,
            "{\"Type\":10,\"Body\":1.5}",
            Box::new(|node| check(&Variant::Float(1.5), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/float",
            JsonEncoding::NonReversible,
            "1.5",
            Box::new(|node| check(&Variant::Float(1.5), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/double",
            JsonEncoding::Compact,
            "{\"UaType\":11,\"Value\":3.25}",
            Box::new(|node| check(&Variant::Double(3.25), node, JsonEncoding::Compact)),
        ),
        (
            "variant/double",
            JsonEncoding::Verbose,
            "{\"UaType\":11,\"Value\":3.25}",
            Box::new(|node| check(&Variant::Double(3.25), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/double",
            JsonEncoding::Reversible,
            "{\"Type\":11,\"Body\":3.25}",
            Box::new(|node| check(&Variant::Double(3.25), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/double",
            JsonEncoding::NonReversible,
            "3.25",
            Box::new(|node| check(&Variant::Double(3.25), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/double_nan",
            JsonEncoding::Compact,
            "{\"UaType\":11,\"Value\":null}",
            Box::new(|node| check(&Variant::Double(f64::NAN), node, JsonEncoding::Compact)),
        ),
        (
            "variant/double_nan",
            JsonEncoding::Verbose,
            "{\"UaType\":11,\"Value\":null}",
            Box::new(|node| check(&Variant::Double(f64::NAN), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/double_nan",
            JsonEncoding::Reversible,
            "{\"Type\":11,\"Body\":null}",
            Box::new(|node| check(&Variant::Double(f64::NAN), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/double_nan",
            JsonEncoding::NonReversible,
            "null",
            Box::new(|node| check(&Variant::Double(f64::NAN), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/double_inf",
            JsonEncoding::Compact,
            "{\"UaType\":11,\"Value\":null}",
            Box::new(|node| check(&Variant::Double(f64::INFINITY), node, JsonEncoding::Compact)),
        ),
        (
            "variant/double_inf",
            JsonEncoding::Verbose,
            "{\"UaType\":11,\"Value\":null}",
            Box::new(|node| check(&Variant::Double(f64::INFINITY), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/double_inf",
            JsonEncoding::Reversible,
            "{\"Type\":11,\"Body\":null}",
            Box::new(|node| check(&Variant::Double(f64::INFINITY), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/double_inf",
            JsonEncoding::NonReversible,
            "null",
            Box::new(|node| check(&Variant::Double(f64::INFINITY), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/string",
            JsonEncoding::Compact,
            "{\"UaType\":12,\"Value\":\"hé \\\"q\\\"\\n\"}",
            Box::new(|node| check(&Variant::from("hé \"q\"\n"), node, JsonEncoding::Compact)),
        ),
        (
            "variant/string",
            JsonEncoding::Verbose,
            "{\"UaType\":12,\"Value\":\"hé \\\"q\\\"\\n\"}",
            Box::new(|node| check(&Variant::from("hé \"q\"\n"), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/string",
            JsonEncoding::Reversible,
            "{\"Type\":12,\"Body\":\"hé \\\"q\\\"\\n\"}",
            Box::new(|node| check(&Variant::from("hé \"q\"\n"), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/string",
            JsonEncoding::NonReversible,
            "\"hé \\\"q\\\"\\n\"",
            Box::new(|node| check(&Variant::from("hé \"q\"\n"), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/string_empty",
            JsonEncoding::Compact,
            "{\"UaType\":12}",
            Box::new(|node| check(&Variant::from(""), node, JsonEncoding::Compact)),
        ),
        (
            "variant/string_empty",
            JsonEncoding::Verbose,
            "{\"UaType\":12,\"Value\":\"\"}",
            Box::new(|node| check(&Variant::from(""), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/string_empty",
            JsonEncoding::Reversible,
            "{\"Type\":12,\"Body\":\"\"}",
            Box::new(|node| check(&Variant::from(""), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/string_empty",
            JsonEncoding::NonReversible,
            "\"\"",
            Box::new(|node| check(&Variant::from(""), node, JsonEncoding::NonReversible)),
        ),
        (
            "variant/datetime",
            JsonEncoding::Compact,
            "{\"UaType\":13,\"Value\":\"2024-03-05T06:07:08.123Z\"}",
            Box::new(|node| {
                check(
                    &Variant::DateTime(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/datetime",
            JsonEncoding::Verbose,
            "{\"UaType\":13,\"Value\":\"2024-03-05T06:07:08.123Z\"}",
            Box::new(|node| {
                check(
                    &Variant::DateTime(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/datetime",
            JsonEncoding::Reversible,
            "{\"Type\":13,\"Body\":\"2024-03-05T06:07:08.123Z\"}",
            Box::new(|node| {
                check(
                    &Variant::DateTime(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/datetime",
            JsonEncoding::NonReversible,
            "\"2024-03-05T06:07:08.123Z\"",
            Box::new(|node| {
                check(
                    &Variant::DateTime(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/guid",
            JsonEncoding::Compact,
            "{\"UaType\":14,\"Value\":\"72962b91-fa75-4ae6-8d28-b404dc7daf63\"}",
            Box::new(|node| {
                check(
                    &Variant::Guid(Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap()),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/guid",
            JsonEncoding::Verbose,
            "{\"UaType\":14,\"Value\":\"72962b91-fa75-4ae6-8d28-b404dc7daf63\"}",
            Box::new(|node| {
                check(
                    &Variant::Guid(Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap()),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/guid",
            JsonEncoding::Reversible,
            "{\"Type\":14,\"Body\":\"72962b91-fa75-4ae6-8d28-b404dc7daf63\"}",
            Box::new(|node| {
                check(
                    &Variant::Guid(Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap()),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/guid",
            JsonEncoding::NonReversible,
            "\"72962b91-fa75-4ae6-8d28-b404dc7daf63\"",
            Box::new(|node| {
                check(
                    &Variant::Guid(Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap()),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/bytestring",
            JsonEncoding::Compact,
            "{\"UaType\":15,\"Value\":\"AQID+g==\"}",
            Box::new(|node| {
                check(
                    &Variant::ByteString(ByteString::from(vec![1u8, 2, 3, 250])),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/bytestring",
            JsonEncoding::Verbose,
            "{\"UaType\":15,\"Value\":\"AQID+g==\"}",
            Box::new(|node| {
                check(
                    &Variant::ByteString(ByteString::from(vec![1u8, 2, 3, 250])),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/bytestring",
            JsonEncoding::Reversible,
            "{\"Type\":15,\"Body\":\"AQID+g==\"}",
            Box::new(|node| {
                check(
                    &Variant::ByteString(ByteString::from(vec![1u8, 2, 3, 250])),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/bytestring",
            JsonEncoding::NonReversible,
            "\"AQID+g==\"",
            Box::new(|node| {
                check(
                    &Variant::ByteString(ByteString::from(vec![1u8, 2, 3, 250])),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/xml",
            JsonEncoding::Compact,
            "{\"UaType\":16,\"Value\":\"<a>b</a>\"}",
            Box::new(|node| {
                check(
                    &Variant::XmlElement(XmlElement::new("<a>b</a>")),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/xml",
            JsonEncoding::Verbose,
            "{\"UaType\":16,\"Value\":\"<a>b</a>\"}",
            Box::new(|node| {
                check(
                    &Variant::XmlElement(XmlElement::new("<a>b</a>")),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/xml",
            JsonEncoding::Reversible,
            "{\"Type\":16,\"Body\":\"<a>b</a>\"}",
            Box::new(|node| {
                check(
                    &Variant::XmlElement(XmlElement::new("<a>b</a>")),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/xml",
            JsonEncoding::NonReversible,
            "\"<a>b</a>\"",
            Box::new(|node| {
                check(
                    &Variant::XmlElement(XmlElement::new("<a>b</a>")),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns0",
            JsonEncoding::Compact,
            "{\"UaType\":17,\"Value\":\"i=85\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::numeric(0, 85)),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/nodeid_ns0",
            JsonEncoding::Verbose,
            "{\"UaType\":17,\"Value\":\"i=85\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::numeric(0, 85)),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/nodeid_ns0",
            JsonEncoding::Reversible,
            "{\"Type\":17,\"Body\":{\"Id\":85}}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::numeric(0, 85)),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns0",
            JsonEncoding::NonReversible,
            "{\"Id\":85}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::numeric(0, 85)),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns1_s",
            JsonEncoding::Compact,
            "{\"UaType\":17,\"Value\":\"nsu=urn:test:ns1;s=Temp\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::string(1, "Temp")),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/nodeid_ns1_s",
            JsonEncoding::Verbose,
            "{\"UaType\":17,\"Value\":\"nsu=urn:test:ns1;s=Temp\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::string(1, "Temp")),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/nodeid_ns1_s",
            JsonEncoding::Reversible,
            "{\"Type\":17,\"Body\":{\"Id\":\"Temp\",\"IdType\":1,\"Namespace\":1}}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::string(1, "Temp")),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns1_s",
            JsonEncoding::NonReversible,
            "{\"Id\":\"Temp\",\"IdType\":1,\"Namespace\":1}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::string(1, "Temp")),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns2_g",
            JsonEncoding::Compact,
            "{\"UaType\":17,\"Value\":\"nsu=urn:test:ns2;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::guid(
                        2,
                        Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap(),
                    )),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/nodeid_ns2_g",
            JsonEncoding::Verbose,
            "{\"UaType\":17,\"Value\":\"nsu=urn:test:ns2;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::guid(
                        2,
                        Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap(),
                    )),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/nodeid_ns2_g",
            JsonEncoding::Reversible,
            "{\"Type\":17,\"Body\":{\"Id\":\"72962B91-FA75-4AE6-8D28-B404DC7DAF63\",\"IdType\":2,\"Namespace\":2}}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::guid(
                        2,
                        Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap(),
                    )),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns2_g",
            JsonEncoding::NonReversible,
            "{\"Id\":\"72962B91-FA75-4AE6-8D28-B404DC7DAF63\",\"IdType\":2,\"Namespace\":\"urn:test:ns2\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::guid(
                        2,
                        Guid::from_str("72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap(),
                    )),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns3_b",
            JsonEncoding::Compact,
            "{\"UaType\":17,\"Value\":\"ns=3;b=AQID\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::opaque(3, vec![1u8, 2, 3])),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/nodeid_ns3_b",
            JsonEncoding::Verbose,
            "{\"UaType\":17,\"Value\":\"ns=3;b=AQID\"}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::opaque(3, vec![1u8, 2, 3])),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/nodeid_ns3_b",
            JsonEncoding::Reversible,
            "{\"Type\":17,\"Body\":{\"Id\":\"AQID\",\"IdType\":3,\"Namespace\":3}}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::opaque(3, vec![1u8, 2, 3])),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/nodeid_ns3_b",
            JsonEncoding::NonReversible,
            "{\"Id\":\"AQID\",\"IdType\":3}",
            Box::new(|node| {
                check(
                    &Variant::from(NodeId::opaque(3, vec![1u8, 2, 3])),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/expnodeid",
            JsonEncoding::Compact,
            "{\"UaType\":18,\"Value\":\"svr=2;ns=1;i=42\"}",
            Box::new(|node| {
                check(
                    &Variant::from(ExpandedNodeId {
                        node_id: NodeId::numeric(1, 42),
                        namespace_uri: UaString::null(),
                        server_index: 2,
                    }),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/expnodeid",
            JsonEncoding::Verbose,
            "{\"UaType\":18,\"Value\":\"svr=2;ns=1;i=42\"}",
            Box::new(|node| {
                check(
                    &Variant::from(ExpandedNodeId {
                        node_id: NodeId::numeric(1, 42),
                        namespace_uri: UaString::null(),
                        server_index: 2,
                    }),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/expnodeid",
            JsonEncoding::Reversible,
            "{\"Type\":18,\"Body\":{\"Id\":42,\"Namespace\":1,\"ServerUri\":2}}",
            Box::new(|node| {
                check(
                    &Variant::from(ExpandedNodeId {
                        node_id: NodeId::numeric(1, 42),
                        namespace_uri: UaString::null(),
                        server_index: 2,
                    }),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/expnodeid",
            JsonEncoding::NonReversible,
            "{\"Id\":42,\"Namespace\":1,\"ServerUri\":2}",
            Box::new(|node| {
                check(
                    &Variant::from(ExpandedNodeId {
                        node_id: NodeId::numeric(1, 42),
                        namespace_uri: UaString::null(),
                        server_index: 2,
                    }),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/statuscode_good",
            JsonEncoding::Compact,
            "{\"UaType\":19,\"Value\":{}}",
            Box::new(|node| {
                check(
                    &Variant::StatusCode(StatusCode::GOOD),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/statuscode_good",
            JsonEncoding::Verbose,
            "{\"UaType\":19,\"Value\":{}}",
            Box::new(|node| {
                check(
                    &Variant::StatusCode(StatusCode::GOOD),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/statuscode_good",
            JsonEncoding::Reversible,
            "{\"Type\":19,\"Body\":0}",
            Box::new(|node| {
                check(
                    &Variant::StatusCode(StatusCode::GOOD),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/statuscode_bad",
            JsonEncoding::Compact,
            "{\"UaType\":19,\"Value\":{\"Code\":2150891520}}",
            Box::new(|node| {
                check(
                    &Variant::StatusCode(StatusCode::BAD_NODE_ID_UNKNOWN),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/statuscode_bad",
            JsonEncoding::Verbose,
            "{\"UaType\":19,\"Value\":{\"Code\":2150891520,\"Symbol\":\"BadNodeIdUnknown\"}}",
            Box::new(|node| {
                check(
                    &Variant::StatusCode(StatusCode::BAD_NODE_ID_UNKNOWN),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/statuscode_bad",
            JsonEncoding::Reversible,
            "{\"Type\":19,\"Body\":2150891520}",
            Box::new(|node| {
                check(
                    &Variant::StatusCode(StatusCode::BAD_NODE_ID_UNKNOWN),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/statuscode_bad",
            JsonEncoding::NonReversible,
            "{\"Code\":2150891520,\"Symbol\":\"BadNodeIdUnknown\"}",
            Box::new(|node| {
                check(
                    &Variant::StatusCode(StatusCode::BAD_NODE_ID_UNKNOWN),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/qname_ns0",
            JsonEncoding::Compact,
            "{\"UaType\":20,\"Value\":\"Server\"}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(0, "Server")),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/qname_ns0",
            JsonEncoding::Verbose,
            "{\"UaType\":20,\"Value\":\"Server\"}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(0, "Server")),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/qname_ns0",
            JsonEncoding::Reversible,
            "{\"Type\":20,\"Body\":{\"Name\":\"Server\"}}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(0, "Server")),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/qname_ns0",
            JsonEncoding::NonReversible,
            "{\"Name\":\"Server\"}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(0, "Server")),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/qname_ns2",
            JsonEncoding::Compact,
            "{\"UaType\":20,\"Value\":\"nsu=urn:test:ns2;Pump\"}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(2, "Pump")),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/qname_ns2",
            JsonEncoding::Verbose,
            "{\"UaType\":20,\"Value\":\"nsu=urn:test:ns2;Pump\"}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(2, "Pump")),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/qname_ns2",
            JsonEncoding::Reversible,
            "{\"Type\":20,\"Body\":{\"Name\":\"Pump\",\"Uri\":2}}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(2, "Pump")),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/qname_ns2",
            JsonEncoding::NonReversible,
            "{\"Name\":\"Pump\",\"Uri\":\"urn:test:ns2\"}",
            Box::new(|node| {
                check(
                    &Variant::from(QualifiedName::new(2, "Pump")),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/ltext",
            JsonEncoding::Compact,
            "{\"UaType\":21,\"Value\":{\"Text\":\"Hello\",\"Locale\":\"en-US\"}}",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::new("en-US", "Hello")),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/ltext",
            JsonEncoding::Verbose,
            "{\"UaType\":21,\"Value\":{\"Text\":\"Hello\",\"Locale\":\"en-US\"}}",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::new("en-US", "Hello")),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/ltext",
            JsonEncoding::Reversible,
            "{\"Type\":21,\"Body\":{\"Text\":\"Hello\",\"Locale\":\"en-US\"}}",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::new("en-US", "Hello")),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/ltext",
            JsonEncoding::NonReversible,
            "\"Hello\"",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::new("en-US", "Hello")),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/ltext_noloc",
            JsonEncoding::Compact,
            "{\"UaType\":21,\"Value\":{\"Text\":\"Hi\"}}",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::text("Hi")),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/ltext_noloc",
            JsonEncoding::Verbose,
            "{\"UaType\":21,\"Value\":{\"Text\":\"Hi\"}}",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::text("Hi")),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/ltext_noloc",
            JsonEncoding::Reversible,
            "{\"Type\":21,\"Body\":{\"Text\":\"Hi\"}}",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::text("Hi")),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/ltext_noloc",
            JsonEncoding::NonReversible,
            "\"Hi\"",
            Box::new(|node| {
                check(
                    &Variant::from(LocalizedText::text("Hi")),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/arr_int32",
            JsonEncoding::Compact,
            "{\"UaType\":6,\"Value\":[1,2,3]}",
            Box::new(|node| check(&Variant::from(vec![1i32, 2, 3]), node, JsonEncoding::Compact)),
        ),
        (
            "variant/arr_int32",
            JsonEncoding::Verbose,
            "{\"UaType\":6,\"Value\":[1,2,3]}",
            Box::new(|node| check(&Variant::from(vec![1i32, 2, 3]), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/arr_int32",
            JsonEncoding::Reversible,
            "{\"Type\":6,\"Body\":[1,2,3]}",
            Box::new(|node| check(&Variant::from(vec![1i32, 2, 3]), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/arr_int32",
            JsonEncoding::NonReversible,
            "[1,2,3]",
            Box::new(|node| {
                check(
                    &Variant::from(vec![1i32, 2, 3]),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/arr_string",
            JsonEncoding::Compact,
            "{\"UaType\":12,\"Value\":[\"a\",null,\"c\"]}",
            Box::new(|node| {
                check(
                    &Variant::array(ArrayValues::String(vec![
                        "a".into(),
                        UaString::null(),
                        "c".into(),
                    ])),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/arr_string",
            JsonEncoding::Verbose,
            "{\"UaType\":12,\"Value\":[\"a\",null,\"c\"]}",
            Box::new(|node| {
                check(
                    &Variant::array(ArrayValues::String(vec![
                        "a".into(),
                        UaString::null(),
                        "c".into(),
                    ])),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/arr_string",
            JsonEncoding::Reversible,
            "{\"Type\":12,\"Body\":[\"a\",null,\"c\"]}",
            Box::new(|node| {
                check(
                    &Variant::array(ArrayValues::String(vec![
                        "a".into(),
                        UaString::null(),
                        "c".into(),
                    ])),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/arr_string",
            JsonEncoding::NonReversible,
            "[\"a\",null,\"c\"]",
            Box::new(|node| {
                check(
                    &Variant::array(ArrayValues::String(vec![
                        "a".into(),
                        UaString::null(),
                        "c".into(),
                    ])),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/arr_empty",
            JsonEncoding::Compact,
            "{\"UaType\":11,\"Value\":[]}",
            Box::new(|node| check(&Variant::from(Vec::<f64>::new()), node, JsonEncoding::Compact)),
        ),
        (
            "variant/arr_empty",
            JsonEncoding::Verbose,
            "{\"UaType\":11,\"Value\":[]}",
            Box::new(|node| check(&Variant::from(Vec::<f64>::new()), node, JsonEncoding::Verbose)),
        ),
        (
            "variant/arr_empty",
            JsonEncoding::Reversible,
            "{\"Type\":11,\"Body\":[]}",
            Box::new(|node| check(&Variant::from(Vec::<f64>::new()), node, JsonEncoding::Reversible)),
        ),
        (
            "variant/arr_empty",
            JsonEncoding::NonReversible,
            "[]",
            Box::new(|node| {
                check(
                    &Variant::from(Vec::<f64>::new()),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/matrix_int32",
            JsonEncoding::Compact,
            "{\"UaType\":6,\"Value\":[1,2,3,4,5,6],\"Dimensions\":[2,3]}",
            Box::new(|node| {
                check(
                    &Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4, 5, 6]), vec![2, 3]).unwrap(),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/matrix_int32",
            JsonEncoding::Verbose,
            "{\"UaType\":6,\"Value\":[1,2,3,4,5,6],\"Dimensions\":[2,3]}",
            Box::new(|node| {
                check(
                    &Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4, 5, 6]), vec![2, 3]).unwrap(),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/matrix_int32",
            JsonEncoding::Reversible,
            "{\"Type\":6,\"Body\":[1,2,3,4,5,6],\"Dimensions\":[2,3]}",
            Box::new(|node| {
                check(
                    &Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4, 5, 6]), vec![2, 3]).unwrap(),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/matrix_int32",
            JsonEncoding::NonReversible,
            "[[1,2,3],[4,5,6]]",
            Box::new(|node| {
                check(
                    &Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4, 5, 6]), vec![2, 3]).unwrap(),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/arr_variant",
            JsonEncoding::Compact,
            "{\"UaType\":24,\"Value\":[{\"UaType\":6,\"Value\":1},{\"UaType\":12,\"Value\":\"x\"}]}",
            Box::new(|node| {
                check(
                    &Variant::from(vec![Variant::Int32(1), Variant::from("x")]),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/arr_variant",
            JsonEncoding::Verbose,
            "{\"UaType\":24,\"Value\":[{\"UaType\":6,\"Value\":1},{\"UaType\":12,\"Value\":\"x\"}]}",
            Box::new(|node| {
                check(
                    &Variant::from(vec![Variant::Int32(1), Variant::from("x")]),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/arr_variant",
            JsonEncoding::Reversible,
            "{\"Type\":24,\"Body\":[{\"Type\":6,\"Body\":1},{\"Type\":12,\"Body\":\"x\"}]}",
            Box::new(|node| {
                check(
                    &Variant::from(vec![Variant::Int32(1), Variant::from("x")]),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/arr_variant",
            JsonEncoding::NonReversible,
            "[1,\"x\"]",
            Box::new(|node| {
                check(
                    &Variant::from(vec![Variant::Int32(1), Variant::from("x")]),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/eo_euinfo",
            JsonEncoding::Compact,
            "{\"UaType\":22,\"Value\":{\"UaTypeId\":\"i=887\",\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":{\"Text\":\"°C\"},\"Description\":{\"Text\":\"degree Celsius\",\"Locale\":\"en\"}}}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/eo_euinfo",
            JsonEncoding::Verbose,
            "{\"UaType\":22,\"Value\":{\"UaTypeId\":\"i=887\",\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":{\"Text\":\"°C\"},\"Description\":{\"Text\":\"degree Celsius\",\"Locale\":\"en\"}}}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/eo_euinfo",
            JsonEncoding::Reversible,
            "{\"Type\":22,\"Body\":{\"TypeId\":{\"Id\":15376},\"Body\":{\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":{\"Text\":\"°C\"},\"Description\":{\"Text\":\"degree Celsius\",\"Locale\":\"en\"}}}}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/eo_euinfo",
            JsonEncoding::NonReversible,
            "{\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":\"°C\",\"Description\":\"degree Celsius\"}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "variant/eo_range",
            JsonEncoding::Compact,
            "{\"UaType\":22,\"Value\":{\"UaTypeId\":\"i=884\",\"Low\":0,\"High\":100.5}}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(Range {
                        low: 0.0,
                        high: 100.5,
                    }),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "variant/eo_range",
            JsonEncoding::Verbose,
            "{\"UaType\":22,\"Value\":{\"UaTypeId\":\"i=884\",\"Low\":0,\"High\":100.5}}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(Range {
                        low: 0.0,
                        high: 100.5,
                    }),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "variant/eo_range",
            JsonEncoding::Reversible,
            "{\"Type\":22,\"Body\":{\"TypeId\":{\"Id\":15375},\"Body\":{\"Low\":0,\"High\":100.5}}}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(Range {
                        low: 0.0,
                        high: 100.5,
                    }),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "variant/eo_range",
            JsonEncoding::NonReversible,
            "{\"Low\":0,\"High\":100.5}",
            Box::new(|node| {
                check(
                    &Variant::from_structure(Range {
                        low: 0.0,
                        high: 100.5,
                    }),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "datavalue/dv_full",
            JsonEncoding::Compact,
            "{\"UaType\":11,\"Value\":2.5,\"ServerPicoseconds\":20,\"SourcePicoseconds\":10,\"ServerTimestamp\":\"2024-03-05T06:07:08.123Z\",\"SourceTimestamp\":\"2024-03-05T06:07:08.123Z\",\"Status\":{\"Code\":1083310080}}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Double(2.5)),
                        status: Some(StatusCode::UNCERTAIN_INITIAL_VALUE),
                        source_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        source_picoseconds: Some(10),
                        server_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        server_picoseconds: Some(20),
                    },
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "datavalue/dv_full",
            JsonEncoding::Verbose,
            "{\"UaType\":11,\"Value\":2.5,\"ServerPicoseconds\":20,\"SourcePicoseconds\":10,\"ServerTimestamp\":\"2024-03-05T06:07:08.123Z\",\"SourceTimestamp\":\"2024-03-05T06:07:08.123Z\",\"Status\":{\"Code\":1083310080,\"Symbol\":\"UncertainInitialValue\"}}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Double(2.5)),
                        status: Some(StatusCode::UNCERTAIN_INITIAL_VALUE),
                        source_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        source_picoseconds: Some(10),
                        server_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        server_picoseconds: Some(20),
                    },
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "datavalue/dv_full",
            JsonEncoding::Reversible,
            "{\"Value\":{\"Type\":11,\"Body\":2.5},\"ServerPicoseconds\":20,\"SourcePicoseconds\":10,\"ServerTimestamp\":\"2024-03-05T06:07:08.123Z\",\"SourceTimestamp\":\"2024-03-05T06:07:08.123Z\",\"Status\":1083310080}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Double(2.5)),
                        status: Some(StatusCode::UNCERTAIN_INITIAL_VALUE),
                        source_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        source_picoseconds: Some(10),
                        server_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        server_picoseconds: Some(20),
                    },
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "datavalue/dv_full",
            JsonEncoding::NonReversible,
            "{\"Value\":2.5,\"ServerPicoseconds\":20,\"SourcePicoseconds\":10,\"ServerTimestamp\":\"2024-03-05T06:07:08.123Z\",\"SourceTimestamp\":\"2024-03-05T06:07:08.123Z\",\"Status\":{\"Code\":1083310080,\"Symbol\":\"UncertainInitialValue\"}}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Double(2.5)),
                        status: Some(StatusCode::UNCERTAIN_INITIAL_VALUE),
                        source_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        source_picoseconds: Some(10),
                        server_timestamp: Some(DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap()),
                        server_picoseconds: Some(20),
                    },
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "datavalue/dv_value",
            JsonEncoding::Compact,
            "{\"UaType\":6,\"Value\":7}",
            Box::new(|node| check(&DataValue::new(Variant::Int32(7)), node, JsonEncoding::Compact)),
        ),
        (
            "datavalue/dv_value",
            JsonEncoding::Verbose,
            "{\"UaType\":6,\"Value\":7}",
            Box::new(|node| check(&DataValue::new(Variant::Int32(7)), node, JsonEncoding::Verbose)),
        ),
        (
            "datavalue/dv_value",
            JsonEncoding::Reversible,
            "{\"Value\":{\"Type\":6,\"Body\":7}}",
            Box::new(|node| check(&DataValue::new(Variant::Int32(7)), node, JsonEncoding::Reversible)),
        ),
        (
            "datavalue/dv_value",
            JsonEncoding::NonReversible,
            "{\"Value\":7}",
            Box::new(|node| {
                check(
                    &DataValue::new(Variant::Int32(7)),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "datavalue/dv_bad",
            JsonEncoding::Compact,
            "{\"UaType\":0,\"Status\":{\"Code\":2150891520}}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Empty),
                        ..DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN)
                    },
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "datavalue/dv_bad",
            JsonEncoding::Verbose,
            "{\"UaType\":0,\"Value\":null,\"Status\":{\"Code\":2150891520,\"Symbol\":\"BadNodeIdUnknown\"}}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Empty),
                        ..DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN)
                    },
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "datavalue/dv_bad",
            JsonEncoding::Reversible,
            "{\"Value\":null,\"Status\":2150891520}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Empty),
                        ..DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN)
                    },
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "datavalue/dv_bad",
            JsonEncoding::NonReversible,
            "{\"Value\":null,\"Status\":{\"Code\":2150891520,\"Symbol\":\"BadNodeIdUnknown\"}}",
            Box::new(|node| {
                check(
                    &DataValue {
                        value: Some(Variant::Empty),
                        ..DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN)
                    },
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "eo/ReadRequest",
            JsonEncoding::Compact,
            "{\"UaTypeId\":\"i=629\",\"RequestHeader\":{\"Timestamp\":\"2024-03-05T06:07:08.123Z\",\"RequestHandle\":1,\"ReturnDiagnostics\":0,\"TimeoutHint\":10000},\"MaxAge\":0,\"TimestampsToReturn\":2,\"NodesToRead\":[{\"NodeId\":\"i=2258\",\"AttributeId\":13,\"IndexRange\":null},{\"NodeId\":\"nsu=urn:test:ns1;s=Temp\",\"AttributeId\":13,\"IndexRange\":\"1:2\"}]}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(ReadRequest {
                        request_header: RequestHeader {
                            request_handle: 1,
                            timeout_hint: 10000,
                            timestamp: DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap(),
                            audit_entry_id: "".into(),
                            ..Default::default()
                        },
                        max_age: 0.0,
                        timestamps_to_return: TimestampsToReturn::Both,
                        nodes_to_read: Some(vec![
                            ReadValueId {
                                node_id: NodeId::numeric(0, 2258),
                                attribute_id: 13,
                                ..Default::default()
                            },
                            ReadValueId {
                                node_id: NodeId::string(1, "Temp"),
                                attribute_id: 13,
                                index_range: "1:2".into(),
                                ..Default::default()
                            },
                        ]),
                    }),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "eo/ReadRequest",
            JsonEncoding::Verbose,
            "{\"UaTypeId\":\"i=629\",\"RequestHeader\":{\"AuthenticationToken\":\"i=0\",\"Timestamp\":\"2024-03-05T06:07:08.123Z\",\"RequestHandle\":1,\"ReturnDiagnostics\":0,\"AuditEntryId\":\"\",\"TimeoutHint\":10000,\"AdditionalHeader\":null},\"MaxAge\":0,\"TimestampsToReturn\":2,\"NodesToRead\":[{\"NodeId\":\"i=2258\",\"AttributeId\":13,\"IndexRange\":null,\"DataEncoding\":\"\"},{\"NodeId\":\"nsu=urn:test:ns1;s=Temp\",\"AttributeId\":13,\"IndexRange\":\"1:2\",\"DataEncoding\":\"\"}]}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(ReadRequest {
                        request_header: RequestHeader {
                            request_handle: 1,
                            timeout_hint: 10000,
                            timestamp: DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap(),
                            audit_entry_id: "".into(),
                            ..Default::default()
                        },
                        max_age: 0.0,
                        timestamps_to_return: TimestampsToReturn::Both,
                        nodes_to_read: Some(vec![
                            ReadValueId {
                                node_id: NodeId::numeric(0, 2258),
                                attribute_id: 13,
                                ..Default::default()
                            },
                            ReadValueId {
                                node_id: NodeId::string(1, "Temp"),
                                attribute_id: 13,
                                index_range: "1:2".into(),
                                ..Default::default()
                            },
                        ]),
                    }),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "eo/ReadRequest",
            JsonEncoding::Reversible,
            "{\"TypeId\":{\"Id\":15257},\"Body\":{\"RequestHeader\":{\"AuthenticationToken\":{\"Id\":0},\"Timestamp\":\"2024-03-05T06:07:08.123Z\",\"RequestHandle\":1,\"ReturnDiagnostics\":0,\"AuditEntryId\":\"\",\"TimeoutHint\":10000,\"AdditionalHeader\":null},\"MaxAge\":0,\"TimestampsToReturn\":2,\"NodesToRead\":[{\"NodeId\":{\"Id\":2258},\"AttributeId\":13,\"IndexRange\":null,\"DataEncoding\":{\"Name\":\"\"}},{\"NodeId\":{\"Id\":\"Temp\",\"IdType\":1,\"Namespace\":1},\"AttributeId\":13,\"IndexRange\":\"1:2\",\"DataEncoding\":{\"Name\":\"\"}}]}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(ReadRequest {
                        request_header: RequestHeader {
                            request_handle: 1,
                            timeout_hint: 10000,
                            timestamp: DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap(),
                            audit_entry_id: "".into(),
                            ..Default::default()
                        },
                        max_age: 0.0,
                        timestamps_to_return: TimestampsToReturn::Both,
                        nodes_to_read: Some(vec![
                            ReadValueId {
                                node_id: NodeId::numeric(0, 2258),
                                attribute_id: 13,
                                ..Default::default()
                            },
                            ReadValueId {
                                node_id: NodeId::string(1, "Temp"),
                                attribute_id: 13,
                                index_range: "1:2".into(),
                                ..Default::default()
                            },
                        ]),
                    }),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "eo/ReadRequest",
            JsonEncoding::NonReversible,
            "{\"RequestHeader\":{\"AuthenticationToken\":{\"Id\":0},\"Timestamp\":\"2024-03-05T06:07:08.123Z\",\"RequestHandle\":1,\"ReturnDiagnostics\":0,\"AuditEntryId\":\"\",\"TimeoutHint\":10000,\"AdditionalHeader\":null},\"MaxAge\":0,\"TimestampsToReturn\":2,\"NodesToRead\":[{\"NodeId\":{\"Id\":2258},\"AttributeId\":13,\"IndexRange\":null,\"DataEncoding\":{\"Name\":\"\"}},{\"NodeId\":{\"Id\":\"Temp\",\"IdType\":1,\"Namespace\":1},\"AttributeId\":13,\"IndexRange\":\"1:2\",\"DataEncoding\":{\"Name\":\"\"}}]}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(ReadRequest {
                        request_header: RequestHeader {
                            request_handle: 1,
                            timeout_hint: 10000,
                            timestamp: DateTime::parse_iso8601("2024-03-05T06:07:08.123Z").unwrap(),
                            audit_entry_id: "".into(),
                            ..Default::default()
                        },
                        max_age: 0.0,
                        timestamps_to_return: TimestampsToReturn::Both,
                        nodes_to_read: Some(vec![
                            ReadValueId {
                                node_id: NodeId::numeric(0, 2258),
                                attribute_id: 13,
                                ..Default::default()
                            },
                            ReadValueId {
                                node_id: NodeId::string(1, "Temp"),
                                attribute_id: 13,
                                index_range: "1:2".into(),
                                ..Default::default()
                            },
                        ]),
                    }),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "eo/EUInformation",
            JsonEncoding::Compact,
            "{\"UaTypeId\":\"i=887\",\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":{\"Text\":\"°C\"},\"Description\":{\"Text\":\"degree Celsius\",\"Locale\":\"en\"}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "eo/EUInformation",
            JsonEncoding::Verbose,
            "{\"UaTypeId\":\"i=887\",\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":{\"Text\":\"°C\"},\"Description\":{\"Text\":\"degree Celsius\",\"Locale\":\"en\"}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "eo/EUInformation",
            JsonEncoding::Reversible,
            "{\"TypeId\":{\"Id\":15376},\"Body\":{\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":{\"Text\":\"°C\"},\"Description\":{\"Text\":\"degree Celsius\",\"Locale\":\"en\"}}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "eo/EUInformation",
            JsonEncoding::NonReversible,
            "{\"NamespaceUri\":\"http://www.opcfoundation.org/UA/units/un/cefact\",\"UnitId\":4408652,\"DisplayName\":\"°C\",\"Description\":\"degree Celsius\"}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(EUInformation {
                        namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact".into(),
                        unit_id: 4408652,
                        display_name: LocalizedText::text("°C"),
                        description: LocalizedText::new("en", "degree Celsius"),
                    }),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "eo/Argument",
            JsonEncoding::Compact,
            "{\"UaTypeId\":\"i=296\",\"Name\":\"x\",\"DataType\":\"i=11\",\"ValueRank\":-1,\"Description\":{\"Text\":\"an arg\"}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(Argument {
                        name: "x".into(),
                        data_type: NodeId::numeric(0, 11),
                        value_rank: -1,
                        array_dimensions: Some(vec![]),
                        description: LocalizedText::text("an arg"),
                    }),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "eo/Argument",
            JsonEncoding::Verbose,
            "{\"UaTypeId\":\"i=296\",\"Name\":\"x\",\"DataType\":\"i=11\",\"ValueRank\":-1,\"ArrayDimensions\":[],\"Description\":{\"Text\":\"an arg\"}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(Argument {
                        name: "x".into(),
                        data_type: NodeId::numeric(0, 11),
                        value_rank: -1,
                        array_dimensions: Some(vec![]),
                        description: LocalizedText::text("an arg"),
                    }),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "eo/Argument",
            JsonEncoding::Reversible,
            "{\"TypeId\":{\"Id\":15081},\"Body\":{\"Name\":\"x\",\"DataType\":{\"Id\":11},\"ValueRank\":-1,\"ArrayDimensions\":[],\"Description\":{\"Text\":\"an arg\"}}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(Argument {
                        name: "x".into(),
                        data_type: NodeId::numeric(0, 11),
                        value_rank: -1,
                        array_dimensions: Some(vec![]),
                        description: LocalizedText::text("an arg"),
                    }),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "eo/Argument",
            JsonEncoding::NonReversible,
            "{\"Name\":\"x\",\"DataType\":{\"Id\":11},\"ValueRank\":-1,\"ArrayDimensions\":[],\"Description\":\"an arg\"}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(Argument {
                        name: "x".into(),
                        data_type: NodeId::numeric(0, 11),
                        value_rank: -1,
                        array_dimensions: Some(vec![]),
                        description: LocalizedText::text("an arg"),
                    }),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
        (
            "eo/BrowseDescription",
            JsonEncoding::Compact,
            "{\"UaTypeId\":\"i=514\",\"NodeId\":\"i=85\",\"BrowseDirection\":1,\"ReferenceTypeId\":\"i=33\",\"IncludeSubtypes\":true,\"NodeClassMask\":3,\"ResultMask\":63}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(BrowseDescription {
                        node_id: NodeId::numeric(0, 85),
                        browse_direction: BrowseDirection::Inverse,
                        reference_type_id: NodeId::numeric(0, 33),
                        include_subtypes: true,
                        node_class_mask: 3,
                        result_mask: 63,
                    }),
                    node,
                    JsonEncoding::Compact,
                )
            }),
        ),
        (
            "eo/BrowseDescription",
            JsonEncoding::Verbose,
            "{\"UaTypeId\":\"i=514\",\"NodeId\":\"i=85\",\"BrowseDirection\":1,\"ReferenceTypeId\":\"i=33\",\"IncludeSubtypes\":true,\"NodeClassMask\":3,\"ResultMask\":63}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(BrowseDescription {
                        node_id: NodeId::numeric(0, 85),
                        browse_direction: BrowseDirection::Inverse,
                        reference_type_id: NodeId::numeric(0, 33),
                        include_subtypes: true,
                        node_class_mask: 3,
                        result_mask: 63,
                    }),
                    node,
                    JsonEncoding::Verbose,
                )
            }),
        ),
        (
            "eo/BrowseDescription",
            JsonEncoding::Reversible,
            "{\"TypeId\":{\"Id\":15180},\"Body\":{\"NodeId\":{\"Id\":85},\"BrowseDirection\":1,\"ReferenceTypeId\":{\"Id\":33},\"IncludeSubtypes\":true,\"NodeClassMask\":3,\"ResultMask\":63}}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(BrowseDescription {
                        node_id: NodeId::numeric(0, 85),
                        browse_direction: BrowseDirection::Inverse,
                        reference_type_id: NodeId::numeric(0, 33),
                        include_subtypes: true,
                        node_class_mask: 3,
                        result_mask: 63,
                    }),
                    node,
                    JsonEncoding::Reversible,
                )
            }),
        ),
        (
            "eo/BrowseDescription",
            JsonEncoding::NonReversible,
            "{\"NodeId\":{\"Id\":85},\"BrowseDirection\":1,\"ReferenceTypeId\":{\"Id\":33},\"IncludeSubtypes\":true,\"NodeClassMask\":3,\"ResultMask\":63}",
            Box::new(|node| {
                check(
                    &ExtensionObject::from_value(BrowseDescription {
                        node_id: NodeId::numeric(0, 85),
                        browse_direction: BrowseDirection::Inverse,
                        reference_type_id: NodeId::numeric(0, 33),
                        include_subtypes: true,
                        node_class_mask: 3,
                        result_mask: 63,
                    }),
                    node,
                    JsonEncoding::NonReversible,
                )
            }),
        ),
    ]
}
