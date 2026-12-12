//! Independent validation of the golden outputs against the checked-in
//! JSON Schema, plus negative mutations the schema must reject. The
//! producer omits absent optional fields (`rttMs`, `lastSeen`,
//! `membership`); explicit null is designed only for the unnamed
//! device's `label`.

use serde_json::{json, Value};

fn validator() -> jsonschema::Validator {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/view-model-v1.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let schema: Value = serde_json::from_str(&raw).expect("schema parses");
    jsonschema::validator_for(&schema).expect("schema compiles")
}

fn goldens() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/view_model_v1.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let vectors: Vec<Value> = serde_json::from_str(&raw).expect("vectors parse");
    assert!(!vectors.is_empty(), "no vectors");
    vectors.iter().map(|v| v["expected"].clone()).collect()
}

#[test]
fn every_golden_output_validates_against_the_checked_in_schema() {
    let validate = validator();
    for expected in goldens() {
        validate.validate(&expected).expect("golden output must validate");
    }
}

fn first_device() -> Value {
    goldens()
        .into_iter()
        .find(|g| !g["devices"].as_array().unwrap().is_empty())
        .expect("a golden with a device")
}

#[test]
fn mutations_the_schema_must_reject() {
    let validate = validator();
    let base = first_device();
    let mutations: Vec<(&str, Value)> = vec![
        ("internal state word", {
            let mut m = base.clone();
            m["devices"][0]["state"] = json!("up");
            m
        }),
        ("garbage state word", {
            let mut m = base.clone();
            m["devices"][0]["state"] = json!("garbage");
            m
        }),
        ("garbage route kind", {
            let mut m = base.clone();
            m["devices"][0]["route"] = json!({"kind": "wifi"});
            m
        }),
        ("whitespace route interface", {
            let mut m = base.clone();
            m["devices"][0]["route"] = json!({"kind": "direct", "interface": " "});
            m
        }),
        ("prose not-reached state", {
            let mut m = base.clone();
            m["devices"][0]["state"] = json!("not reached yet");
            m
        }),
        ("future version", {
            let mut m = base.clone();
            m["v"] = json!(2);
            m
        }),
        ("null rttMs", {
            let mut m = base.clone();
            m["devices"][0]["rttMs"] = Value::Null;
            m
        }),
        ("null lastSeen", {
            let mut m = base.clone();
            m["devices"][0]["lastSeen"] = Value::Null;
            m
        }),
        ("null membership", {
            let mut m = base.clone();
            m["devices"][0]["membership"] = Value::Null;
            m
        }),
        ("short non-hex key", {
            let mut m = base.clone();
            m["devices"][0]["ref"]["key"] = json!("xyz");
            m
        }),
        ("extra field on ref", {
            let mut m = base.clone();
            m["devices"][0]["ref"]["shortKey"] = json!("key 0001 0203");
            m
        }),
        ("extra top-level field", {
            let mut m = base.clone();
            m["surprise"] = json!(true);
            m
        }),
        ("missing ref label", {
            let mut m = base.clone();
            m["devices"][0]["ref"].as_object_mut().expect("ref object").remove("label");
            m
        }),
    ];
    for (name, mutant) in &mutations {
        assert!(
            validate.validate(mutant).is_err(),
            "mutation `{name}` must fail schema validation"
        );
    }
}

fn has_hex_run_at_least(s: &str, n: usize) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_hexdigit() {
            run += 1;
            if run >= n {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// No string field except a device reference's own `key` may carry a
/// run of 16 or more hex digits (the no-raw-key-on-a-surface rule).
#[test]
fn no_hex_run_outside_ref_key_in_golden_outputs() {
    fn walk(v: &Value, in_ref_key: bool, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    walk(val, k == "key", out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, in_ref_key, out);
                }
            }
            Value::String(s) => {
                if !in_ref_key && has_hex_run_at_least(s, 16) {
                    out.push(s.clone());
                }
            }
            _ => {}
        }
    }
    let mut bad = Vec::new();
    for expected in goldens() {
        walk(&expected, false, &mut bad);
    }
    assert!(bad.is_empty(), "hex runs outside ref.key: {bad:?}");
}
