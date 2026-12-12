//! Golden vectors for the pure projection: checked-in core snapshots
//! with their expected view models, regenerated only on purpose
//! (docs/design-view-model.md step 1).

use serde::Deserialize;
use tunlion_view::{project, CoreSnapshot};

#[derive(Deserialize)]
struct Vector {
    name: String,
    now: u64,
    snapshot: CoreSnapshot,
    expected: serde_json::Value,
}

#[test]
fn golden_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/view_model_v1.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let vectors: Vec<Vector> = serde_json::from_str(&raw).expect("vectors parse");
    assert!(!vectors.is_empty(), "no vectors");
    for v in &vectors {
        let model = project(&v.snapshot, v.now);
        let got = serde_json::to_value(&model).expect("model serializes");
        assert_eq!(got, v.expected, "vector {} (now={})", v.name, v.now);
    }
}
