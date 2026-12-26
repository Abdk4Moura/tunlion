//! A direct link writes data one way: `write_data_frame`, on the lane of the
//! frame's own L2 stream (`lane::frame_lane(sid, ..)`, `Lane::Data(sid)`),
//! which `lane_stream` turns into that stream's QUIC stream. A data lane
//! cannot be named without its stream (the type has no such variant), and no
//! other function writes a data frame's header or opens a data stream, so no
//! path can reach a lane without a stream again (the upgrade hook's did, and
//! every write on it failed).

const DIRECT: &str = "crates/filament-transport/src/direct.rs";

/// Lines of `text` that contain `needle` outside the functions `allowed`.
fn outside(text: &str, needle: &str, allowed: &[&str]) -> Vec<String> {
    let body = tunlion_source_scan::production_keeping_lines(text);
    let spans = tunlion_source_scan::fn_spans(&body);
    body.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//") && l.contains(needle))
        .filter(|(i, _)| {
            !tunlion_source_scan::enclosing_fn(&spans, *i).is_some_and(|f| allowed.contains(&f.name.as_str()))
        })
        .map(|(i, l)| format!("{DIRECT}:{}: {}", i + 1, l.trim()))
        .collect()
}

#[test]
fn a_data_frame_is_written_only_on_its_streams_lane() {
    let text = tunlion_source_scan::workspace_read(DIRECT);
    let mut hits = outside(&text, "= KIND_DATA;", &["write_data_frame"]);
    hits.extend(outside(&text, ".data_stream(", &["lane_stream"]));
    hits.extend(outside(&text, "Lane::Data(", &["lane_stream", "write_data_lane_control"]));
    assert!(
        hits.is_empty(),
        "a data frame is written only by `write_data_frame`, on `frame_lane(sid, ..)`, and a lane becomes a stream only in `lane_stream`: {hits:#?}"
    );
}
