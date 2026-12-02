// The popover's .slint, with desktop/ui-slint (tokens and components) as
// the `@tunlion` library, so the app window can share it later.
fn main() {
    let lib = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui-slint/index.slint");
    println!("cargo:rerun-if-changed=../ui-slint");
    let config = slint_build::CompilerConfiguration::new().with_library_paths(std::collections::HashMap::from([("tunlion".to_string(), lib)]));
    slint_build::compile_with_config("ui/popover.slint", config).expect("ui/popover.slint");
}
