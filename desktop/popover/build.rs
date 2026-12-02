// The popover's and the window's .slint (ui/app.slint exports both), with
// desktop/ui-slint (tokens and components) as the `@tunlion` library.
fn main() {
    let lib = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ui-slint/index.slint");
    println!("cargo:rerun-if-changed=../ui-slint");
    let config = slint_build::CompilerConfiguration::new().with_library_paths(std::collections::HashMap::from([("tunlion".to_string(), lib)]));
    slint_build::compile_with_config("ui/app.slint", config).expect("ui/app.slint");
}
