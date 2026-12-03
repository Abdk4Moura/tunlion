// The popover's and the window's .slint (ui/app.slint exports both), with
// desktop/ui-slint (tokens and components) as the `@tunlion` library.
fn main() {
    // Read when the script runs, not baked in when it is compiled: a build
    // script reused from a target dir built at another path would otherwise
    // compile that path's components.
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let lib = std::path::Path::new(&dir).join("../ui-slint/index.slint");
    println!("cargo:rerun-if-changed=../ui-slint");
    let config = slint_build::CompilerConfiguration::new().with_library_paths(std::collections::HashMap::from([("tunlion".to_string(), lib)]));
    slint_build::compile_with_config("ui/app.slint", config).expect("ui/app.slint");
}
