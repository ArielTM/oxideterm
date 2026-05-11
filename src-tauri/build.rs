fn main() {
    // Ensure resource directories exist so tauri_build doesn't fail on a fresh clone.
    // These are populated by CI for release builds; empty dirs are fine for dev.
    let _ = std::fs::create_dir_all("cli-bin");
    let _ = std::fs::create_dir_all("agents");

    // Expose the proxy_bridge binary path to lib tests via env!().
    // CARGO_BIN_EXE_* is only auto-set for integration tests (tests/ dir);
    // we emit it ourselves so that ssh::proxy_command_integration_tests (a lib
    // test module) can locate the binary at compile time.
    //
    // OUT_DIR looks like: <workspace>/src-tauri/target/<profile>/build/<pkg>-<hash>/out
    // Walking up 3 levels gets us to target/<profile>.
    let out_dir = std::env::var("OUT_DIR").unwrap_or_default();
    let profile_dir = std::path::PathBuf::from(&out_dir)
        .ancestors()
        .nth(3)
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("target/debug"));

    let bin_name = if cfg!(windows) { "proxy_bridge.exe" } else { "proxy_bridge" };
    let bin_path = profile_dir.join(bin_name);
    println!("cargo:rustc-env=CARGO_BIN_EXE_proxy_bridge={}", bin_path.display());

    tauri_build::build()
}
