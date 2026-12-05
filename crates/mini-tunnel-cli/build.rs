use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=MINI_TUNNEL_BUILD_ID");

    let build_metadata = env::var("MINI_TUNNEL_BUILD_ID")
        .ok()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|build_id| format!("run.{build_id}"))
        .unwrap_or_else(|| "local".to_owned());
    let version = env::var("CARGO_PKG_VERSION").expect("Cargo provides the package version");
    println!("cargo:rustc-env=MINI_TUNNEL_CLI_VERSION={version}+{build_metadata}");
}
