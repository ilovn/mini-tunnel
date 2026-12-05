use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=MINI_TUNNEL_BUILD_ID");
    println!("cargo:rerun-if-env-changed=MINI_TUNNEL_SOURCE_COMMIT");

    let build_id = env::var("MINI_TUNNEL_BUILD_ID").ok().inspect(|value| {
        assert!(
            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
            "MINI_TUNNEL_BUILD_ID must contain only decimal digits"
        );
    });
    let source_commit = env::var("MINI_TUNNEL_SOURCE_COMMIT").ok().inspect(|value| {
        assert!(
            (value.len() == 40 || value.len() == 64)
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "MINI_TUNNEL_SOURCE_COMMIT must be a full lowercase hexadecimal commit ID"
        );
    });
    let build_metadata = match (build_id, source_commit) {
        (Some(run_id), Some(commit)) => format!("run.{run_id}.commit.{commit}"),
        (Some(run_id), None) => format!("run.{run_id}.local"),
        (None, Some(commit)) => format!("commit.{commit}"),
        (None, None) => "local".to_owned(),
    };
    let version = env::var("CARGO_PKG_VERSION").expect("Cargo provides the package version");
    println!("cargo:rustc-env=MINI_TUNNEL_CLI_VERSION={version}+{build_metadata}");
}
