#![forbid(unsafe_code)]

fn main() {
    if std::env::var_os("CARGO_FEATURE_TEST_SUPPORT").is_some()
        && std::env::var("PROFILE").as_deref() != Ok("debug")
    {
        panic!("test-support is prohibited in release/profiling/small builds");
    }
    println!("cargo:rerun-if-env-changed=HYRAX_BUILD_SHA");
    let sha = std::env::var("HYRAX_BUILD_SHA").unwrap_or_else(|_| "source-archive".into());
    let safe: String = sha
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(64)
        .collect();
    println!("cargo:rustc-env=HYRAX_BUILD_SHA={safe}");
}
