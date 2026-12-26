#![no_main]
use hyrax::config::ProjectConfig;

libfuzzer_sys::fuzz_target!(|text: &str| {
    if let Ok(config) = toml::from_str::<ProjectConfig>(text)
        && config.validate().is_ok()
    {
        config.policy_hash().expect("a valid config has a hash");
    }
});
