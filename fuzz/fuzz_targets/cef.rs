//! The CEF body parser on its own, so the fuzzer does not have to find a valid
//! syslog header first.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let line = format!("CEF:0|{data}");
    if let Some(cef) = siem_parser::cef::parse(&line) {
        assert!(cef.severity.is_none_or(|s| s <= 10));
        // Unescaping only removes characters; output can never outgrow the input.
        let size: usize = cef.extension.iter().map(|(k, v)| k.len() + v.len()).sum();
        assert!(size <= line.len());
    }
});
