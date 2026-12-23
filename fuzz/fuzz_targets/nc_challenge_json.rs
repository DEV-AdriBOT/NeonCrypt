#![no_main]
use libfuzzer_sys::fuzz_target;

// Parsing untrusted challenge packages must never panic, and anything accepted must re-validate.
fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(p) = nc_research::challenge::ChallengePackage::from_json(s) {
            p.validate().expect("accepted package must validate");
            let again = nc_research::challenge::ChallengePackage::from_json(&p.to_json()).unwrap();
            assert_eq!(p, again);
        }
    }
});
