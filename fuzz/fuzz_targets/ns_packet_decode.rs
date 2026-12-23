#![no_main]
use libfuzzer_sys::fuzz_target;

// Untrusted wire bytes: no panics; accepted packets re-encode to the identical bytes (canonical form).
fuzz_target!(|data: &[u8]| {
    if let Ok(p) = ns_protocol::packet::Packet::decode(data) {
        assert_eq!(p.encode(), data);
    }
    let _ = ns_protocol::identity::IdentityCard::decode(data);
    let _ = ns_protocol::prekeys::PrekeyBundle::decode(data);
});
