#![no_main]
use libfuzzer_sys::fuzz_target;

// Persisted-state parsers must reject corrupt input without panicking.
fuzz_target!(|data: &[u8]| {
    let _ = ns_protocol::session::Session::from_bytes(data);
    let _ = ns_protocol::ratchet::Ratchet::from_bytes(data);
    let _ = ns_protocol::prekeys::PrekeyStore::from_bytes(data);
    let _ = ns_protocol::identity::Identity::from_secret_bytes(data);
});
