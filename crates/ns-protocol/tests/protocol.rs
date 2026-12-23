use ns_protocol::identity::*;
use ns_protocol::packet::*;
use ns_protocol::prekeys::*;
use ns_protocol::ratchet::*;
use ns_protocol::session::*;
use ns_protocol::Error;
use proptest::prelude::*;

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

struct Party {
    id: Identity,
    keys: PrekeyStore,
}

fn party(name: &str) -> Party {
    let id = Identity::generate(name, NOW).unwrap();
    let mut keys = PrekeyStore::default();
    keys.rotate(NOW).unwrap();
    Party { id, keys }
}

fn bundle(p: &Party) -> PrekeyBundle {
    PrekeyBundle::build(&p.id, p.keys.current.as_ref().unwrap(), 30 * DAY).unwrap()
}

fn initial(p: Packet) -> InitialMessage {
    match p {
        Packet::Initial(i) => i,
        o => panic!("expected initial, got {:?}", o.label()),
    }
}

/// Alice -> Bob first message; returns both sessions.
fn handshake() -> (Party, Party, Session, Session) {
    let alice = party("alice");
    let bob = party("bob");
    let mut sa = Session::initiate(&alice.id, &bundle(&bob), NOW).unwrap();
    let pkt = sa.encrypt(b"hello bob").unwrap();
    let (sb, pt) = Session::respond(&bob.id, &bob.keys, &initial(pkt), NOW).unwrap();
    assert_eq!(pt, b"hello bob");
    (alice, bob, sa, sb)
}

#[test]
fn identity_card_roundtrip_and_tamper() {
    let id = Identity::generate("alice", NOW).unwrap();
    let enc = id.card.encode();
    let dec = IdentityCard::decode(&enc).unwrap();
    assert_eq!(dec, id.card);
    assert_eq!(dec.fingerprint_display().split(' ').count(), 8);
    for pos in [0, 5, 20, 100, 2700, enc.len() - 10] {
        let mut bad = enc.clone();
        bad[pos] ^= 1;
        assert!(IdentityCard::decode(&bad).is_err(), "tamper at {pos}");
    }
    assert!(IdentityCard::decode(&enc[..enc.len() - 1]).is_err());
    let mut extra = enc.clone();
    extra.push(0);
    assert!(IdentityCard::decode(&extra).is_err());
}

#[test]
fn identity_secret_serialization_roundtrip() {
    let id = Identity::generate("alice", NOW).unwrap();
    let id2 = Identity::from_secret_bytes(&id.to_secret_bytes()).unwrap();
    assert_eq!(id.card, id2.card);
    assert!(Identity::from_secret_bytes(&[1, 2, 3]).is_err());
}

#[test]
fn fingerprints_differ_and_normalize() {
    let a = Identity::generate("a", NOW).unwrap();
    let b = Identity::generate("a", NOW).unwrap();
    assert_ne!(a.card.fingerprint(), b.card.fingerprint());
    let shown = a.card.fingerprint_display();
    assert_eq!(
        normalize_fingerprint(&shown.to_uppercase()),
        normalize_fingerprint(&shown)
    );
}

#[test]
fn bundle_validation() {
    let bob = party("bob");
    let b = bundle(&bob);
    assert_eq!(PrekeyBundle::decode(&b.encode()).unwrap(), b);
    b.check_valid_at(NOW + DAY).unwrap();
    assert!(b.check_valid_at(NOW + 31 * DAY).is_err(), "expired");
    assert!(
        b.check_valid_at(NOW - 3 * DAY).is_err(),
        "dated in the future"
    );
    let enc = b.encode();
    for pos in [10usize, 7500, 7600, 9300, enc.len() - 5] {
        let mut bad = enc.clone();
        bad[pos] ^= 1;
        assert!(PrekeyBundle::decode(&bad).is_err(), "tamper at {pos}");
    }
    let alice = party("alice");
    assert!(Session::initiate(&alice.id, &b, NOW + 40 * DAY).is_err());
}

#[test]
fn conversation_flow() {
    let (_a, _b, mut sa, mut sb) = handshake();
    // Bob has now received once, so he can reply.
    assert!(sb.can_send());
    let r1 = sb.encrypt(b"hi alice").unwrap();
    assert!(matches!(r1, Packet::Message(_)));
    assert_eq!(sa.decrypt(&r1).unwrap(), b"hi alice");
    assert!(!sa.awaiting_ack(), "ack clears pending handshake");
    // Alice now sends plain messages.
    for i in 0..5 {
        let m = sa.encrypt(format!("msg {i}").as_bytes()).unwrap();
        assert!(matches!(m, Packet::Message(_)));
        assert_eq!(sb.decrypt(&m).unwrap(), format!("msg {i}").as_bytes());
        let m = sb.encrypt(b"pong").unwrap();
        assert_eq!(sa.decrypt(&m).unwrap(), b"pong");
    }
}

#[test]
fn replay_is_rejected() {
    let (_a, _b, mut sa, mut sb) = handshake();
    let r = sb.encrypt(b"reply").unwrap();
    assert!(sa.decrypt(&r).is_ok());
    assert_eq!(sa.decrypt(&r).unwrap_err(), Error::Replay);
    let m = sa.encrypt(b"x").unwrap();
    assert!(sb.decrypt(&m).is_ok());
    assert_eq!(sb.decrypt(&m).unwrap_err(), Error::Replay);
}

#[test]
fn replayed_initial_message_is_rejected_by_existing_session() {
    let alice = party("alice");
    let bob = party("bob");
    let mut sa = Session::initiate(&alice.id, &bundle(&bob), NOW).unwrap();
    let pkt = sa.encrypt(b"first").unwrap();
    let (mut sb, _) = Session::respond(&bob.id, &bob.keys, &initial(pkt.clone()), NOW).unwrap();
    assert_eq!(sb.decrypt(&pkt).unwrap_err(), Error::Replay);
}

#[test]
fn out_of_order_and_skipped_keys() {
    let (_a, _b, mut sa, mut sb) = handshake();
    let reply = sb.encrypt(b"r").unwrap();
    sa.decrypt(&reply).unwrap();
    let m: Vec<Packet> = (0..4)
        .map(|i| sa.encrypt(&[i as u8; 10]).unwrap())
        .collect();
    assert_eq!(sb.decrypt(&m[2]).unwrap(), [2u8; 10]);
    assert_eq!(sb.skipped_keys(), 2);
    assert_eq!(sb.decrypt(&m[0]).unwrap(), [0u8; 10]);
    assert_eq!(sb.decrypt(&m[3]).unwrap(), [3u8; 10]);
    assert_eq!(sb.decrypt(&m[1]).unwrap(), [1u8; 10]);
    assert_eq!(sb.skipped_keys(), 0);
    assert_eq!(sb.decrypt(&m[1]).unwrap_err(), Error::Replay);
}

#[test]
fn initial_message_delivered_after_later_ones() {
    // Alice sends two messages before any reply; both carry the handshake, so Bob
    // can start from either.
    let alice = party("alice");
    let bob = party("bob");
    let mut sa = Session::initiate(&alice.id, &bundle(&bob), NOW).unwrap();
    let m1 = sa.encrypt(b"one").unwrap();
    let m2 = sa.encrypt(b"two").unwrap();
    let (mut sb, pt) = Session::respond(&bob.id, &bob.keys, &initial(m2), NOW).unwrap();
    assert_eq!(pt, b"two");
    assert_eq!(sb.decrypt(&m1).unwrap(), b"one");
}

#[test]
fn tampering_rejected_and_state_not_corrupted() {
    let (_a, _b, mut sa, mut sb) = handshake();
    let reply = sb.encrypt(b"r").unwrap();
    sa.decrypt(&reply).unwrap();
    let m = sa.encrypt(b"secret").unwrap();
    let Packet::Message(mut inner) = m.clone() else {
        panic!()
    };
    inner.ciphertext[0] ^= 1;
    assert!(sb.decrypt(&Packet::Message(inner)).is_err());
    let Packet::Message(mut inner) = m.clone() else {
        panic!()
    };
    inner.header.n ^= 1;
    assert!(sb.decrypt(&Packet::Message(inner)).is_err());
    let Packet::Message(mut inner) = m.clone() else {
        panic!()
    };
    inner.header.dh[0] ^= 1;
    assert!(sb.decrypt(&Packet::Message(inner)).is_err());
    // The genuine message still works: failed attempts did not advance state.
    assert_eq!(sb.decrypt(&m).unwrap(), b"secret");
}

#[test]
fn too_many_skipped_rejected() {
    let (_a, _b, mut sa, mut sb) = handshake();
    sa.decrypt(&sb.encrypt(b"r").unwrap()).unwrap();
    let mut last = None;
    for _ in 0..(MAX_SKIP + 2) {
        last = Some(sa.encrypt(b"x").unwrap());
    }
    assert_eq!(
        sb.decrypt(&last.unwrap()).unwrap_err(),
        Error::TooManySkipped
    );
}

#[test]
fn responder_cannot_send_before_receiving() {
    let bob_secret = ns_core::x25519::Secret::generate().unwrap();
    let mut fresh = Ratchet::init_responder(&[1u8; 32], bob_secret, Vec::new());
    assert!(!fresh.can_send());
    assert_eq!(fresh.encrypt(b"x").unwrap_err(), Error::NoSendingChain);
    // After a real handshake the responder has received once and may reply.
    let (_a, _b, sa, sb) = handshake();
    assert!(sa.can_send() && sb.can_send());
}

#[test]
fn wrong_recipient_cannot_decrypt() {
    let alice = party("alice");
    let bob = party("bob");
    let eve = party("eve");
    let mut sa = Session::initiate(&alice.id, &bundle(&bob), NOW).unwrap();
    let pkt = sa.encrypt(b"for bob only").unwrap();
    assert!(Session::respond(&eve.id, &eve.keys, &initial(pkt), NOW).is_err());
}

#[test]
fn identity_substitution_in_initial_message_fails() {
    // Mallory replaces the sender card with her own: DH1 differs, AEAD fails.
    let alice = party("alice");
    let bob = party("bob");
    let mallory = party("mallory");
    let mut sa = Session::initiate(&alice.id, &bundle(&bob), NOW).unwrap();
    let mut init = initial(sa.encrypt(b"x").unwrap());
    init.sender = mallory.id.card.clone();
    assert!(Session::respond(&bob.id, &bob.keys, &init, NOW).is_err());
}

#[test]
fn handshake_field_tampering_fails() {
    let alice = party("alice");
    let bob = party("bob");
    let mut sa = Session::initiate(&alice.id, &bundle(&bob), NOW).unwrap();
    let good = initial(sa.encrypt(b"x").unwrap());
    let mut a = good.clone();
    a.handshake.kem_ct[5] ^= 1;
    assert!(Session::respond(&bob.id, &bob.keys, &a, NOW).is_err());
    let mut b = good.clone();
    b.handshake.ephemeral[0] ^= 1;
    assert!(Session::respond(&bob.id, &bob.keys, &b, NOW).is_err());
    let mut c = good.clone();
    c.handshake.spk_id ^= 1;
    assert_eq!(
        Session::respond(&bob.id, &bob.keys, &c, NOW).err(),
        Some(Error::UnknownPrekey)
    );
    assert!(Session::respond(&bob.id, &bob.keys, &good, NOW).is_ok());
}

#[test]
fn prekey_rotation_and_purge() {
    let alice = party("alice");
    let mut bob = party("bob");
    let old_bundle = bundle(&bob);
    bob.keys.rotate(NOW + 1).unwrap();
    // In-flight message to the retired prekey still works...
    let mut sa = Session::initiate(&alice.id, &old_bundle, NOW).unwrap();
    let pkt = sa.encrypt(b"late").unwrap();
    assert!(Session::respond(&bob.id, &bob.keys, &initial(pkt.clone()), NOW).is_ok());
    // ...until retired keys are purged (forward secrecy for the first flight).
    assert_eq!(bob.keys.purge_retired(), 1);
    assert_eq!(
        Session::respond(&bob.id, &bob.keys, &initial(pkt), NOW).err(),
        Some(Error::UnknownPrekey)
    );
}

#[test]
fn state_persistence_roundtrip_mid_conversation() {
    let (_a, _b, mut sa, mut sb) = handshake();
    sa.decrypt(&sb.encrypt(b"r").unwrap()).unwrap();
    let m1 = sa.encrypt(b"before save").unwrap();
    let m2 = sa.encrypt(b"also before").unwrap();
    sb.decrypt(&m2).unwrap(); // leaves a skipped key
    let mut sa2 = Session::from_bytes(&sa.to_bytes()).unwrap();
    let mut sb2 = Session::from_bytes(&sb.to_bytes()).unwrap();
    assert_eq!(sb2.decrypt(&m1).unwrap(), b"before save");
    let m3 = sa2.encrypt(b"after restore").unwrap();
    assert_eq!(sb2.decrypt(&m3).unwrap(), b"after restore");
    assert!(Session::from_bytes(&sa.to_bytes()[..50]).is_err());
}

#[test]
fn padding_hides_exact_length_and_roundtrips_edge_sizes() {
    let (_a, _b, mut sa, mut sb) = handshake();
    sa.decrypt(&sb.encrypt(b"r").unwrap()).unwrap();
    let mut lens = std::collections::HashSet::new();
    for n in [0usize, 1, 254, 255, 256, 257, 1000] {
        let msg = vec![7u8; n];
        let p = sa.encrypt(&msg).unwrap();
        let Packet::Message(m) = &p else { panic!() };
        lens.insert(m.ciphertext.len());
        assert_eq!(sb.decrypt(&p).unwrap(), msg);
    }
    assert!(
        lens.len() < 7,
        "different plaintext lengths share ciphertext sizes"
    );
    assert_eq!(
        sa.encrypt(&vec![0u8; MAX_PLAINTEXT + 1]).unwrap_err(),
        Error::TooLarge
    );
}

#[test]
fn packet_armor_roundtrip_and_rejects_garbage() {
    let (_a, _b, mut sa, mut sb) = handshake();
    sa.decrypt(&sb.encrypt(b"r").unwrap()).unwrap();
    let p = sa.encrypt(b"armored").unwrap();
    let text = p.to_armor();
    assert!(text.starts_with("-----BEGIN NEONSECURE MESSAGE-----"));
    assert_eq!(Packet::from_armor(&text).unwrap(), p);
    assert!(Packet::from_armor(&text.replace("MESSAGE", "IDENTITY")).is_err());
    assert!(Packet::from_armor("garbage").is_err());
    assert!(Packet::from_armor(&format!("{text}{text}")).is_err());
    assert!(Packet::from_armor(&text.replace("A", "!")).is_err());
}

#[test]
fn ratchet_header_is_authenticated_in_ad() {
    // Same message under a different session AD must not decrypt.
    let sk = [9u8; 32];
    let bob_secret = ns_core::x25519::Secret::generate().unwrap();
    let mut a = Ratchet::init_initiator(&sk, bob_secret.public(), b"ad-1".to_vec()).unwrap();
    let mut b_ok = Ratchet::init_responder(&sk, bob_secret.clone(), b"ad-1".to_vec());
    let mut b_bad = Ratchet::init_responder(&sk, bob_secret, b"ad-2".to_vec());
    let (h, ct) = a.encrypt(b"x").unwrap();
    assert!(b_bad.decrypt(&h, &ct).is_err());
    assert_eq!(b_ok.decrypt(&h, &ct).unwrap(), b"x");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn decoders_never_panic_on_random_bytes(data in prop::collection::vec(any::<u8>(), 0..3000)) {
        let _ = Packet::decode(&data);
        let _ = IdentityCard::decode(&data);
        let _ = PrekeyBundle::decode(&data);
        let _ = Session::from_bytes(&data);
        let _ = Ratchet::from_bytes(&data);
        let _ = PrekeyStore::from_bytes(&data);
        let _ = Packet::from_armor(&String::from_utf8_lossy(&data));
    }

    #[test]
    fn mutated_valid_message_never_decrypts(pos in 0usize..400, bit in 0u8..8) {
        let (_a, _b, mut sa, mut sb) = handshake();
        sa.decrypt(&sb.encrypt(b"r").unwrap()).unwrap();
        let p = sa.encrypt(b"payload").unwrap();
        let mut enc = p.encode();
        let pos = pos % enc.len();
        enc[pos] ^= 1 << bit;
        if let Ok(q) = Packet::decode(&enc) {
            prop_assert!(sb.decrypt(&q).is_err() || q == p);
        }
    }

    #[test]
    fn arbitrary_delivery_order_decrypts_each_once(order in Just((0..8usize).collect::<Vec<_>>()).prop_shuffle()) {
        let (_a, _b, mut sa, mut sb) = handshake();
        sa.decrypt(&sb.encrypt(b"r").unwrap()).unwrap();
        let msgs: Vec<Packet> = (0..8).map(|i| sa.encrypt(&[i as u8]).unwrap()).collect();
        for &i in &order {
            prop_assert_eq!(sb.decrypt(&msgs[i]).unwrap(), vec![i as u8]);
        }
        for &i in &order {
            prop_assert!(sb.decrypt(&msgs[i]).is_err());
        }
    }
}
