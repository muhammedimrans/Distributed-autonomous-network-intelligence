//! P4-5: resolving a `.zero` address to a verified descriptor, with no
//! step that has to be trusted.
//!
//! The property under test is narrow and important: between the user
//! typing an address and the client accepting a descriptor, nothing the
//! network says is believed on its own authority. The service key comes
//! from the address; the descriptor is checked against the address.

use zero_protocol::hidden_service::HsIdentity;
use zero_protocol::hs_v3::HsAddressV3;
use zero_protocol::zero_dns::{
    dht_key_for_domain, HiddenServiceDescriptor, IntroductionPoint, DESCRIPTOR_VERSION_V4,
};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn intro_points() -> Vec<IntroductionPoint> {
    (0..3u8)
        .map(|i| IntroductionPoint {
            node_id: [i + 1; 32],
            address: format!("198.18.0.{}:9000", i + 1),
            x25519_pk: [i + 10; 32],
            signing_pk: [i + 20; 32],
            intro_auth_pubkey: [i + 30; 32],
        })
        .collect()
}

fn sealed_v4(id: &HsIdentity) -> HiddenServiceDescriptor {
    HiddenServiceDescriptor::seal_v4(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now(),
        &id.signing_key,
        1,
        &id.ml_dsa_65_seed,
        &id.ml_dsa_65_pk,
    )
    .expect("seal v4")
}

#[test]
fn the_descriptor_location_is_derivable_from_the_address_alone() {
    // This is what removes the name-record step: a client holding only
    // the address can compute where the descriptor lives, so it never has
    // to ask the network "who is this name?" and believe the answer.
    let id = HsIdentity::generate();
    let address = HsAddressV3::parse_address(&id.onion_address()).unwrap();

    let from_address = dht_key_for_domain(&format!("hs{}.zero", hex::encode(address.ed25519_pk)));
    let from_identity = dht_key_for_domain(&format!("hs{}.zero", hex::encode(id.verifying_key)));

    assert_eq!(
        from_address, from_identity,
        "the lookup key must be derivable from the address with no lookup of its own"
    );
}

#[test]
fn a_descriptor_published_by_the_service_satisfies_its_own_address() {
    let id = HsIdentity::generate();
    let address = HsAddressV3::parse_address(&id.onion_address()).unwrap();
    let desc = sealed_v4(&id);

    assert!(
        desc.verify_for_address(&address),
        "the happy path must work, or the strictness below proves nothing"
    );
    assert_eq!(desc.version, DESCRIPTOR_VERSION_V4);
    assert_eq!(desc.open().expect("open intro points").len(), 3);
}

#[test]
fn a_hijacked_name_cannot_be_laundered_through_a_valid_descriptor() {
    // The attack the deleted two-step lookup allowed. An attacker
    // publishes a perfectly valid descriptor for a service it controls
    // and gets a client to fetch it. Under the old resolver the client
    // would have arrived there via a self-signed name record and then
    // verified the descriptor against *itself*, which always passes.
    //
    // Binding to the address is what stops it: the attacker's descriptor
    // is internally valid and still refused, because it is not the
    // descriptor the address commits to.
    let victim = HsIdentity::generate();
    let attacker = HsIdentity::generate();

    let victim_address = HsAddressV3::parse_address(&victim.onion_address()).unwrap();
    let attacker_desc = sealed_v4(&attacker);

    assert!(
        attacker_desc.verify(),
        "precondition: the attacker's descriptor is internally valid, which is exactly \
         why self-verification is not enough"
    );
    assert!(
        !attacker_desc.verify_for_address(&victim_address),
        "a descriptor for another service must not satisfy this address"
    );
}

#[test]
fn a_descriptor_stored_under_the_right_key_but_signed_by_another_service_is_refused() {
    // Same idea one layer down: being at the right DHT location is not
    // evidence of anything, because a DHT location is public. Only the
    // address binding makes the descriptor trustworthy.
    let victim = HsIdentity::generate();
    let attacker = HsIdentity::generate();
    let victim_address = HsAddressV3::parse_address(&victim.onion_address()).unwrap();

    let mut planted = sealed_v4(&attacker);
    // Pretend the attacker managed to place its descriptor at the
    // victim's key. Nothing about the bytes changes.
    planted.service_dh_pubkey = attacker.dh_pubkey;

    assert!(
        !planted.verify_for_address(&victim_address),
        "location is not authority — the address binding must still refuse it"
    );
}

#[test]
fn the_pre_v4_descriptor_cannot_be_served_for_an_address_bearing_service() {
    // The downgrade route into resolution: publish an Ed25519-only
    // descriptor under the right key. Refused on the version floor before
    // signatures are even considered.
    let id = HsIdentity::generate();
    let address = HsAddressV3::parse_address(&id.onion_address()).unwrap();
    let v3 = HiddenServiceDescriptor::seal_with_sequence(
        &intro_points(),
        &id.verifying_key,
        &id.dh_pubkey,
        now(),
        &id.signing_key,
        1,
    )
    .expect("seal v3");

    assert!(v3.verify(), "precondition: valid on its own terms");
    assert!(
        !v3.verify_for_address(&address),
        "an Ed25519-only descriptor must not resolve for a service whose address commits \
         to a post-quantum key"
    );
}

#[test]
fn the_unauthenticatable_name_record_path_is_gone() {
    // "Delete the path you replaced." The two-step resolver read a
    // self-signed record mapping a human name to a key, with nothing
    // binding the two — anyone could claim any `.zero` name. Both halves
    // are deleted, not left available next to the safe one.
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/discovery/node_ads.rs"
    ))
    .expect("read node_ads.rs");
    assert!(
        !src.contains("pub async fn publish_hs_name_record"),
        "the name-record publisher must be gone"
    );
    assert!(
        !src.contains("pub async fn lookup_descriptor"),
        "the two-step lookup must be gone"
    );
    assert!(
        src.contains("pub async fn resolve_hs_address"),
        "and the address-bound resolver must be what replaced it"
    );
}

#[test]
fn socks5_only_resolves_self_authenticating_addresses() {
    // A vanity name must be refused rather than resolved, because there
    // is nothing to check it against. Asserted against the source because
    // the behaviour is a refusal, which is otherwise invisible.
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/client_runtime/socks5.rs"
    ))
    .expect("read socks5.rs");
    assert!(
        src.contains("HsAddressV3::parse_address(domain)"),
        "the .zero handler must parse the domain as a v3 address"
    );
    assert!(
        src.contains("resolve_hs_address"),
        "and resolve it through the address-bound resolver"
    );

    // A plain name is not a v3 address, so parsing must reject it — that
    // is the mechanism by which the handler refuses.
    assert!(HsAddressV3::parse_address("blog.zero").is_err());
    assert!(HsAddressV3::parse_address("directory.zero").is_err());
}
