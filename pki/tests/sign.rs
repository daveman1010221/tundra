//! A joining worker's requests, signed on the control plane (Polar's docs/plans/node-base/joining.md): each certificate
//! is the worker's own leaf as `node` defines it, its subject, use and names this PKI's, whatever the request asked,
//! for the request's own key, from the leaf's own CA; a request not signed by its key, or for a key not P-384, is never
//! signed. And an administrator's, a person's own, by the same rules.
use ::time::{Duration, OffsetDateTime};
use proptest::prelude::*;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384,
};
use tundra_pki::{ADMIN_GROUP, ADMINISTRATOR_HOURS, LEAF_DAYS, NodeLeaf, Pki, Usage, node_leaf};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::*;

fn pki() -> (tempfile::TempDir, Pki) {
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new(dir.path());
    pki.ensure_cas(OffsetDateTime::now_utc()).unwrap();
    (dir, pki)
}

/// A request for `key`, asking for whatever subject and names it likes.
fn request(key: &KeyPair, common_name: &str, groups: &[String], names: &[String]) -> String {
    let mut params = CertificateParams::new(names.to_vec()).unwrap();
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, common_name);
    for group in groups {
        subject.push(DnType::OrganizationName, group.as_str());
    }
    params.distinguished_name = subject;
    params.serialize_request(key).unwrap().pem().unwrap()
}

fn which() -> impl Strategy<Value = NodeLeaf> {
    prop::sample::select(NodeLeaf::ALL.to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Whatever the request asks, the certificate is the worker's own leaf, for the request's key, from its CA.
    #[test]
    fn a_signed_request_is_the_worker_s_own_leaf_for_its_own_key(
        which in which(),
        asked_name in "[a-z:]{1,20}",
        asked_group in proptest::option::of("[a-z:]{1,20}"),
        asked_names in prop::collection::vec("[a-z]{1,10}\\.example", 0..3),
        worker in "w-[0-9]{1,2}",
        index in 1u8..200,
    ) {
        let (_dir, pki) = pki();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let groups: Vec<String> = asked_group.into_iter().collect();
        let ip = format!("10.77.{index}.2");
        let leaf = node_leaf(&worker, &ip, which);
        let pem = pki
            .sign_request(&leaf, &request(&key, &asked_name, &groups, &asked_names), OffsetDateTime::now_utc(), Duration::days(LEAF_DAYS))
            .unwrap();
        let (_, block) = parse_x509_pem(pem.as_bytes()).unwrap();
        let (_, cert) = X509Certificate::from_der(&block.contents).unwrap();
        let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
        prop_assert_eq!(cert.public_key().raw, spki.as_slice(), "the request's own key");
        let commons: Vec<_> = cert.subject().iter_common_name().filter_map(|c| c.as_str().ok()).collect();
        prop_assert_eq!(commons, vec![leaf.common_name.as_str()]);
        let orgs: Vec<String> = cert.subject().iter_organization().filter_map(|o| o.as_str().ok().map(str::to_string)).collect();
        prop_assert_eq!(orgs, leaf.groups.clone());
        let mut dns: Vec<String> = Vec::new();
        let mut ips: Vec<String> = Vec::new();
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for name in &san.value.general_names {
                match name {
                    GeneralName::DNSName(d) => dns.push(d.to_string()),
                    GeneralName::IPAddress(b) if b.len() == 4 => ips.push(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])),
                    _ => {}
                }
            }
        }
        let mut served = dns;
        served.extend(ips);
        prop_assert_eq!(served, leaf.names.clone(), "the leaf's names, none of the request's");
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        prop_assert_eq!((eku.server_auth, eku.client_auth), match leaf.usage {
            Usage::Server => (true, false),
            Usage::Client => (false, true),
            Usage::ServerAndClient => (true, true),
        });
        let ca_pem = std::fs::read_to_string(pki.path(leaf.ca.file, "crt")).unwrap();
        let (_, ca_block) = parse_x509_pem(ca_pem.as_bytes()).unwrap();
        let (_, ca) = X509Certificate::from_der(&ca_block.contents).unwrap();
        prop_assert!(cert.verify_signature(Some(ca.public_key())).is_ok(), "from the leaf's own CA");
    }
}

#[test]
fn a_request_not_signed_by_its_own_key_is_refused() {
    let (_dir, pki) = pki();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let pem = request(&key, "system:node:w-1", &[], &[]);
    let (_, block) = parse_x509_pem(pem.as_bytes()).unwrap();
    let mut der = block.contents.clone();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    let forged = format!(
        "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
        base64(&der)
    );
    let leaf = node_leaf("w-1", "10.77.2.2", NodeLeaf::KubeletClient);
    assert!(
        pki.sign_request(&leaf, &forged, OffsetDateTime::now_utc(), Duration::days(1))
            .is_err()
    );
}

#[test]
fn a_request_for_a_key_not_p384_is_refused() {
    let (_dir, pki) = pki();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = node_leaf("w-1", "10.77.2.2", NodeLeaf::KubeProxy);
    let pem = request(&key, "system:kube-proxy", &[], &[]);
    assert!(
        pki.sign_request(&leaf, &pem, OffsetDateTime::now_utc(), Duration::days(1))
            .is_err()
    );
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Each certificate signed for a request is recorded before it is handed out: its leaf, serial and validity, and the
/// key it certifies; and a refused request records nothing.
#[test]
fn every_signed_request_is_recorded_and_a_refused_one_is_not() {
    let (dir, pki) = pki();
    let wrong = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = node_leaf("w-1", "10.77.2.2", NodeLeaf::KubeletClient);
    let now = OffsetDateTime::now_utc();
    assert!(
        pki.sign_request(
            &leaf,
            &request(&wrong, "x", &[], &[]),
            now,
            Duration::days(1)
        )
        .is_err()
    );
    assert!(
        !dir.path().join(tundra_pki::SIGNED).exists(),
        "a refusal recorded"
    );
    let mut keys = Vec::new();
    let mut serials = Vec::new();
    for _ in 0..2 {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let pem = pki
            .sign_request(&leaf, &request(&key, "x", &[], &[]), now, Duration::days(1))
            .unwrap();
        let (_, block) = parse_x509_pem(pem.as_bytes()).unwrap();
        let (_, cert) = X509Certificate::from_der(&block.contents).unwrap();
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        serials.push(hex(cert.raw_serial()));
        keys.push(hex(&rcgen::PublicKeyData::subject_public_key_info(&key)));
    }
    let text = std::fs::read_to_string(dir.path().join(tundra_pki::SIGNED)).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    for (line, (serial, key)) in lines.iter().zip(serials.iter().zip(&keys)) {
        assert_eq!(line["file"], "nodes/w-1/kubelet-client");
        assert_eq!(&line["serial"], serial.as_str());
        assert_eq!(&line["public_key"], key.as_str());
        assert!(line["not_after"].as_i64().unwrap() > line["not_before"].as_i64().unwrap());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Whatever the request asks, an administrator's certificate is the person's own, in the administrators' group alone,
    /// for the request's key, a client's only, and ends at the moment asked, no earlier and no later.
    #[test]
    fn an_administrator_s_certificate_is_the_person_s_own_for_their_own_key(
        person in "[a-z0-9]([a-z0-9.-]{0,20}[a-z0-9])?",
        asked_name in "[a-z:]{1,20}",
        asked_group in "[a-z:]{1,20}",
        asked_names in prop::collection::vec("[a-z]{1,10}\\.example", 0..3),
        ahead in 1..=ADMINISTRATOR_HOURS * 3600,
    ) {
        let (dir, pki) = pki();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let now = OffsetDateTime::now_utc();
        let until = now.unix_timestamp() + ahead;
        let pem = pki
            .sign_administrator(&person, &request(&key, &asked_name, &[asked_group], &asked_names), now, until)
            .unwrap();
        let (_, block) = parse_x509_pem(pem.as_bytes()).unwrap();
        let (_, cert) = X509Certificate::from_der(&block.contents).unwrap();
        let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
        prop_assert_eq!(cert.public_key().raw, spki.as_slice(), "the request's own key");
        let commons: Vec<_> = cert.subject().iter_common_name().filter_map(|c| c.as_str().ok()).collect();
        prop_assert_eq!(commons, vec![format!("person:{person}")]);
        let orgs: Vec<_> = cert.subject().iter_organization().filter_map(|o| o.as_str().ok()).collect();
        prop_assert_eq!(orgs, vec![ADMIN_GROUP]);
        prop_assert!(cert.subject_alternative_name().unwrap().is_none(), "none of the request's names");
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        prop_assert_eq!((eku.server_auth, eku.client_auth), (false, true));
        prop_assert!(!cert.is_ca());
        prop_assert_eq!(cert.validity().not_after.timestamp(), until);
        let ca_pem = std::fs::read_to_string(pki.path(tundra_pki::CLUSTER.file, "crt")).unwrap();
        let (_, ca_block) = parse_x509_pem(ca_pem.as_bytes()).unwrap();
        let (_, ca) = X509Certificate::from_der(&ca_block.contents).unwrap();
        prop_assert!(cert.verify_signature(Some(ca.public_key())).is_ok(), "from the cluster's CA");
        let recorded = std::fs::read_to_string(dir.path().join(tundra_pki::SIGNED)).unwrap();
        let line: serde_json::Value = serde_json::from_str(recorded.trim()).unwrap();
        prop_assert_eq!(&line["file"], &serde_json::json!(format!("administrators/{person}")));
    }

    /// A name that is no person's, or an end already past or beyond the bound, is refused, and nothing is signed or
    /// recorded.
    #[test]
    fn no_other_name_and_no_longer_life_is_signed(
        name in prop_oneof![
            Just(String::new()),
            "[a-z]{1,5}[:/ A-Z_\n][a-z]{0,5}",
            "[.-][a-z]{1,5}",
            "[a-z]{1,5}[.-]",
            "[a-z]{64,80}",
        ],
        ahead in prop_oneof![
            Just(i64::MIN / 2),
            -100_000i64..=0,
            ADMINISTRATOR_HOURS * 3600 + 1..100_000_000,
            Just(i64::MAX / 2),
        ],
    ) {
        let (dir, pki) = pki();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let asked = request(&key, "x", &[], &[]);
        let now = OffsetDateTime::now_utc();
        let start = now.unix_timestamp();
        prop_assert!(pki.sign_administrator(&name, &asked, now, start + 60).is_err());
        prop_assert!(pki.sign_administrator("someone", &asked, now, start + ahead).is_err());
        prop_assert!(!dir.path().join(tundra_pki::SIGNED).exists(), "a refusal recorded");
    }
}
