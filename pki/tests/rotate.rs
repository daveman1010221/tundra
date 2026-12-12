//! A CA's rotation: trust (the new CA beside the old in its bundle), sign (the new CA issues, and everything it covers is
//! issued again), drop (the old CA leaves the bundle), each step judged from the PKI's own files, so a restart resumes
//! where it was.

use std::fs;

use ::time::{Duration, OffsetDateTime};
use proptest::prelude::*;
use rcgen::KeyPair;
use tundra_pki::{CAS, CLUSTER, Ca, LEAF_DAYS, Pki, Step, control_plane, node};
use x509_parser::pem::Pem;

/// A control plane's PKI with a worker's certificates beside it, made at `now`.
fn cluster(now: OffsetDateTime) -> (tempfile::TempDir, Pki) {
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new(dir.path());
    pki.ensure_cas(now).unwrap();
    for leaf in
        control_plane("cp", "10.0.0.1")
            .into_iter()
            .chain(node("w1", "10.0.0.2", "nodes/w1/"))
    {
        pki.issue(&leaf, now, LEAF_DAYS, false).unwrap();
    }
    (dir, pki)
}

fn pems(pki: &Pki, file: &str) -> Vec<Pem> {
    let text = fs::read(pki.path(file, "crt")).unwrap();
    Pem::iter_from_buffer(&text).map(|p| p.unwrap()).collect()
}

/// The public key of `ca`'s signing key.
fn signing_key(pki: &Pki, ca: Ca) -> Vec<u8> {
    KeyPair::from_pem(&fs::read_to_string(pki.path(ca.file, "key")).unwrap())
        .unwrap()
        .public_key_raw()
        .to_vec()
}

/// What must hold at every moment: each CA's bundle holds one or two CAs, all valid, the first the one its key signs
/// with; and every recorded certificate is valid and verifies under a CA in its bundle.
fn holds(pki: &Pki, now: OffsetDateTime) -> Result<(), TestCaseError> {
    let at = now.unix_timestamp();
    for ca in CAS {
        let bundle = pems(pki, ca.file);
        prop_assert!(
            (1..=2).contains(&bundle.len()),
            "{}: {} in the bundle",
            ca.file,
            bundle.len()
        );
        for pem in &bundle {
            let cert = pem.parse_x509().unwrap();
            prop_assert!(
                cert.validity().is_valid_at(asn1(at)),
                "{}: a CA in the bundle has lapsed",
                ca.file
            );
        }
        let signer = bundle[0].parse_x509().unwrap();
        prop_assert_eq!(
            &signer.public_key().subject_public_key.data[..],
            &signing_key(pki, ca)[..],
            "{}: the first is not the signer",
            ca.file
        );
    }
    for leaf in pki.issued().unwrap() {
        let pem = &pems(pki, &leaf.file)[0];
        let cert = pem.parse_x509().unwrap();
        prop_assert!(
            cert.validity().is_valid_at(asn1(at)),
            "{} has lapsed",
            leaf.file
        );
        let bundle = pems(pki, leaf.ca.file);
        let trusted = bundle.iter().any(|ca| {
            cert.verify_signature(Some(ca.parse_x509().unwrap().public_key()))
                .is_ok()
        });
        prop_assert!(trusted, "{} verifies under no CA in its bundle", leaf.file);
    }
    Ok(())
}

fn asn1(at: i64) -> x509_parser::time::ASN1Time {
    x509_parser::time::ASN1Time::from_timestamp(at).unwrap()
}

#[test]
fn a_ca_past_half_its_life_is_rotated_trust_then_sign_then_drop() {
    let start = OffsetDateTime::now_utc();
    let (_dir, pki) = cluster(start);
    let old = signing_key(&pki, CLUSTER);
    assert!(
        pki.rotate(start + Duration::days(300), false)
            .unwrap()
            .is_empty(),
        "young CAs stay"
    );

    let t = start + Duration::days(366);
    pki.renew(t, LEAF_DAYS, false).unwrap();
    let steps = pki.rotate(t, false).unwrap();
    assert_eq!(
        steps.len(),
        CAS.len(),
        "every CA, made together, is trusted anew together: {steps:?}"
    );
    assert!(steps.iter().all(|(_, s)| *s == Step::Trust));
    assert_eq!(pems(&pki, CLUSTER.file).len(), 2);
    assert_eq!(signing_key(&pki, CLUSTER), old, "trusted, not yet signing");
    holds(&pki, t).unwrap();

    assert!(
        pki.rotate(t + Duration::hours(12), false)
            .unwrap()
            .is_empty(),
        "the new CA is trusted a day before it signs"
    );

    let t = t + Duration::hours(25);
    let steps = pki.rotate(t, false).unwrap();
    assert!(steps.iter().all(|(_, s)| *s == Step::Sign), "{steps:?}");
    assert_ne!(signing_key(&pki, CLUSTER), old, "the new CA signs");
    holds(&pki, t).unwrap();
    let apiserver = &pems(&pki, "apiserver")[0];
    let new_ca = &pems(&pki, CLUSTER.file)[0];
    assert!(
        apiserver
            .parse_x509()
            .unwrap()
            .verify_signature(Some(new_ca.parse_x509().unwrap().public_key()))
            .is_ok(),
        "what the CA covers is issued again by the new one"
    );
    let worker = &pems(&pki, "nodes/w1/kubelet-serving")[0];
    let serving_ca = &pems(&pki, "kubelet-serving-ca")[0];
    assert!(
        worker
            .parse_x509()
            .unwrap()
            .verify_signature(Some(serving_ca.parse_x509().unwrap().public_key()))
            .is_ok(),
        "a worker's too, for the cluster to carry"
    );

    assert!(
        pki.rotate(t + Duration::hours(12), false)
            .unwrap()
            .is_empty(),
        "the old CA stays a day after"
    );
    let t = t + Duration::hours(25);
    pki.renew(t, LEAF_DAYS, false).unwrap();
    let steps = pki.rotate(t, false).unwrap();
    assert!(steps.iter().all(|(_, s)| *s == Step::Drop), "{steps:?}");
    assert_eq!(pems(&pki, CLUSTER.file).len(), 1, "the old CA is gone");
    holds(&pki, t).unwrap();
}

#[test]
fn a_rotation_taken_now_takes_one_step_each_time() {
    let now = OffsetDateTime::now_utc();
    let (_dir, pki) = cluster(now);
    for step in [Step::Trust, Step::Sign, Step::Drop] {
        let steps = pki.rotate(now, true).unwrap();
        assert_eq!(steps.len(), CAS.len());
        assert!(steps.iter().all(|(_, s)| *s == step), "{steps:?}");
        holds(&pki, now).unwrap();
    }
    assert_eq!(pems(&pki, CLUSTER.file).len(), 1);
}

#[test]
fn the_steps_to_come_are_told_before_they_are_taken() {
    let now = OffsetDateTime::now_utc();
    let (_dir, pki) = cluster(now);
    let pending = pki.pending(now, true).unwrap();
    assert_eq!(pki.rotate(now, true).unwrap(), pending);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3, ..ProptestConfig::default() })]

    /// Renewal and rotation run at any times, never more than three days apart, for over two years (past one
    /// rotation): at every moment, every certificate is valid and trusted, and every CA in a bundle valid.
    #[test]
    fn every_certificate_stays_valid_and_trusted_through_rotation(
        gaps in prop::collection::vec(1i64..=72, 560..600)
    ) {
        let start = OffsetDateTime::now_utc();
        let (_dir, pki) = cluster(start);
        let mut now = start;
        let mut rotated = false;
        for hours in gaps {
            now += Duration::hours(hours);
            let steps = pki.rotate(now, false).unwrap();
            rotated |= steps.iter().any(|(_, s)| *s == Step::Drop);
            pki.renew(now, LEAF_DAYS, false).unwrap();
            holds(&pki, now)?;
        }
        prop_assert!(rotated, "no rotation finished in {} days", (now - start).whole_days());
    }
}
