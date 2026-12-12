//! The API server's encryption of Secrets at rest: one AES-GCM key, named by when it was made, rotated weekly by adding a
//! new key first, rewriting every Secret under it, and dropping the old.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use ::time::{Duration, OffsetDateTime};
use proptest::prelude::*;
use tundra_pki::{ENCRYPTION, ENCRYPTION_KEY_DAYS, Pki};

fn config(pki: &Pki) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(pki.root().join(ENCRYPTION)).unwrap()).unwrap()
}

/// The providers for Secrets, in order, and the AES-GCM keys' names, in order.
fn providers(pki: &Pki) -> (Vec<String>, Vec<String>) {
    let c = config(pki);
    assert_eq!(c["kind"], "EncryptionConfiguration");
    let resource = &c["resources"][0];
    assert_eq!(resource["resources"], serde_json::json!(["secrets"]));
    let providers: Vec<String> = resource["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_object().unwrap().keys().next().unwrap().clone())
        .collect();
    let names = resource["providers"][0]["aesgcm"]["keys"]
        .as_array()
        .map(|keys| {
            keys.iter()
                .map(|k| k["name"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default();
    (providers, names)
}

/// What must hold of the file at any moment: owner-only; AES-GCM first, identity last (to read what was stored before
/// encryption); one or two keys, distinct, each 32 random bytes.
fn holds(pki: &Pki) -> Result<(), TestCaseError> {
    let mode = fs::metadata(pki.root().join(ENCRYPTION))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    prop_assert_eq!(mode, 0o600);
    let (providers, names) = providers(pki);
    prop_assert_eq!(
        providers,
        vec!["aesgcm".to_string(), "identity".to_string()]
    );
    prop_assert!((1..=2).contains(&names.len()), "{names:?}");
    prop_assert!(names.len() == 1 || names[0] != names[1], "{names:?}");
    for key in config(pki)["resources"][0]["providers"][0]["aesgcm"]["keys"]
        .as_array()
        .unwrap()
    {
        let secret = key["secret"].as_str().unwrap();
        prop_assert_eq!(decoded_len(secret), 32);
    }
    Ok(())
}

fn decoded_len(b64: &str) -> usize {
    b64.trim_end_matches('=').len() * 3 / 4
}

#[test]
fn the_first_key_is_made_once_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new(dir.path());
    let now = OffsetDateTime::now_utc();
    assert!(pki.ensure_encryption(now).unwrap(), "made");
    holds(&pki).unwrap();
    let first = providers(&pki).1;
    assert_eq!(first, [format!("key-{}", now.unix_timestamp())]);
    assert!(
        !pki.ensure_encryption(now + Duration::days(1)).unwrap(),
        "kept"
    );
    assert_eq!(providers(&pki).1, first);
    assert_eq!(
        pki.rewritten_under(),
        None,
        "nothing is rewritten under it yet"
    );
}

#[test]
fn a_key_a_week_old_is_rotated_new_first_then_the_old_dropped_once_secrets_are_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new(dir.path());
    let start = OffsetDateTime::now_utc();
    pki.ensure_encryption(start).unwrap();
    let old = providers(&pki).1[0].clone();
    pki.mark_rewritten().unwrap();
    assert!(
        !pki.encryption_due(start + Duration::days(ENCRYPTION_KEY_DAYS - 1), false)
            .unwrap()
    );
    assert!(pki.encryption_due(start, true).unwrap(), "now, if asked");
    let later = start + Duration::days(ENCRYPTION_KEY_DAYS);
    assert!(pki.encryption_due(later, false).unwrap());

    pki.add_encryption_key(later).unwrap();
    holds(&pki).unwrap();
    let names = providers(&pki).1;
    assert_eq!(
        names,
        [format!("key-{}", later.unix_timestamp()), old.clone()],
        "new first, old still read"
    );
    assert!(
        pki.rewrite_pending().unwrap(),
        "Secrets are still under the old key"
    );
    assert!(
        !pki.encryption_due(later, false).unwrap(),
        "a rotation under way is finished, not begun again"
    );

    pki.mark_rewritten().unwrap();
    assert!(!pki.rewrite_pending().unwrap());
    pki.drop_old_encryption_keys().unwrap();
    holds(&pki).unwrap();
    assert_eq!(
        providers(&pki).1,
        [format!("key-{}", later.unix_timestamp())]
    );
}

#[test]
fn a_rewrite_is_pending_until_marked_under_the_first_key() {
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new(dir.path());
    pki.ensure_encryption(OffsetDateTime::now_utc()).unwrap();
    assert!(
        pki.rewrite_pending().unwrap(),
        "what was stored before encryption is rewritten too"
    );
    pki.mark_rewritten().unwrap();
    assert!(!pki.rewrite_pending().unwrap());
    let marker = fs::read_to_string(pki.root().join(tundra_pki::ENCRYPTION_REWRITTEN)).unwrap();
    assert!(
        marker.starts_with("key-") && marker.trim().len() < 32,
        "a name, never a key: {marker}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Any sequence of renewals at any times, each one a rotation if due and its rewrite succeeding or not, leaves the
    /// file well formed.
    #[test]
    fn any_sequence_of_rotations_keeps_the_file_well_formed(
        steps in prop::collection::vec((1i64..=240, any::<bool>()), 1..40)
    ) {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::new(dir.path());
        let mut now = OffsetDateTime::now_utc();
        pki.ensure_encryption(now).unwrap();
        for (hours, rewrite_succeeds) in steps {
            now += Duration::hours(hours);
            if pki.encryption_due(now, false).unwrap() {
                pki.add_encryption_key(now).unwrap();
            }
            if pki.rewrite_pending().unwrap() && rewrite_succeeds {
                pki.mark_rewritten().unwrap();
                pki.drop_old_encryption_keys().unwrap();
            }
            holds(&pki)?;
        }
    }
}
