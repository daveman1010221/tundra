//! The PKI as issued into a directory: each certificate from its own CA, with its subject and use, no certificate in
//! system:masters, keys owner-only, and nothing remade that exists.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use ::time::OffsetDateTime;
use proptest::prelude::*;
use tundra_pki::{CAS, LEAF_DAYS, Leaf, Pki, Usage, control_plane, node, services_for};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::*;

fn cn(name: &X509Name) -> String {
    name.iter_common_name()
        .filter_map(|a| a.as_str().ok())
        .collect::<Vec<_>>()
        .join(",")
}

fn orgs(name: &X509Name) -> Vec<String> {
    name.iter_organization()
        .filter_map(|a| a.as_str().ok().map(str::to_string))
        .collect()
}

/// A PKI made in a fresh directory: the CAs and the single node's certificates.
fn issued() -> (tempfile::TempDir, Pki, Vec<Leaf>) {
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new(dir.path());
    let now = OffsetDateTime::now_utc();
    pki.ensure_cas(now).unwrap();
    pki.ensure_service_account_key().unwrap();
    let mut leaves = control_plane("u7s-node", "10.0.2.100");
    leaves.extend(node("u7s-node", "10.0.2.100", ""));
    for leaf in &leaves {
        assert!(pki.issue(leaf, now, LEAF_DAYS, false).unwrap());
    }
    (dir, pki, leaves)
}

#[test]
fn each_certificate_is_its_own_ca_s_with_its_subject_and_use_and_verifies_under_it() {
    let (_dir, pki, leaves) = issued();
    for leaf in &leaves {
        let text = fs::read_to_string(pki.path(&leaf.file, "crt")).unwrap();
        let (_, pem) = parse_x509_pem(text.as_bytes()).unwrap();
        let cert = pem.parse_x509().unwrap();
        assert_eq!(cn(cert.subject()), leaf.common_name, "{}", leaf.file);
        assert_eq!(orgs(cert.subject()), leaf.groups, "{}", leaf.file);
        assert_eq!(cn(cert.issuer()), leaf.ca.common_name, "{}", leaf.file);
        let ca_text = fs::read_to_string(pki.path(leaf.ca.file, "crt")).unwrap();
        let (_, ca_pem) = parse_x509_pem(ca_text.as_bytes()).unwrap();
        let ca = ca_pem.parse_x509().unwrap();
        cert.verify_signature(Some(ca.public_key()))
            .unwrap_or_else(|e| panic!("{}: {e}", leaf.file));
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert_eq!(
            eku.server_auth,
            leaf.usage != Usage::Client,
            "{}",
            leaf.file
        );
        assert_eq!(
            eku.client_auth,
            leaf.usage != Usage::Server,
            "{}",
            leaf.file
        );
    }
}

#[test]
fn no_certificate_in_the_pki_is_in_system_masters_and_the_super_admin_is_only_returned() {
    let (dir, pki, _) = issued();
    let before: Vec<_> = walk(dir.path());
    for path in &before {
        if path.extension().is_some_and(|e| e == "crt") {
            let text = fs::read_to_string(path).unwrap();
            let (_, pem) = parse_x509_pem(text.as_bytes()).unwrap();
            assert!(
                !orgs(pem.parse_x509().unwrap().subject())
                    .iter()
                    .any(|o| o == "system:masters"),
                "{}",
                path.display()
            );
        }
    }
    let (cert, _key) = pki.super_admin(OffsetDateTime::now_utc(), 1).unwrap();
    let (_, pem) = parse_x509_pem(cert.as_bytes()).unwrap();
    let cert = pem.parse_x509().unwrap();
    assert_eq!(orgs(cert.subject()), ["system:masters"]);
    let life = cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
    assert!(
        life <= 3600 + 300,
        "an hour, give or take the five minutes' allowance for skew: {life} s"
    );
    assert_eq!(walk(dir.path()), before, "nothing written beside the PKI");
}

#[test]
fn keys_are_owner_only_and_certificates_readable() {
    let (dir, _, _) = issued();
    for path in walk(dir.path()) {
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        match path.extension().and_then(|e| e.to_str()) {
            Some("key") => assert_eq!(mode, 0o600, "{}", path.display()),
            // The record of what was issued holds no secret: certificates' specifications.
            Some("crt") | Some("pub") | Some("json") => {
                assert_eq!(mode, 0o644, "{}", path.display())
            }
            other => panic!("an unexpected file {} ({other:?})", path.display()),
        }
    }
}

#[test]
fn what_exists_is_kept_unless_reissued() {
    let (_dir, pki, leaves) = issued();
    let now = OffsetDateTime::now_utc();
    let before = fs::read_to_string(pki.path("apiserver", "crt")).unwrap();
    let ca_before = fs::read_to_string(pki.path("ca", "crt")).unwrap();
    pki.ensure_cas(now).unwrap();
    assert!(!pki.issue(&leaves[0], now, LEAF_DAYS, false).unwrap());
    assert_eq!(
        fs::read_to_string(pki.path("apiserver", "crt")).unwrap(),
        before
    );
    assert!(pki.issue(&leaves[0], now, LEAF_DAYS, true).unwrap());
    assert_ne!(
        fs::read_to_string(pki.path("apiserver", "crt")).unwrap(),
        before
    );
    assert_eq!(
        fs::read_to_string(pki.path("ca", "crt")).unwrap(),
        ca_before,
        "a reissue keeps the CA"
    );
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out.sort();
    out
}

#[test]
fn what_was_issued_is_recorded_and_renewed_once_half_its_life_has_gone() {
    let (_dir, pki, leaves) = issued();
    let issued = pki.issued().unwrap();
    assert_eq!(issued.len(), leaves.len(), "every certificate recorded");
    let now = OffsetDateTime::now_utc();
    assert!(
        pki.renew(now, LEAF_DAYS, false).unwrap().is_empty(),
        "nothing is due at issue"
    );
    let later = now + ::time::Duration::days(4);
    let before = fs::read_to_string(pki.path("apiserver", "crt")).unwrap();
    let renewed = pki.renew(later, LEAF_DAYS, false).unwrap();
    assert_eq!(
        renewed.len(),
        leaves.len(),
        "past half of seven days, everything is due"
    );
    assert_ne!(
        fs::read_to_string(pki.path("apiserver", "crt")).unwrap(),
        before
    );
    assert!(
        pki.renew(later, LEAF_DAYS, false).unwrap().is_empty(),
        "and nothing is due right after"
    );
    assert_eq!(
        pki.renew(later, LEAF_DAYS, true).unwrap().len(),
        leaves.len(),
        "force renews everything"
    );
}

#[test]
fn a_renewed_certificate_is_its_record_s_again_for_seven_days() {
    let (_dir, pki, _) = issued();
    let later = OffsetDateTime::now_utc() + ::time::Duration::days(5);
    pki.renew(later, LEAF_DAYS, false).unwrap();
    let text = fs::read_to_string(pki.path("admin", "crt")).unwrap();
    let (_, pem) = parse_x509_pem(text.as_bytes()).unwrap();
    let cert = pem.parse_x509().unwrap();
    assert_eq!(cn(cert.subject()), "kubernetes-admin");
    assert_eq!(orgs(cert.subject()), [tundra_pki::ADMIN_GROUP]);
    let life = cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
    assert!(
        (7 * 86_400..=7 * 86_400 + 300).contains(&life),
        "seven days: {life} s"
    );
}

#[test]
fn every_certificate_but_the_administrator_s_names_what_must_restart() {
    for leaf in control_plane("n", "10.0.0.1")
        .iter()
        .chain(node("n", "10.0.0.1", "").iter())
    {
        if ["admin", "cluster-bootstrap", "tundra-check"].contains(&leaf.file.as_str()) {
            assert!(
                services_for(&leaf.file).is_empty(),
                "kubectl reads it at each use"
            );
        } else {
            assert!(
                !services_for(&leaf.file).is_empty(),
                "{} restarts nothing",
                leaf.file
            );
        }
    }
    assert!(
        services_for("nodes/w1/kubelet-client").is_empty(),
        "a worker's is restarted on the worker"
    );
}

proptest! {
    /// After a renewal at any moment, nothing recorded is due at that moment.
    #[test]
    fn after_a_renewal_nothing_is_due(days in 0i64..30, hours in 0i64..24) {
        let (_dir, pki, _) = issued();
        let at = OffsetDateTime::now_utc() + ::time::Duration::days(days) + ::time::Duration::hours(hours);
        pki.renew(at, LEAF_DAYS, false).unwrap();
        for leaf in pki.issued().unwrap() {
            prop_assert!(!pki.due(&leaf.file, at).unwrap(), "{} due right after renewal", leaf.file);
        }
    }

    /// Whatever the node's name and address, every certificate is issued by one of the CAs, none is in
    /// system:masters, the kubelet's serving certificate names the node and its address, and no two share a file.
    #[test]
    fn the_table_holds_for_any_node(name in "[a-z][a-z0-9-]{0,20}", ip in (1u8..255, 0u8..255, 0u8..255, 1u8..255)) {
        let ip = format!("{}.{}.{}.{}", ip.0, ip.1, ip.2, ip.3);
        let mut leaves = control_plane(&name, &ip);
        leaves.extend(node(&name, &ip, &format!("nodes/{name}/")));
        for leaf in &leaves {
            prop_assert!(CAS.contains(&leaf.ca));
            prop_assert!(!leaf.groups.iter().any(|g| g == "system:masters"));
        }
        let serving = leaves.iter().find(|l| l.file.ends_with("kubelet-serving")).unwrap();
        prop_assert!(serving.names.contains(&name) && serving.names.contains(&ip));
        let mut files: Vec<_> = leaves.iter().map(|l| l.file.clone()).collect();
        let n = files.len();
        files.sort();
        files.dedup();
        prop_assert_eq!(files.len(), n);
    }
}

/// The current user's uid, and a group of its own other than its primary one, from /proc: a user may give a file it
/// owns to any group it is in, so the test can see an owner set without being root.
fn me_and_another_group() -> Option<(u32, u32)> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let field = |name: &str| -> Vec<u32> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| {
                v.split_whitespace()
                    .filter_map(|x| x.parse().ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let (uid, gid) = (*field("Uid:").first()?, *field("Gid:").first()?);
    field("Groups:")
        .into_iter()
        .find(|g| *g != gid)
        .map(|g| (uid, g))
}

#[test]
fn etcd_s_keys_are_etcd_s_when_the_node_has_the_user_and_every_other_key_is_root_s() {
    let Some((uid, group)) = me_and_another_group() else {
        eprintln!(
            "skipped: the user running the tests is in no group but its own, so no owner can be seen to change"
        );
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let pki = Pki::new(dir.path()).with_passwd(&format!(
        "root:x:0:0::/root:/bin/sh\netcd:x:{uid}:{group}:etcd service:/var/empty:/sbin/nologin\n"
    ));
    let now = OffsetDateTime::now_utc();
    pki.ensure_cas(now).unwrap();
    for leaf in control_plane("u7s-node", "10.0.2.100") {
        pki.issue(&leaf, now, LEAF_DAYS, false).unwrap();
    }
    use std::os::unix::fs::MetadataExt as _;
    let gid_of = |file: &str| fs::metadata(dir.path().join(file)).unwrap().gid();
    for key in ["etcd/server.key", "etcd/peer.key"] {
        assert_eq!(gid_of(key), group, "{key} is etcd's");
        assert_eq!(
            fs::metadata(dir.path().join(key))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    for kept in [
        "etcd/server.crt",
        "etcd/ca.key",
        "apiserver-etcd-client.key",
        "apiserver.key",
    ] {
        assert_ne!(gid_of(kept), group, "{kept} is not etcd's");
    }
}

#[test]
fn own_gives_etcd_its_keys_written_before_it_had_a_user_and_nothing_else() {
    let Some((uid, group)) = me_and_another_group() else {
        eprintln!("skipped: the user running the tests is in no group but its own");
        return;
    };
    let (dir, before, _) = issued();
    assert!(
        before.own().unwrap().is_empty(),
        "no etcd user, nothing given"
    );
    let pki = Pki::new(dir.path())
        .with_passwd(&format!("etcd:x:{uid}:{group}::/var/empty:/sbin/nologin\n"));
    let mut owned = pki.own().unwrap();
    owned.sort();
    assert_eq!(owned, ["etcd/peer", "etcd/server"]);
    assert!(
        pki.own().unwrap().is_empty(),
        "a second run changes nothing"
    );
}

proptest! {
    /// A user's ids read back from a passwd line as written, whatever else the file holds; a name that is not there
    /// is no one.
    #[test]
    fn a_user_s_ids_read_back_from_passwd(name in "[a-z][a-z0-9_-]{0,12}", uid in 1u32..60000, gid in 1u32..60000,
                                            others in prop::collection::vec(("[a-z]{1,8}", 0u32..60000), 0..5)) {
        let mut text: String = others.iter().filter(|(n, _)| *n != name && *n != format!("{name}x"))
            .map(|(n, id)| format!("{n}:x:{id}:{id}::/home/{n}:/bin/sh\n")).collect();
        text.push_str(&format!("{name}:x:{uid}:{gid}:{name} service:/var/empty:/sbin/nologin\n"));
        prop_assert_eq!(tundra_pki::user_ids(&text, &name), Some((uid, gid)));
        prop_assert_eq!(tundra_pki::user_ids(&text, &format!("{name}x")), None);
    }
}
