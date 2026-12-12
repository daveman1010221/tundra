//! Properties of what the checks read: flags and durations are read back exactly as a component would be given them,
//! and a check's finding follows its rule for every value, not only the examples.

use proptest::prelude::*;
use u7s_check::flags::Flags;
use u7s_check::kubernetes::checks;
use u7s_check::{PkiFile, Process, Snapshot, Status};

fn flag_name() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{0,20}"
}

fn flag_value() -> impl Strategy<Value = String> {
    "[A-Za-z0-9./:,_=-]{0,24}"
}

proptest! {
    /// Flags rendered as `--name=value` read back as the same flags: the last of each name holds.
    #[test]
    fn rendered_flags_read_back_the_same(pairs in prop::collection::vec((flag_name(), flag_value()), 0..12)) {
        let args: Vec<String> = pairs.iter().map(|(n, v)| format!("--{n}={v}")).collect();
        let flags = Flags::parse(&args);
        for (name, _) in &pairs {
            let last = pairs.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
            prop_assert_eq!(flags.get(name), last);
        }
        prop_assert_eq!(Flags::parse(&flags.render()), flags);
    }

    /// A duration written in hours, minutes and seconds reads back as that many nanoseconds.
    #[test]
    fn durations_read_back_exactly(h in 0u64..1000, m in 0u64..60, s in 0u64..60) {
        let text = format!("{h}h{m}m{s}s");
        let expected = ((h * 3600 + m * 60 + s) as u128) * 1_000_000_000;
        prop_assert_eq!(u7s_check::duration::parse(&text), Some(expected));
    }

    /// The API server's anonymous-access rule is met for exactly one value, `false`; any other value, and the flag's
    /// absence, is not met.
    #[test]
    fn anonymous_auth_is_met_only_when_false(value in prop::option::of(flag_value())) {
        let args = value.iter().map(|v| format!("--anonymous-auth={v}")).collect();
        let snapshot = Snapshot {
            processes: vec![Process { pid: 1, program: "kube-apiserver".into(), args, go_build: None }],
            kubelet_config: None,
            ..Default::default()
        };
        let check = checks().iter().find(|c| c.rule.vuln == "V-242390").unwrap();
        let expected = if value.as_deref() == Some("false") { Status::Met } else { Status::NotMet };
        prop_assert_eq!(check.run(&snapshot).status, expected);
    }

    /// The kubelet's idle timeout is met exactly when it is at least five minutes.
    #[test]
    fn the_idle_timeout_is_met_from_five_minutes(seconds in 0u64..20_000) {
        let config = serde_yaml::from_str(&format!("streamingConnectionIdleTimeout: {seconds}s")).unwrap();
        let snapshot = Snapshot {
            processes: vec![Process { pid: 1, program: "kubelet".into(), args: vec![], go_build: None }],
            kubelet_config: Some(config),
            ..Default::default()
        };
        let check = checks().iter().find(|c| c.rule.vuln == "V-245541").unwrap();
        let expected = if seconds >= 300 { Status::Met } else { Status::NotMet };
        prop_assert_eq!(check.run(&snapshot).status, expected);
    }

    /// The key-permission rule is met exactly when no key file has a permission bit beyond 0600.
    #[test]
    fn key_permissions_are_met_only_within_0600(modes in prop::collection::vec(0u32..0o1000, 1..6)) {
        let snapshot = Snapshot {
            pki: modes.iter().enumerate().map(|(i, m)| PkiFile {
                path: format!("/etc/kubernetes/pki/k{i}.key"), mode: *m, certificates: vec![],
            }).collect(),
            ..Default::default()
        };
        let check = checks().iter().find(|c| c.rule.vuln == "V-242467").unwrap();
        let expected = if modes.iter().all(|m| m & !0o600 == 0) { Status::Met } else { Status::NotMet };
        prop_assert_eq!(check.run(&snapshot).status, expected);
    }

    /// Renewal is judged by the clock: a certificate is past half its life exactly when more than half of it has gone.
    #[test]
    fn half_life_is_judged_by_the_clock(lives in prop::collection::vec((0i64..1_000_000, 3600i64..1_000_000), 1..5),
                                        now in 0i64..3_000_000) {
        let snapshot = Snapshot {
            pki: vec![PkiFile {
                path: "/etc/kubernetes/pki/x.crt".into(),
                mode: 0o644,
                certificates: lives.iter().map(|(start, life)| u7s_check::Certificate {
                    common_name: "c".into(), issuer: "ca".into(), not_before: *start, not_after: start + life,
                    ..Default::default()
                }).collect(),
            }],
            now,
            ..Default::default()
        };
        let check = checks().iter().find(|c| c.rule.vuln == "U7S-005").unwrap();
        let fresh = lives.iter().all(|(start, life)| now - start <= life / 2);
        prop_assert_eq!(check.run(&snapshot).status, if fresh { Status::Met } else { Status::NotMet });
    }
}
