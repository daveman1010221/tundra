//! Properties of what the checks read: flags and durations are read back exactly as a component would be given them,
//! and a check's finding follows its rule for every value, not only the examples.

use proptest::prelude::*;
use tundra_check::flags::Flags;
use tundra_check::kubernetes::checks;
use tundra_check::{FileRole, NodeFile, PkiFile, Process, Remedy, Snapshot, Status, Subject};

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
        prop_assert_eq!(tundra_check::duration::parse(&text), Some(expected));
    }

    /// The API server's anonymous-access rule is met for exactly one value, `false`; any other value, and the flag's
    /// absence, is not met.
    #[test]
    fn anonymous_auth_is_met_only_when_false(value in prop::option::of(flag_value())) {
        let args = value.iter().map(|v| format!("--anonymous-auth={v}")).collect();
        let snapshot = Snapshot {
            processes: vec![Process { pid: 1, program: "kube-apiserver".into(), args, go_build: None, exe: None, user: None }],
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
            processes: vec![Process { pid: 1, program: "kubelet".into(), args: vec![], go_build: None, exe: None, user: None }],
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

    /// A file's remedy only tightens: for any modes etcd's data has, each file the rule names is proposed a mode with
    /// no bit the file lacks, within the rule, and for the node half to apply; the rule is met exactly when none is
    /// named.
    #[test]
    fn a_file_s_remedy_only_tightens(files in prop::collection::vec((0u32..0o10000, any::<bool>()), 1..6)) {
        let snapshot = Snapshot {
            processes: vec![Process {
                pid: 1, program: "etcd".into(), args: vec!["--data-dir=/var/lib/etcd".into()], go_build: None, exe: None, user: None,
            }],
            files: files.iter().enumerate().map(|(i, (mode, dir))| NodeFile {
                role: FileRole::EtcdData, path: format!("/var/lib/etcd/f{i}"), mode: *mode, uid: 0, gid: 0, dir: *dir,
            }).collect(),
            ..Default::default()
        };
        let finding = checks().iter().find(|c| c.rule.vuln == "V-242459").unwrap().run(&snapshot);
        for fault in &finding.faults {
            let Subject::FileMode { found, wanted, path } = &fault.subject else {
                return Err(TestCaseError::fail(format!("not a file's mode: {:?}", fault.subject)));
            };
            let dir = snapshot.files.iter().find(|f| &f.path == path).unwrap().dir;
            prop_assert_eq!(wanted & !found, 0, "a bit the file lacks");
            prop_assert_eq!(wanted & !if dir { 0o755 } else { 0o644 }, 0, "beyond the rule");
            prop_assert_eq!(fault.remedy, Remedy::Node);
        }
        prop_assert_eq!(finding.status == Status::Met, finding.faults.is_empty());
    }

    /// Renewal is judged by the clock: a certificate is past half its life exactly when more than half of it has gone.
    #[test]
    fn half_life_is_judged_by_the_clock(lives in prop::collection::vec((0i64..1_000_000, 3600i64..1_000_000), 1..5),
                                        now in 0i64..3_000_000) {
        let snapshot = Snapshot {
            pki: vec![PkiFile {
                path: "/etc/kubernetes/pki/x.crt".into(),
                mode: 0o644,
                certificates: lives.iter().map(|(start, life)| tundra_check::Certificate {
                    common_name: "c".into(), issuer: "ca".into(), not_before: *start, not_after: start + life,
                    ..Default::default()
                }).collect(),
            }],
            now,
            ..Default::default()
        };
        let check = checks().iter().find(|c| c.rule.vuln == "TUNDRA-005").unwrap();
        let fresh = lives.iter().all(|(start, life)| now - start <= life / 2);
        prop_assert_eq!(check.run(&snapshot).status, if fresh { Status::Met } else { Status::NotMet });
    }

    /// V-242415 fails exactly when some pod takes a Secret through its environment, by `env` or `envFrom`, in any of its
    /// containers, however the pods are made; and the evidence names every such variable.
    #[test]
    fn secrets_in_the_environment_are_found_wherever_they_are(
        pods in prop::collection::vec(prop::collection::vec((0u8..3, any::<bool>(), any::<bool>()), 1..4), 0..6)
    ) {
        let mut items = Vec::new();
        let mut expected = Vec::new();
        for (i, containers) in pods.iter().enumerate() {
            let mut list = Vec::new();
            for (j, (kind, secret_env, secret_from)) in containers.iter().enumerate() {
                let name = format!("c{j}");
                let env = if *secret_env {
                    expected.push(format!("{name}:S{i}"));
                    serde_json::json!([{"name": format!("S{i}"), "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}},
                                       {"name": "PLAIN", "value": "x"}])
                } else {
                    serde_json::json!([{"name": "PLAIN", "value": "x"}])
                };
                let from = if *secret_from {
                    expected.push(format!("{name}:envFrom"));
                    serde_json::json!([{"secretRef": {"name": "s"}}, {"configMapRef": {"name": "m"}}])
                } else {
                    serde_json::json!([{"configMapRef": {"name": "m"}}])
                };
                list.push((["containers", "initContainers", "ephemeralContainers"][*kind as usize],
                           serde_json::json!({"name": name, "env": env, "envFrom": from})));
            }
            let mut spec = serde_json::Map::new();
            for (key, c) in list {
                spec.entry(key).or_insert_with(|| serde_json::json!([])).as_array_mut().unwrap().push(c);
            }
            items.push(serde_json::json!({"kind": "Pod", "metadata": {"namespace": "app", "name": format!("p{i}")},
                                          "spec": spec}));
        }
        let cluster = tundra_check::cluster::parse(&serde_json::json!({"kind": "List", "items": items}).to_string()).unwrap();
        let found: Vec<String> = cluster.pods.iter().flat_map(|p| p.env_secrets.clone()).collect();
        let mut found_sorted = found.clone();
        found_sorted.sort();
        let mut expected_sorted = expected.clone();
        expected_sorted.sort();
        prop_assert_eq!(found_sorted, expected_sorted);
        let snapshot = Snapshot { cluster: Some(cluster), ..Default::default() };
        let check = checks().iter().find(|c| c.rule.vuln == "V-242415").unwrap();
        prop_assert_eq!(check.run(&snapshot).status, if expected.is_empty() { Status::Met } else { Status::NotMet });
    }
}

proptest! {
    /// Redaction never drops or alters who, when, which pod or the verb, whatever the command: either every argument
    /// after the program is blanked and the event marked, exactly when the command looks secret, or nothing changes.
    #[test]
    fn redaction_keeps_the_record_and_blanks_all_or_nothing(
        args in prop::collection::vec(prop_oneof![
            "[a-z/._-]{1,10}",
            Just("password".to_string()), Just("--token=x".to_string()), Just("-----BEGIN".to_string()),
        ], 1..8)
    ) {
        use tundra_check::redact::{looks_secret, redact, BLANK, REDACTED};
        let query: Vec<String> = args.iter().map(|a| format!("command={a}")).collect();
        let mut event = serde_json::json!({
            "user": {"username": "someone"}, "verb": "create", "requestReceivedTimestamp": "t",
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "ns", "name": "p"},
            "requestURI": format!("/api/v1/namespaces/ns/pods/p/exec?{}&container=c", query.join("&")),
        });
        let before = event.clone();
        let changed = redact(&mut event);
        prop_assert_eq!(changed, looks_secret(&args.join(" ")));
        for keep in ["user", "verb", "requestReceivedTimestamp", "objectRef"] {
            prop_assert_eq!(&event[keep], &before[keep]);
        }
        if changed {
            let uri = event["requestURI"].as_str().unwrap();
            let blanks = format!("command={BLANK}");
            prop_assert_eq!(uri.matches(&blanks).count(), args.len() - 1);
            let program = format!("/api/v1/namespaces/ns/pods/p/exec?command={}", args[0]);
            prop_assert!(uri.starts_with(&program), "the program stays: {}", uri);
            prop_assert!(event["annotations"][REDACTED].is_string());
        } else {
            prop_assert_eq!(&event, &before);
        }
    }
}

fn version_text() -> impl Strategy<Value = String> {
    (
        0u64..4,
        0u64..4,
        0u64..4,
        proptest::option::of(prop::collection::vec(
            prop_oneof!["[0-9]{1,2}", "[a-z]{1,4}"],
            1..3,
        )),
    )
        .prop_map(|(a, b, c, pre)| match pre {
            Some(p) => format!("{a}.{b}.{c}-{}", p.join(".")),
            None => format!("{a}.{b}.{c}"),
        })
}

proptest! {
    /// Version comparison is a total order: consistent with equality, antisymmetric and transitive, whatever the
    /// prereleases; and without prereleases it is the numbers' own order.
    #[test]
    fn versions_are_totally_ordered(a in version_text(), b in version_text(), c in version_text()) {
        use std::cmp::Ordering;
        use tundra_check::vulns::Version;
        let (x, y, z) = (Version::parse(&a).unwrap(), Version::parse(&b).unwrap(), Version::parse(&c).unwrap());
        prop_assert_eq!(x.cmp(&y), y.cmp(&x).reverse());
        prop_assert_eq!(x.cmp(&y) == Ordering::Equal, x == y);
        if x <= y && y <= z {
            prop_assert!(x <= z);
        }
        if x.prerelease.is_empty() && y.prerelease.is_empty() {
            prop_assert_eq!(x.cmp(&y), x.numbers.cmp(&y.numbers));
        }
        prop_assert!(Version::parse("0").unwrap() < x, "0 is below every version");
    }

    /// One range from an introduction to a fix affects a version exactly when it is at or past the introduction and
    /// before the fix, and names that fix.
    #[test]
    fn a_range_affects_exactly_between_introduction_and_fix(i in version_text(), f in version_text(), v in version_text()) {
        use tundra_check::vulns::{affects, Event, Version};
        let (iv, fv, vv) = (Version::parse(&i).unwrap(), Version::parse(&f).unwrap(), Version::parse(&v).unwrap());
        prop_assume!(iv < fv);
        let events = vec![Event::Introduced(i.clone()), Event::Fixed(f.clone())];
        let inside = iv <= vv && vv < fv;
        prop_assert_eq!(affects(&events, &v), inside.then_some(Some(f.clone())));
    }
}

fn subject() -> impl Strategy<Value = tundra_check::rule::Subject> {
    use tundra_check::rule::Subject;
    let text = || "[ -~]{0,24}";
    prop_oneof![
        (text(), 0u32..0o10000, 0u32..0o10000).prop_map(|(path, found, wanted)| {
            Subject::FileMode {
                path,
                found,
                wanted,
            }
        }),
        (text(), any::<u32>(), any::<u32>(), any::<(u32, u32)>()).prop_map(
            |(path, uid, gid, wanted)| Subject::FileOwner {
                path,
                uid,
                gid,
                wanted
            }
        ),
        (text(), text(), prop::option::of(text())).prop_map(|(program, name, found)| {
            Subject::Flag {
                program,
                name,
                found,
            }
        }),
        (text(), prop::option::of(any::<u32>()))
            .prop_map(|(program, pid)| Subject::Program { program, pid }),
        (text(), text(), text(), any::<u16>(), any::<bool>()).prop_map(
            |(program, protocol, address, port, found)| {
                Subject::Listener {
                    program,
                    protocol,
                    address,
                    port,
                    found,
                }
            }
        ),
        (text(), text(), text()).prop_map(|(kind, namespace, name)| Subject::Object {
            kind,
            namespace,
            name
        }),
    ]
}

proptest! {
    /// A fault, written as the checks write it, reads back as itself, whatever it holds: the node agent in the cluster
    /// reads exactly what the node agent on the node found.
    #[test]
    fn a_fault_reads_back_as_itself(subject in subject()) {
        let fault = tundra_check::rule::Fault::new(subject);
        let text = serde_json::to_string(&fault).unwrap();
        prop_assert_eq!(serde_json::from_str::<tundra_check::rule::Fault>(&text).unwrap(), fault);
    }
}
