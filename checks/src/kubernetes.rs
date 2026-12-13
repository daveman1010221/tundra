//! DISA's Kubernetes STIG, Version 2 Release 6: the rules checked so far, and their checks.
//!
//! Each check judges the effective value a component runs with: a flag left out is the component's default for
//! Kubernetes 1.37, which the check states. Where the STIG's own check is a `grep` that passes on a flag's absence while
//! the default is the unsafe value (`--anonymous-auth`), the check here does not pass.

use serde_yaml::Value;

use crate::duration;
use crate::rule::{Finding, Rule, Severity, Status};
use crate::snapshot::{FileRole, Snapshot};

/// A rule and how it is judged.
pub struct Check {
    pub rule: Rule,
    pub judge: fn(&Snapshot) -> (Status, String),
}

impl Check {
    pub fn run(&'static self, snapshot: &Snapshot) -> Finding {
        let (status, evidence) = (self.judge)(snapshot);
        Finding {
            rule: &self.rule,
            status,
            evidence,
        }
    }
}

/// Every check, in the STIG's order of vulnerability id.
pub fn checks() -> &'static [Check] {
    CHECKS
}

/// Every check's finding against `snapshot`.
pub fn run_all(snapshot: &Snapshot) -> Vec<Finding> {
    checks().iter().map(|c| c.run(snapshot)).collect()
}

const APISERVER: &str = "kube-apiserver";
const CONTROLLER_MANAGER: &str = "kube-controller-manager";
const SCHEDULER: &str = "kube-scheduler";
const ETCD: &str = "etcd";
const KUBELET: &str = "kubelet";
const KUBE_PROXY: &str = "kube-proxy";

/// `program`'s flag `name`, judged by `ok` on its value (`None` when not given); not applicable when the node does not
/// run `program`.
fn flag(
    snapshot: &Snapshot,
    program: &str,
    name: &str,
    ok: impl Fn(Option<&str>) -> bool,
    default: &str,
) -> (Status, String) {
    let Some(process) = snapshot.component(program) else {
        return (
            Status::NotApplicable,
            format!("this node runs no {program}"),
        );
    };
    let flags = process.flags();
    let value = flags.get(name);
    let said = match value {
        Some(v) => format!("{program} (pid {}) runs with --{name}={v}", process.pid),
        None => format!(
            "{program} (pid {}) runs without --{name} ({default})",
            process.pid
        ),
    };
    (
        if ok(value) {
            Status::Met
        } else {
            Status::NotMet
        },
        said,
    )
}

fn tls_min_at_least_1_2(value: Option<&str>) -> bool {
    matches!(value, Some("VersionTLS12") | Some("VersionTLS13"))
}

/// The kubelet's setting at `path` as text, for evidence.
fn setting_text(value: Option<&Value>) -> String {
    match value {
        None => "not set".to_string(),
        Some(Value::String(s)) => format!("{s:?}"),
        Some(other) => serde_yaml::to_string(other)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

/// The kubelet, and its configuration file; not applicable when the node runs no kubelet.
fn kubelet(snapshot: &Snapshot) -> Result<crate::flags::Flags, (Status, String)> {
    match snapshot.component(KUBELET) {
        Some(p) => Ok(p.flags()),
        None => Err((
            Status::NotApplicable,
            "this node runs no kubelet".to_string(),
        )),
    }
}

/// A kubelet flag the STIG forbids, because its configuration file must say it instead.
fn forbidden_kubelet_flag(flags: &crate::flags::Flags, name: &str) -> Option<(Status, String)> {
    flags.get(name).map(|v| {
        (
            Status::NotMet,
            format!(
                "the kubelet runs with --{name}={v}; the setting belongs in its configuration file"
            ),
        )
    })
}

/// `program`'s `names` flags, each set and not empty: a certificate and its key, given together or not at all.
fn both(snapshot: &Snapshot, program: &str, names: [&str; 2]) -> (Status, String) {
    let Some(process) = snapshot.component(program) else {
        return (
            Status::NotApplicable,
            format!("this node runs no {program}"),
        );
    };
    let flags = process.flags();
    let missing: Vec<&str> = names
        .into_iter()
        .filter(|n| flags.get(n).is_none_or(str::is_empty))
        .collect();
    if missing.is_empty() {
        (
            Status::Met,
            names
                .map(|n| format!("--{n}={}", flags.get(n).unwrap_or("")))
                .join(" "),
        )
    } else {
        (
            Status::NotMet,
            format!("{program} runs without --{}", missing.join(", --")),
        )
    }
}

/// Whether a file is within the STIG's "644 or more restrictive", or a directory within 755 with no write but its
/// owner's (etcd keeps its data in 700 directories: a directory needs its search bit, which 644 would forbid).
fn within(f: &crate::snapshot::NodeFile) -> bool {
    if f.dir {
        f.mode & !0o755 == 0
    } else {
        f.mode & !0o644 == 0
    }
}

/// The files of `roles` on a node that runs `program`, each within the STIG's modes; named where not.
fn modes(
    snapshot: &Snapshot,
    roles: &[crate::snapshot::FileRole],
    program: &str,
    what: &str,
) -> (Status, String) {
    if snapshot.component(program).is_none() {
        return (
            Status::NotApplicable,
            format!("this node runs no {program}"),
        );
    }
    let files: Vec<&crate::snapshot::NodeFile> = snapshot
        .files
        .iter()
        .filter(|f| roles.contains(&f.role))
        .collect();
    if files.is_empty() {
        return (
            Status::NotMet,
            format!("{what}: not found where the component says it is"),
        );
    }
    let loose: Vec<String> = files
        .iter()
        .filter(|f| !within(f))
        .map(|f| format!("{} ({:o})", f.path, f.mode))
        .collect();
    if loose.is_empty() {
        let shown: Vec<String> = files
            .iter()
            .take(4)
            .map(|f| format!("{} {:o}", f.path, f.mode))
            .collect();
        let more = if files.len() > 4 {
            format!(" and {} more", files.len() - 4)
        } else {
            String::new()
        };
        (Status::Met, format!("{what}: {}{more}", shown.join(", ")))
    } else {
        (
            Status::NotMet,
            format!("{what} more permissive than 644: {}", listed(&loose)),
        )
    }
}

/// The files of `roles` on a node that runs `program`, each owned by the node's root (`root:root` as the node sees
/// it: uid and gid 0 in its user namespace, on a rootless node the unprivileged host user that runs it).
fn owned(snapshot: &Snapshot, roles: &[FileRole], program: &str, what: &str) -> (Status, String) {
    if snapshot.component(program).is_none() {
        return (
            Status::NotApplicable,
            format!("this node runs no {program}"),
        );
    }
    let files: Vec<&crate::snapshot::NodeFile> = snapshot
        .files
        .iter()
        .filter(|f| roles.contains(&f.role))
        .collect();
    if files.is_empty() {
        if roles == [FileRole::Manifest] {
            return (
                Status::NotApplicable,
                "no static pod manifests: the kubelet runs none (V-242397)".to_string(),
            );
        }
        return (
            Status::NotMet,
            format!("{what}: not found where the component says it is"),
        );
    }
    let others: Vec<String> = files
        .iter()
        .filter(|f| f.uid != 0 || f.gid != 0)
        .map(|f| format!("{} ({}:{})", f.path, f.uid, f.gid))
        .collect();
    let host = snapshot
        .root_on_host
        .map(|u| format!(", host uid {u}"))
        .unwrap_or_default();
    if others.is_empty() {
        (
            Status::Met,
            format!(
                "{what}: {} files, each root:root in the node (uid 0 in its user namespace{host})",
                files.len()
            ),
        )
    } else {
        (
            Status::NotMet,
            format!("{what} not root:root: {}", listed(&others)),
        )
    }
}

/// The Kubernetes version a component's binary was built as, from the binary it runs: Tundra's live in the Nix store
/// as `kubernetes-<version>-<output>` (Go records no -ldflags in the build information, where the version is set).
fn kubernetes_version(process: &crate::snapshot::Process) -> Option<String> {
    let exe = process.exe.as_ref()?;
    let rest = exe.split("-kubernetes-").nth(1)?;
    let version: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    (version.split('.').count() == 3).then(|| format!("v{version}"))
}

/// A cluster check given no cluster state.
fn no_cluster() -> (Status, String) {
    (
        Status::NotApplicable,
        "no cluster state was given (--cluster): the cluster's checks judge what its API answered"
            .to_string(),
    )
}

/// The first ten of `items`, and how many more.
fn listed(items: &[impl AsRef<str>]) -> String {
    let shown: Vec<&str> = items.iter().take(10).map(AsRef::as_ref).collect();
    if items.len() > 10 {
        format!("{} and {} more", shown.join(", "), items.len() - 10)
    } else {
        shown.join(", ")
    }
}

/// The resources whose request and response bodies carry secrets: recorded at Metadata only, by decision.
const SECRET_BEARING: &[&str] = &["secrets", "serviceaccounts/token", "tokenreviews"];

/// The API server's `name` flag, a number at least `least`.
fn at_least(snapshot: &Snapshot, name: &str, least: u64, default: &str) -> (Status, String) {
    flag(
        snapshot,
        APISERVER,
        name,
        |v| {
            v.and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|n| n >= least)
        },
        default,
    )
}

/// Whether a listen URL's host is the loopback (`127.0.0.0/8`, `::1`, `localhost`).
fn loopback_url(url: &str) -> bool {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority),
    };
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// The Go FIPS 140-3 modules certified by NIST's CMVP that Go can be built with (GOFIPS140): Go's own list
/// (lib/fips140/certified.txt in Go 1.26.10).
pub const CERTIFIED_FIPS_MODULES: &[&str] = &["v1.0.0-c2097c7c"];

/// The longest a component's certificate may live: seven days, and five minutes' allowance for clock skew at issue.
pub const MAX_LEAF_LIFE: i64 = 7 * 86_400 + 300;

/// Every component certificate (not a CA's) in the node's PKI, with its file.
fn leaf_certificates(snapshot: &Snapshot) -> Vec<(&str, &crate::certificate::Certificate)> {
    snapshot
        .pki
        .iter()
        .flat_map(|f| {
            f.certificates
                .iter()
                .filter(|c| !c.is_ca)
                .map(move |c| (f.path.as_str(), c))
        })
        .collect()
}

/// The common name of the CA that issues kubelets' serving certificates, and nothing else.
pub const KUBELET_SERVING_CA: &str = "kubelet-serving-ca";

/// Every file under the node's PKI with the extension `ext` is no more permissive than `allowed`.
fn pki_modes(snapshot: &Snapshot, ext: &str, allowed: u32) -> (Status, String) {
    let files: Vec<_> = snapshot
        .pki
        .iter()
        .filter(|f| f.path.ends_with(ext))
        .collect();
    if files.is_empty() {
        return (
            Status::NotApplicable,
            format!("this node has no {ext} files in its PKI"),
        );
    }
    let loose: Vec<String> = files
        .iter()
        .filter(|f| f.mode & !allowed != 0)
        .map(|f| format!("{} {:o}", f.path, f.mode))
        .collect();
    if loose.is_empty() {
        (
            Status::Met,
            format!(
                "all {} {ext} files are {:o} or tighter",
                files.len(),
                allowed
            ),
        )
    } else {
        (
            Status::NotMet,
            format!("more permissive than {:o}: {}", allowed, loose.join(", ")),
        )
    }
}

static CHECKS: &[Check] = &[
    Check {
        rule: Rule {
            vuln: "V-242376",
            rule: "SV-242376r960759_rule",
            stig_id: "CNTR-K8-000150",
            severity: Severity::CatII,
            title: "The Kubernetes Controller Manager must use TLS 1.2, at a minimum.",
            ccis: &["CCI-000068"],
        },
        judge: |s| {
            flag(
                s,
                CONTROLLER_MANAGER,
                "tls-min-version",
                tls_min_at_least_1_2,
                "not configured",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242377",
            rule: "SV-242377r960759_rule",
            stig_id: "CNTR-K8-000160",
            severity: Severity::CatII,
            title: "The Kubernetes Scheduler must use TLS 1.2, at a minimum.",
            ccis: &["CCI-000068"],
        },
        judge: |s| {
            flag(
                s,
                SCHEDULER,
                "tls-min-version",
                tls_min_at_least_1_2,
                "not configured",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242378",
            rule: "SV-242378r960759_rule",
            stig_id: "CNTR-K8-000170",
            severity: Severity::CatII,
            title: "The Kubernetes API Server must use TLS 1.2, at a minimum.",
            ccis: &["CCI-000068"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "tls-min-version",
                tls_min_at_least_1_2,
                "not configured",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242379",
            rule: "SV-242379r960759_rule",
            stig_id: "CNTR-K8-000180",
            severity: Severity::CatII,
            title: "The Kubernetes etcd must use TLS (--auto-tls configured false).",
            ccis: &["CCI-000068"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "auto-tls",
                |v| v == Some("false"),
                "not configured; the STIG requires it stated",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242380",
            rule: "SV-242380r960759_rule",
            stig_id: "CNTR-K8-000190",
            severity: Severity::CatII,
            title: "The Kubernetes etcd must use TLS for peers (--peer-auto-tls configured false).",
            ccis: &["CCI-000068"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "peer-auto-tls",
                |v| v == Some("false"),
                "not configured; the STIG requires it stated",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242384",
            rule: "SV-242384r1137638_rule",
            stig_id: "CNTR-K8-000300",
            severity: Severity::CatII,
            title: "The Kubernetes Scheduler must have secure binding.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            flag(
                s,
                SCHEDULER,
                "bind-address",
                |v| v == Some("127.0.0.1"),
                "default 0.0.0.0",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242385",
            rule: "SV-242385r1137638_rule",
            stig_id: "CNTR-K8-000310",
            severity: Severity::CatII,
            title: "The Kubernetes Controller Manager must have secure binding.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            flag(
                s,
                CONTROLLER_MANAGER,
                "bind-address",
                |v| v == Some("127.0.0.1"),
                "default 0.0.0.0",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242387",
            rule: "SV-242387r1137639_rule",
            stig_id: "CNTR-K8-000330",
            severity: Severity::CatI,
            title: "The Kubernetes Kubelet must have the readOnlyPort flag disabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "read-only-port") {
                return found;
            }
            match s.kubelet_setting(&["readOnlyPort"]) {
                None => (
                    Status::Met,
                    "readOnlyPort is not set: 0 for a kubelet given a configuration file"
                        .to_string(),
                ),
                Some(v) if v.as_u64() == Some(0) => (Status::Met, "readOnlyPort: 0".to_string()),
                Some(v) => (
                    Status::NotMet,
                    format!("readOnlyPort: {}", setting_text(Some(v))),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242390",
            rule: "SV-242390r1137640_rule",
            stig_id: "CNTR-K8-000360",
            severity: Severity::CatI,
            title: "The Kubernetes API server must have anonymous authentication disabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "anonymous-auth",
                |v| v == Some("false"),
                "default true: anonymous requests are accepted, though a grep for the flag finds nothing",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242391",
            rule: "SV-242391r1137638_rule",
            stig_id: "CNTR-K8-000370",
            severity: Severity::CatI,
            title: "The Kubernetes Kubelet must have anonymous authentication disabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "anonymous-auth") {
                return found;
            }
            let enabled = s.kubelet_setting(&["authentication", "anonymous", "enabled"]);
            let said = format!(
                "authentication.anonymous.enabled: {}",
                setting_text(enabled)
            );
            match enabled.and_then(Value::as_bool) {
                Some(false) => (Status::Met, said),
                _ => (Status::NotMet, said),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242392",
            rule: "SV-242392r1137639_rule",
            stig_id: "CNTR-K8-000380",
            severity: Severity::CatI,
            title: "The Kubernetes kubelet must enable explicit authorization.",
            ccis: &["CCI-000213"],
        },
        // The divergence decided for tundra: no webhook. The kubelet authenticates callers by client certificate
        // alone, from a CA that issues only the API server's certificate, so the API server is its only caller and
        // decides, by RBAC, who may reach a kubelet; the kubelet's own authorization stays AlwaysAllow. This check
        // verifies what the divergence rests on in the kubelet's configuration; that the CA issues nothing else is the
        // PKI's to show.
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "authorization-mode") {
                return found;
            }
            let mode = s
                .kubelet_setting(&["authorization", "mode"])
                .and_then(Value::as_str);
            let anonymous = s
                .kubelet_setting(&["authentication", "anonymous", "enabled"])
                .and_then(Value::as_bool);
            let webhook = s
                .kubelet_setting(&["authentication", "webhook", "enabled"])
                .and_then(Value::as_bool);
            let client_ca = s
                .kubelet_setting(&["authentication", "x509", "clientCAFile"])
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty());
            // The divergence rests on the kubelet's CA being its own: one shared with the cluster would let every
            // certificate the cluster issued, other nodes' kubelets' included, call this kubelet with everything allowed.
            let own_ca = match (&s.kubelet_client_ca, &s.cluster_ca) {
                (Some(kubelet), Some(cluster)) => kubelet.trim() != cluster.trim(),
                (Some(_), None) => true,
                (None, _) => false,
            };
            match (mode, anonymous, webhook, client_ca) {
                (Some("Webhook"), _, _, _) => {
                    (Status::Met, "authorization.mode: Webhook".to_string())
                }
                (Some("AlwaysAllow"), Some(false), Some(false) | None, Some(ca)) if !own_ca => (
                    Status::NotMet,
                    format!(
                        "authorization.mode: AlwaysAllow with callers authenticated by {ca}, which is not a CA of \
                         the kubelet's own (it is the cluster's, or could not be read): every certificate the \
                         cluster issued may call this kubelet with everything allowed"
                    ),
                ),
                (Some("AlwaysAllow"), Some(false), Some(false) | None, Some(ca)) => (
                    Status::Divergence,
                    format!(
                        "authorization.mode: AlwaysAllow, by decision: anonymous access off, no webhook, callers \
                         authenticated only by client certificates from {ca}, a CA of the kubelet's own, not the \
                         cluster's, issuing only the API server's certificate; who may reach the kubelet is decided \
                         by RBAC at the API server"
                    ),
                ),
                _ => (
                    Status::NotMet,
                    format!(
                        "authorization.mode: {}; anonymous access {}; client CA {}",
                        mode.unwrap_or("not set (default AlwaysAllow)"),
                        match anonymous {
                            Some(false) => "off",
                            _ => "on",
                        },
                        client_ca.unwrap_or("not set"),
                    ),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242397",
            rule: "SV-242397r1137638_rule",
            stig_id: "CNTR-K8-000440",
            severity: Severity::CatI,
            title: "The Kubernetes kubelet staticPodPath must not enable static pods.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "pod-manifest-path") {
                return found;
            }
            match s
                .kubelet_setting(&["staticPodPath"])
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
            {
                None => (
                    Status::Met,
                    "staticPodPath is not set: the kubelet runs no static pods".to_string(),
                ),
                Some(path) => (Status::NotMet, format!("staticPodPath: {path}")),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242409",
            rule: "SV-242409r960963_rule",
            stig_id: "CNTR-K8-000910",
            severity: Severity::CatII,
            title: "Kubernetes Controller Manager must disable profiling.",
            ccis: &["CCI-000381"],
        },
        judge: |s| {
            flag(
                s,
                CONTROLLER_MANAGER,
                "profiling",
                |v| v == Some("false"),
                "default true",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242420",
            rule: "SV-242420r1043178_rule",
            stig_id: "CNTR-K8-001420",
            severity: Severity::CatII,
            title: "Kubernetes Kubelet must have the SSL Certificate Authority set.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "client-ca-file") {
                return found;
            }
            let ca = s.kubelet_setting(&["authentication", "x509", "clientCAFile"]);
            match ca.and_then(Value::as_str).filter(|p| !p.is_empty()) {
                Some(path) => (
                    Status::Met,
                    format!("authentication.x509.clientCAFile: {path}"),
                ),
                None => (
                    Status::NotMet,
                    format!("authentication.x509.clientCAFile: {}", setting_text(ca)),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242424",
            rule: "SV-242424r1043178_rule",
            stig_id: "CNTR-K8-001460",
            severity: Severity::CatII,
            title: "Kubernetes Kubelet must enable tlsPrivateKeyFile for client authentication to secure service.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "tls-private-key-file") {
                return found;
            }
            let set = s.kubelet_setting(&["tlsPrivateKeyFile"]);
            match set.and_then(Value::as_str).filter(|p| !p.is_empty()) {
                Some(path) => (Status::Met, format!("tlsPrivateKeyFile: {path}")),
                None => (
                    Status::NotMet,
                    format!("tlsPrivateKeyFile: {}", setting_text(set)),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242425",
            rule: "SV-242425r1043178_rule",
            stig_id: "CNTR-K8-001470",
            severity: Severity::CatII,
            title: "Kubernetes Kubelet must enable tlsCertFile for client authentication to secure service.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "tls-cert-file") {
                return found;
            }
            let set = s.kubelet_setting(&["tlsCertFile"]);
            match set.and_then(Value::as_str).filter(|p| !p.is_empty()) {
                Some(path) => (Status::Met, format!("tlsCertFile: {path}")),
                None => (
                    Status::NotMet,
                    format!("tlsCertFile: {}", setting_text(set)),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242438",
            rule: "SV-242438r961620_rule",
            stig_id: "CNTR-K8-002600",
            severity: Severity::CatII,
            title: "Kubernetes API Server must configure timeouts to limit attack surface.",
            ccis: &["CCI-002415"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "request-timeout",
                |v| v.and_then(duration::parse).is_some_and(|d| d > 0),
                "not configured",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242466",
            rule: "SV-242466r961863_rule",
            stig_id: "CNTR-K8-003330",
            severity: Severity::CatII,
            title: "The Kubernetes PKI CRT must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| pki_modes(s, ".crt", 0o644),
    },
    Check {
        rule: Rule {
            vuln: "V-242467",
            rule: "SV-242467r961863_rule",
            stig_id: "CNTR-K8-003340",
            severity: Severity::CatII,
            title: "The Kubernetes PKI keys must have file permissions set to 600 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| pki_modes(s, ".key", 0o600),
    },
    Check {
        rule: Rule {
            vuln: "V-245541",
            rule: "SV-245541r1069469_rule",
            stig_id: "CNTR-K8-001300",
            severity: Severity::CatII,
            title: "Kubernetes Kubelet must not disable timeouts.",
            ccis: &["CCI-001133"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "streaming-connection-idle-timeout")
            {
                return found;
            }
            let set = s.kubelet_setting(&["streamingConnectionIdleTimeout"]);
            let said = format!("streamingConnectionIdleTimeout: {}", setting_text(set));
            // The STIG's check: a finding if not configured, or less than five minutes.
            match set.and_then(Value::as_str).and_then(duration::parse) {
                Some(d) if d >= 300_000_000_000 => (Status::Met, said),
                _ => (Status::NotMet, said),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242398",
            rule: "SV-242398r1137640_rule",
            stig_id: "CNTR-K8-000450",
            severity: Severity::CatII,
            title: "Kubernetes DynamicAuditing must not be enabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let apiserver = s.component(APISERVER);
            let kubelet = s.component(KUBELET);
            if apiserver.is_none() && kubelet.is_none() {
                return (
                    Status::NotApplicable,
                    "this node runs no API server and no kubelet".to_string(),
                );
            }
            let mut faults = Vec::new();
            if let Some(a) = apiserver
                && a.flags()
                    .get("feature-gates")
                    .is_some_and(|g| g.contains("DynamicAuditing=true"))
            {
                faults.push("the API server's --feature-gates enable DynamicAuditing".to_string());
            }
            if let Some(k) = kubelet
                && k.flags().has("feature-gates")
            {
                faults
                    .push("the kubelet runs with --feature-gates on its command line".to_string());
            }
            if s.kubelet_config
                .as_ref()
                .and_then(|c| c.get("featureGates")?.get("DynamicAuditing")?.as_bool())
                == Some(true)
            {
                faults.push("the kubelet's featureGates enable DynamicAuditing".to_string());
            }
            if faults.is_empty() {
                (
                    Status::Met,
                    "DynamicAuditing is enabled nowhere".to_string(),
                )
            } else {
                (Status::NotMet, faults.join("; "))
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242402",
            rule: "SV-242402r960888_rule",
            stig_id: "CNTR-K8-000610",
            severity: Severity::CatII,
            title: "The Kubernetes API Server must have an audit log path set.",
            ccis: &["CCI-001464"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "audit-log-path",
                |v| v.is_some_and(|p| !p.is_empty() && p != "-"),
                "no audit log is written",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242403",
            rule: "SV-242403r986135_rule",
            stig_id: "CNTR-K8-000700",
            severity: Severity::CatII,
            title: "Kubernetes API Server must generate audit records that identify what type of event has occurred, identify the source of the event, contain the event results, identify any users, and identify any containers associated with the event.",
            ccis: &[
                "CCI-000018",
                "CCI-000130",
                "CCI-000131",
                "CCI-000132",
                "CCI-000133",
                "CCI-000134",
                "CCI-000135",
                "CCI-000172",
                "CCI-001403",
                "CCI-001404",
                "CCI-001487",
                "CCI-002264",
            ],
        },
        judge: |s| {
            if s.component(APISERVER).is_none() {
                return (
                    Status::NotApplicable,
                    "this node runs no API server".to_string(),
                );
            }
            let Some(policy) = &s.audit_policy else {
                return (
                    Status::NotMet,
                    "the API server has no audit policy that reads as one".to_string(),
                );
            };
            let Some((last, earlier)) = policy.rules.split_last() else {
                return (
                    Status::NotMet,
                    "the audit policy has no rules: nothing is recorded".to_string(),
                );
            };
            if last.level != "RequestResponse" || !last.resources.is_empty() || last.narrowed {
                return (
                    Status::NotMet,
                    format!(
                        "the last rule is {} for {}, not RequestResponse for every request",
                        last.level,
                        if last.resources.is_empty() {
                            "a narrowed set".to_string()
                        } else {
                            last.resources.join(", ")
                        }
                    ),
                );
            }
            if earlier.is_empty() {
                return (
                    Status::Met,
                    "every request recorded at RequestResponse".to_string(),
                );
            }
            let lowered: Vec<String> = earlier
                .iter()
                .filter(|r| {
                    r.level != "Metadata"
                        || r.narrowed
                        || r.resources.is_empty()
                        || r.resources
                            .iter()
                            .any(|x| !SECRET_BEARING.contains(&x.as_str()))
                })
                .map(|r| {
                    format!(
                        "{} for {}",
                        r.level,
                        if r.resources.is_empty() {
                            "every resource".to_string()
                        } else {
                            r.resources.join(", ")
                        }
                    )
                })
                .collect();
            if lowered.is_empty() {
                let named: Vec<&str> = earlier
                    .iter()
                    .flat_map(|r| r.resources.iter().map(String::as_str))
                    .collect();
                (
                    Status::Divergence,
                    format!(
                        "every request recorded at RequestResponse, but {} at Metadata (who, what, when, the result): \
                         by decision, a record never carries a secret, and their bodies would",
                        named.join(", ")
                    ),
                )
            } else {
                (
                    Status::NotMet,
                    format!(
                        "recorded at less than RequestResponse: {}",
                        lowered.join("; ")
                    ),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242461",
            rule: "SV-242461r961863_rule",
            stig_id: "CNTR-K8-003280",
            severity: Severity::CatII,
            title: "Kubernetes API Server audit logs must be enabled.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            let Some(apiserver) = s.component(APISERVER) else {
                return (
                    Status::NotApplicable,
                    "this node runs no API server".to_string(),
                );
            };
            match (apiserver.flags().get("audit-policy-file"), &s.audit_policy) {
                (None, _) => (
                    Status::NotMet,
                    "the API server runs without --audit-policy-file".to_string(),
                ),
                (Some(path), None) => (
                    Status::NotMet,
                    format!("{path} does not read as an audit policy"),
                ),
                (Some(path), Some(p)) if p.rules.is_empty() => {
                    (Status::NotMet, format!("{path} has no rules"))
                }
                (Some(path), Some(p)) => (
                    Status::Met,
                    format!("{path}: an audit policy of {} rules", p.rules.len()),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242462",
            rule: "SV-242462r961863_rule",
            stig_id: "CNTR-K8-003290",
            severity: Severity::CatII,
            title: "The Kubernetes API Server must be set to audit log max size.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            at_least(
                s,
                "audit-log-maxsize",
                100,
                "default 0: the log is never rotated by size",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242463",
            rule: "SV-242463r961863_rule",
            stig_id: "CNTR-K8-003300",
            severity: Severity::CatII,
            title: "The Kubernetes API Server must be set to audit log maximum backup.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            at_least(
                s,
                "audit-log-maxbackup",
                10,
                "default 0: no limit on the files kept",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242464",
            rule: "SV-242464r961863_rule",
            stig_id: "CNTR-K8-003310",
            severity: Severity::CatII,
            title: "The Kubernetes API Server audit log retention must be set.",
            ccis: &["CCI-000366"],
        },
        judge: |s| at_least(s, "audit-log-maxage", 30, "default 0: no retention by age"),
    },
    Check {
        rule: Rule {
            vuln: "V-242465",
            rule: "SV-242465r961863_rule",
            stig_id: "CNTR-K8-003320",
            severity: Severity::CatII,
            title: "The Kubernetes API Server audit log path must be set.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            let Some(apiserver) = s.component(APISERVER) else {
                return (
                    Status::NotApplicable,
                    "this node runs no API server".to_string(),
                );
            };
            match (apiserver.flags().get("audit-log-path"), s.audit_log_dir) {
                (None, _) => (
                    Status::NotMet,
                    "the API server runs without --audit-log-path".to_string(),
                ),
                (Some(path), Some(true)) if path != "-" => {
                    (Status::Met, format!("{path}, in a directory the node has"))
                }
                (Some(path), _) => (
                    Status::NotMet,
                    format!("{path} is not a path in a directory the node has"),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242436",
            rule: "SV-242436r961359_rule",
            stig_id: "CNTR-K8-002000",
            severity: Severity::CatI,
            title: "The Kubernetes API server must have the ValidatingAdmissionWebhook enabled.",
            ccis: &["CCI-002263"],
        },
        judge: |s| {
            let Some(apiserver) = s.component(APISERVER) else {
                return (
                    Status::NotApplicable,
                    "this node runs no API server".to_string(),
                );
            };
            let disabled = apiserver
                .flags()
                .get("disable-admission-plugins")
                .unwrap_or("")
                .to_string();
            let off: Vec<&str> = ["ValidatingAdmissionWebhook", "ValidatingAdmissionPolicy"]
                .into_iter()
                .filter(|p| disabled.split(',').any(|d| d == *p))
                .collect();
            if off.is_empty() {
                (Status::Met, "ValidatingAdmissionWebhook and ValidatingAdmissionPolicy are on (defaults, not disabled)".to_string())
            } else {
                (
                    Status::NotMet,
                    format!("--disable-admission-plugins turns off {}", off.join(", ")),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-254800",
            rule: "SV-254800r961359_rule",
            stig_id: "CNTR-K8-002011",
            severity: Severity::CatI,
            title: "Kubernetes must have a Pod Security Admission control file configured.",
            ccis: &["CCI-002263"],
        },
        judge: |s| {
            let Some(apiserver) = s.component(APISERVER) else {
                return (
                    Status::NotApplicable,
                    "this node runs no API server".to_string(),
                );
            };
            let Some(path) = apiserver
                .flags()
                .get("admission-control-config-file")
                .map(str::to_string)
            else {
                return (
                    Status::NotMet,
                    "the API server runs without --admission-control-config-file".to_string(),
                );
            };
            let Some(ps) = &s.pod_security else {
                return (
                    Status::NotMet,
                    format!("{path} configures no PodSecurity plugin"),
                );
            };
            let mut faults = Vec::new();
            for (mode, level) in [
                ("enforce", &ps.enforce),
                ("audit", &ps.audit),
                ("warn", &ps.warn),
            ] {
                if level != "restricted" {
                    faults.push(format!("{mode} is {level}, not restricted"));
                }
            }
            if !ps.exemptions.is_empty() {
                faults.push(format!("exempted by name: {}", ps.exemptions.join(", ")));
            }
            if faults.is_empty() {
                (
                    Status::Met,
                    format!(
                        "{path}: restricted enforced, audited and warned by default, nothing exempted"
                    ),
                )
            } else {
                (Status::NotMet, format!("{path}: {}", faults.join("; ")))
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-254801",
            rule: "SV-254801r961359_rule",
            stig_id: "CNTR-K8-002001",
            severity: Severity::CatI,
            title: "Kubernetes must enable PodSecurity admission controller on static pods and Kubelets.",
            ccis: &["CCI-002263"],
        },
        judge: |s| {
            let apiserver = s.component(APISERVER);
            let kubelet = s.component(KUBELET);
            if apiserver.is_none() && kubelet.is_none() {
                return (
                    Status::NotApplicable,
                    "this node runs no API server and no kubelet".to_string(),
                );
            }
            let mut faults = Vec::new();
            if let Some(a) = apiserver {
                let flags = a.flags();
                if flags
                    .get("disable-admission-plugins")
                    .unwrap_or("")
                    .split(',')
                    .any(|p| p == "PodSecurity")
                {
                    faults.push("the API server disables PodSecurity".to_string());
                }
                if flags
                    .get("feature-gates")
                    .is_some_and(|g| g.contains("PodSecurity=false"))
                {
                    faults
                        .push("the API server's --feature-gates turn PodSecurity off".to_string());
                }
            }
            if let Some(k) = kubelet
                && k.flags().has("feature-gates")
            {
                faults
                    .push("the kubelet runs with --feature-gates on its command line".to_string());
            }
            if faults.is_empty() {
                (Status::Met, "PodSecurity admission is on (GA since 1.25, not disabled), and no static pods (V-242397)".to_string())
            } else {
                (Status::NotMet, faults.join("; "))
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242383",
            rule: "SV-242383r1137641_rule",
            stig_id: "CNTR-K8-000290",
            severity: Severity::CatI,
            title: "User-managed resources must be created in dedicated namespaces.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            let others: Vec<&str> = cluster
                .in_empty_namespaces
                .iter()
                .map(String::as_str)
                .filter(|o| *o != "default/Service/kubernetes")
                .collect();
            if others.is_empty() {
                (Status::Met, "default, kube-public and kube-node-lease hold nothing but the kubernetes Service".to_string())
            } else {
                (
                    Status::NotMet,
                    format!("in the namespaces that must be empty: {}", listed(&others)),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242414",
            rule: "SV-242414r1043177_rule",
            stig_id: "CNTR-K8-000960",
            severity: Severity::CatII,
            title: "The Kubernetes cluster must use non-privileged host ports for user pods.",
            ccis: &["CCI-000382"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            let privileged: Vec<String> = cluster
                .pods
                .iter()
                .filter(|p| !crate::cluster::SYSTEM_NAMESPACES.contains(&p.namespace.as_str()))
                .filter(|p| p.host_ports.iter().any(|port| *port < 1024))
                .map(|p| format!("{} ({:?})", p.at(), p.host_ports))
                .collect();
            if privileged.is_empty() {
                (
                    Status::Met,
                    format!(
                        "no user pod of {} asks for a host port below 1024",
                        cluster.pods.len()
                    ),
                )
            } else {
                (
                    Status::NotMet,
                    format!("host ports below 1024: {}", listed(&privileged)),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242415",
            rule: "SV-242415r1069466_rule",
            stig_id: "CNTR-K8-001160",
            severity: Severity::CatI,
            title: "Secrets in Kubernetes must not be stored as environment variables.",
            ccis: &["CCI-004062", "CCI-000196"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            let taking: Vec<String> = cluster
                .pods
                .iter()
                .filter(|p| !p.env_secrets.is_empty())
                .map(|p| format!("{} ({})", p.at(), p.env_secrets.join(", ")))
                .collect();
            if taking.is_empty() {
                (
                    Status::Met,
                    format!(
                        "no pod of {} takes a Secret through its environment",
                        cluster.pods.len()
                    ),
                )
            } else {
                (
                    Status::NotMet,
                    format!("Secrets through the environment: {}", listed(&taking)),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242417",
            rule: "SV-242417r1137643_rule",
            stig_id: "CNTR-K8-001360",
            severity: Severity::CatII,
            title: "Kubernetes must separate user functionality.",
            ccis: &["CCI-001082"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            let mut faults = Vec::new();
            let system: Vec<&crate::cluster::Pod> = cluster
                .pods
                .iter()
                .filter(|p| crate::cluster::SYSTEM_NAMESPACES.contains(&p.namespace.as_str()))
                .collect();
            let elsewhere: Vec<String> = system
                .iter()
                .filter(|p| p.namespace != "kube-system")
                .map(|p| p.at())
                .collect();
            if !elsewhere.is_empty() {
                faults.push(format!(
                    "pods in kube-public or kube-node-lease: {}",
                    listed(&elsewhere)
                ));
            }
            let by_hand: Vec<String> = system
                .iter()
                .filter(|p| p.owners.is_empty())
                .map(|p| p.at())
                .collect();
            if !by_hand.is_empty() {
                faults.push(format!(
                    "pods in kube-system made by hand, no controller's: {}",
                    listed(&by_hand)
                ));
            }
            if !cluster
                .bound_policies
                .iter()
                .any(|p| p == "tundra-system-namespace-components")
            {
                faults.push("tundra-system-namespace-components is not bound: nothing holds who puts workloads into kube-system".to_string());
            }
            if faults.is_empty() {
                (
                    Status::Met,
                    format!(
                        "kube-system holds {} pods, each a controller's, and only the cluster's own bootstrap and controllers \
                         may put workloads there (tundra-system-namespace-components)",
                        system.len()
                    ),
                )
            } else {
                (Status::NotMet, faults.join("; "))
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242381",
            rule: "SV-242381r1043176_rule",
            stig_id: "CNTR-K8-000220",
            severity: Severity::CatI,
            title: "The Kubernetes Controller Manager must create unique service accounts for each work payload.",
            ccis: &["CCI-000015"],
        },
        judge: |s| {
            flag(
                s,
                CONTROLLER_MANAGER,
                "use-service-account-credentials",
                |v| v == Some("true"),
                "default false: every controller acts as the controller manager itself",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242382",
            rule: "SV-242382r1137638_rule",
            stig_id: "CNTR-K8-000270",
            severity: Severity::CatII,
            title: "The Kubernetes API Server must enable Node,RBAC as the authorization mode.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let Some(a) = s.component(APISERVER) else {
                return (
                    Status::NotApplicable,
                    "this node runs no API server".to_string(),
                );
            };
            let modes = a
                .flags()
                .get("authorization-mode")
                .unwrap_or("")
                .to_string();
            let has = |m: &str| modes.split(',').any(|x| x == m);
            if has("Node") && has("RBAC") && !has("AlwaysAllow") {
                (Status::Met, format!("--authorization-mode={modes}"))
            } else {
                (
                    Status::NotMet,
                    format!(
                        "--authorization-mode={modes:?}: Node and RBAC both, and never AlwaysAllow"
                    ),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242389",
            rule: "SV-242389r1137640_rule",
            stig_id: "CNTR-K8-000350",
            severity: Severity::CatII,
            title: "The Kubernetes API server must have the secure port set.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "secure-port",
                |v| v.is_none_or(|p| p != "0"),
                "default 6443",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242400",
            rule: "SV-242400r1137638_rule",
            stig_id: "CNTR-K8-000470",
            severity: Severity::CatII,
            title: "The Kubernetes API server must have Alpha APIs disabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let gates: Vec<String> = [APISERVER, CONTROLLER_MANAGER, SCHEDULER, KUBELET]
                .iter()
                .filter_map(|p| s.component(p))
                .filter(|p| {
                    p.flags()
                        .get("feature-gates")
                        .is_some_and(|g| g.contains("AllAlpha=true"))
                })
                .map(|p| p.program.clone())
                .collect();
            let kubelet = s
                .kubelet_config
                .as_ref()
                .and_then(|c| c.get("featureGates")?.get("AllAlpha")?.as_bool())
                == Some(true);
            if gates.is_empty() && !kubelet {
                (Status::Met, "no component enables AllAlpha".to_string())
            } else {
                (
                    Status::NotMet,
                    format!(
                        "AllAlpha enabled by: {}{}",
                        gates.join(", "),
                        if kubelet {
                            " the kubelet's featureGates"
                        } else {
                            ""
                        }
                    ),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242404",
            rule: "SV-242404r960960_rule",
            stig_id: "CNTR-K8-000850",
            severity: Severity::CatII,
            title: "Kubernetes Kubelet must deny hostname override.",
            ccis: &["CCI-001499"],
        },
        judge: |s| {
            flag(
                s,
                KUBELET,
                "hostname-override",
                |v| v.is_none(),
                "not set: the node is named for its host",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242418",
            rule: "SV-242418r1043178_rule",
            stig_id: "CNTR-K8-001400",
            severity: Severity::CatII,
            title: "The Kubernetes API server must use approved cipher suites.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            const APPROVED: [&str; 4] = [
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            ];
            flag(
                s,
                APISERVER,
                "tls-cipher-suites",
                |v| {
                    v.is_some_and(|v| {
                        let suites: Vec<&str> = v.split(',').collect();
                        APPROVED.iter().all(|a| suites.contains(a))
                            && suites.iter().all(|x| APPROVED.contains(x))
                    })
                },
                "not set: Go's defaults",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242419",
            rule: "SV-242419r1043178_rule",
            stig_id: "CNTR-K8-001410",
            severity: Severity::CatII,
            title: "Kubernetes API Server must have the SSL Certificate Authority set.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "client-ca-file",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: client certificates are not verified",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242421",
            rule: "SV-242421r1043178_rule",
            stig_id: "CNTR-K8-001430",
            severity: Severity::CatII,
            title: "Kubernetes Controller Manager must have the SSL Certificate Authority set.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                CONTROLLER_MANAGER,
                "root-ca-file",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: service accounts get no CA to verify the API server by",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242422",
            rule: "SV-242422r1043178_rule",
            stig_id: "CNTR-K8-001440",
            severity: Severity::CatII,
            title: "Kubernetes API Server must have a certificate for communication.",
            ccis: &["CCI-001184"],
        },
        judge: |s| both(s, APISERVER, ["tls-cert-file", "tls-private-key-file"]),
    },
    Check {
        rule: Rule {
            vuln: "V-242423",
            rule: "SV-242423r1043178_rule",
            stig_id: "CNTR-K8-001450",
            severity: Severity::CatII,
            title: "Kubernetes etcd must enable client authentication to secure service.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "client-cert-auth",
                |v| v == Some("true"),
                "default false: any client is accepted",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242426",
            rule: "SV-242426r1043178_rule",
            stig_id: "CNTR-K8-001480",
            severity: Severity::CatII,
            title: "Kubernetes etcd must enable client authentication to secure service.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "peer-client-cert-auth",
                |v| v == Some("true"),
                "default false: any peer is accepted",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242427",
            rule: "SV-242427r1043178_rule",
            stig_id: "CNTR-K8-001490",
            severity: Severity::CatII,
            title: "Kubernetes etcd must have a key file for secure communication.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "key-file",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: the component has nothing to present or check",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242428",
            rule: "SV-242428r1043178_rule",
            stig_id: "CNTR-K8-001500",
            severity: Severity::CatII,
            title: "Kubernetes etcd must have a certificate for communication.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "cert-file",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: the component has nothing to present or check",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242429",
            rule: "SV-242429r1043178_rule",
            stig_id: "CNTR-K8-001510",
            severity: Severity::CatII,
            title: "Kubernetes etcd must have the SSL Certificate Authority set.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "etcd-cafile",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: etcd is not verified",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242430",
            rule: "SV-242430r1043178_rule",
            stig_id: "CNTR-K8-001520",
            severity: Severity::CatII,
            title: "Kubernetes etcd must have a certificate for communication.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "etcd-certfile",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: the component has nothing to present or check",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242431",
            rule: "SV-242431r1043178_rule",
            stig_id: "CNTR-K8-001530",
            severity: Severity::CatII,
            title: "Kubernetes etcd must have a key file for secure communication.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "etcd-keyfile",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: the component has nothing to present or check",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242432",
            rule: "SV-242432r1043178_rule",
            stig_id: "CNTR-K8-001540",
            severity: Severity::CatII,
            title: "Kubernetes etcd must have peer-cert-file set for secure communication.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "peer-cert-file",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: the component has nothing to present or check",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242433",
            rule: "SV-242433r1043178_rule",
            stig_id: "CNTR-K8-001550",
            severity: Severity::CatII,
            title: "Kubernetes etcd must have a peer-key-file set for secure communication.",
            ccis: &["CCI-001184"],
        },
        judge: |s| {
            flag(
                s,
                ETCD,
                "peer-key-file",
                |v| v.is_some_and(|v| !v.is_empty()),
                "not set: the component has nothing to present or check",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-245542",
            rule: "SV-245542r961632_rule",
            stig_id: "CNTR-K8-002620",
            severity: Severity::CatI,
            title: "Kubernetes API Server must disable basic authentication to protect information in transit.",
            ccis: &["CCI-002448"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "basic-auth-file",
                |v| v.is_none(),
                "not set: no basic authentication",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-245543",
            rule: "SV-245543r961632_rule",
            stig_id: "CNTR-K8-002630",
            severity: Severity::CatI,
            title: "Kubernetes API Server must disable token authentication to protect information in transit.",
            ccis: &["CCI-002448"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "token-auth-file",
                |v| v.is_none(),
                "not set: no static tokens",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-245544",
            rule: "SV-245544r961632_rule",
            stig_id: "CNTR-K8-002640",
            severity: Severity::CatI,
            title: "Kubernetes endpoints must use approved organizational certificate and key pair to protect information in transit.",
            ccis: &["CCI-002448"],
        },
        judge: |s| {
            both(
                s,
                APISERVER,
                ["kubelet-client-certificate", "kubelet-client-key"],
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242407",
            rule: "SV-242407r960960_rule",
            stig_id: "CNTR-K8-000890",
            severity: Severity::CatII,
            title: "The Kubernetes KubeletConfiguration files must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-001499"],
        },
        judge: |s| {
            modes(
                s,
                &[FileRole::KubeletConfig],
                KUBELET,
                "the kubelet's configuration",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242408",
            rule: "SV-242408r960960_rule",
            stig_id: "CNTR-K8-000900",
            severity: Severity::CatII,
            title: "The Kubernetes manifest files must have least privileges.",
            ccis: &["CCI-001499", "CCI-000366"],
        },
        judge: |s| {
            if !s.files.iter().any(|f| f.role == FileRole::Manifest) {
                return (
                    Status::NotApplicable,
                    "no static pod manifests: the kubelet runs none (V-242397)".to_string(),
                );
            }
            modes(
                s,
                &[FileRole::Manifest],
                KUBELET,
                "the static pod manifests",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242447",
            rule: "SV-242447r961863_rule",
            stig_id: "CNTR-K8-003140",
            severity: Severity::CatII,
            title: "The Kubernetes Kube Proxy kubeconfig must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            modes(
                s,
                &[FileRole::KubeProxyKubeconfig],
                KUBE_PROXY,
                "kube-proxy's kubeconfig",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242449",
            rule: "SV-242449r961863_rule",
            stig_id: "CNTR-K8-003160",
            severity: Severity::CatII,
            title: "The Kubernetes Kubelet certificate authority file must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            if let Some(k) = s.component(KUBELET)
                && k.flags().has("client-ca-file")
            {
                return (Status::NotMet, "the kubelet runs with --client-ca-file on its command line, not in its configuration".to_string());
            }
            modes(
                s,
                &[FileRole::KubeletClientCa],
                KUBELET,
                "the kubelet's client CA",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242452",
            rule: "SV-242452r961863_rule",
            stig_id: "CNTR-K8-003190",
            severity: Severity::CatII,
            title: "The Kubernetes kubelet KubeConfig must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            modes(
                s,
                &[FileRole::KubeletKubeconfig],
                KUBELET,
                "the kubelet's kubeconfig",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242456",
            rule: "SV-242456r961863_rule",
            stig_id: "CNTR-K8-003230",
            severity: Severity::CatII,
            title: "The Kubernetes kubelet config must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            modes(
                s,
                &[FileRole::KubeletConfig],
                KUBELET,
                "the kubelet's configuration (its --config, not kubeadm's /var/lib/kubelet/config.yaml)",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242459",
            rule: "SV-242459r961863_rule",
            stig_id: "CNTR-K8-003260",
            severity: Severity::CatII,
            title: "The Kubernetes etcd must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| modes(s, &[FileRole::EtcdData], ETCD, "etcd's data"),
    },
    Check {
        rule: Rule {
            vuln: "V-242460",
            rule: "SV-242460r961863_rule",
            stig_id: "CNTR-K8-003270",
            severity: Severity::CatII,
            title: "The Kubernetes admin kubeconfig must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            modes(
                s,
                &[FileRole::ControlPlaneKubeconfig],
                APISERVER,
                "the control plane's kubeconfigs",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242393",
            rule: "SV-242393r1137639_rule",
            stig_id: "CNTR-K8-000400",
            severity: Severity::CatII,
            title: "Kubernetes Worker Nodes must not have sshd service running.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let running: Vec<String> = s
                .processes
                .iter()
                .filter(|p| p.program == "sshd" || p.program == "dropbear")
                .map(|p| format!("{} (pid {})", p.program, p.pid))
                .collect();
            if running.is_empty() {
                (Status::Met, "no SSH server runs in the node".to_string())
            } else {
                (
                    Status::NotMet,
                    format!("an SSH server runs: {}", running.join(", ")),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242394",
            rule: "SV-242394r1137639_rule",
            stig_id: "CNTR-K8-000410",
            severity: Severity::CatII,
            title: "Kubernetes Worker Nodes must not have the sshd service enabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            if s.ssh_servers.is_empty() {
                (
                    Status::Met,
                    "the node has no SSH server (sshd, dropbear) to enable".to_string(),
                )
            } else {
                (
                    Status::NotMet,
                    format!("the node has an SSH server: {}", s.ssh_servers.join(", ")),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242395",
            rule: "SV-242395r1137639_rule",
            stig_id: "CNTR-K8-000420",
            severity: Severity::CatII,
            title: "Kubernetes dashboard must not be enabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            let dashboard: Vec<String> = cluster
                .pods
                .iter()
                .filter(|p| p.k8s_app.as_deref() == Some("kubernetes-dashboard"))
                .map(|p| p.at())
                .collect();
            if dashboard.is_empty() {
                (
                    Status::Met,
                    "no pod is the Kubernetes dashboard (k8s-app=kubernetes-dashboard)".to_string(),
                )
            } else {
                (
                    Status::NotMet,
                    format!("the dashboard runs: {}", listed(&dashboard)),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242396",
            rule: "SV-242396r1137638_rule",
            stig_id: "CNTR-K8-000430",
            severity: Severity::CatII,
            title: "Kubernetes Kubectl cp command must give expected access and results.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let versions: Vec<String> = s.processes.iter().filter_map(kubernetes_version).collect();
            let Some(version) = versions.first() else {
                return (
                    Status::NotApplicable,
                    "no Kubernetes component here names its version".to_string(),
                );
            };
            let parts: Vec<u64> = version
                .trim_start_matches('v')
                .split(['.', '-', '+'])
                .take(3)
                .filter_map(|x| x.parse().ok())
                .collect();
            if parts.len() == 3 && (parts[0], parts[1], parts[2]) >= (1, 12, 9) {
                (
                    Status::Met,
                    format!(
                        "kubectl is built with the components, from Kubernetes {version} (1.12.9 or newer)"
                    ),
                )
            } else {
                (
                    Status::NotMet,
                    format!("Kubernetes {version}: kubectl before 1.12.9"),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242399",
            rule: "SV-242399r1137639_rule",
            stig_id: "CNTR-K8-000460",
            severity: Severity::CatII,
            title: "Kubernetes DynamicKubeletConfig must not be enabled.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let _ = s;
            (Status::NotApplicable, "DynamicKubeletConfig was removed in Kubernetes 1.24, so it cannot be enabled on this release".to_string())
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242405",
            rule: "SV-242405r960960_rule",
            stig_id: "CNTR-K8-000860",
            severity: Severity::CatII,
            title: "The Kubernetes manifests must be owned by root.",
            ccis: &["CCI-001499"],
        },
        judge: |s| {
            owned(
                s,
                &[FileRole::Manifest],
                KUBELET,
                "the static pod manifests",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242406",
            rule: "SV-242406r960960_rule",
            stig_id: "CNTR-K8-000880",
            severity: Severity::CatII,
            title: "The Kubernetes KubeletConfiguration file must be owned by root.",
            ccis: &["CCI-001499"],
        },
        judge: |s| {
            owned(
                s,
                &[FileRole::KubeletConfig],
                KUBELET,
                "the kubelet's configuration",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242437",
            rule: "SV-242437r961359_rule",
            stig_id: "CNTR-K8-002010",
            severity: Severity::CatI,
            title: "Kubernetes must have a pod security policy set.",
            ccis: &["CCI-002263"],
        },
        judge: |s| {
            let _ = s;
            (Status::NotApplicable, "PodSecurityPolicy was removed in Kubernetes 1.25; Pod Security admission holds pods instead (V-254800)".to_string())
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242444",
            rule: "SV-242444r961863_rule",
            stig_id: "CNTR-K8-003110",
            severity: Severity::CatII,
            title: "The Kubernetes component manifests must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| owned(s, &[FileRole::Manifest], KUBELET, "the component manifests"),
    },
    Check {
        rule: Rule {
            vuln: "V-242446",
            rule: "SV-242446r961863_rule",
            stig_id: "CNTR-K8-003130",
            severity: Severity::CatII,
            title: "The Kubernetes conf files must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            owned(
                s,
                &[FileRole::ControlPlaneKubeconfig],
                APISERVER,
                "the control plane's kubeconfigs",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242448",
            rule: "SV-242448r961863_rule",
            stig_id: "CNTR-K8-003150",
            severity: Severity::CatII,
            title: "The Kubernetes Kube Proxy kubeconfig must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            owned(
                s,
                &[FileRole::KubeProxyKubeconfig],
                KUBE_PROXY,
                "kube-proxy's kubeconfig",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242450",
            rule: "SV-242450r961863_rule",
            stig_id: "CNTR-K8-003170",
            severity: Severity::CatII,
            title: "The Kubernetes Kubelet certificate authority must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            if let Some(k) = s.component(KUBELET)
                && k.flags().has("client-ca-file")
            {
                return (Status::NotMet, "the kubelet runs with --client-ca-file on its command line, not in its configuration".to_string());
            }
            owned(
                s,
                &[FileRole::KubeletClientCa],
                KUBELET,
                "the kubelet's client CA",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242451",
            rule: "SV-242451r961863_rule",
            stig_id: "CNTR-K8-003180",
            severity: Severity::CatII,
            title: "The Kubernetes component PKI must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            if !s.files.iter().any(|f| f.role == FileRole::Pki) {
                return (Status::NotApplicable, "this node has no PKI".to_string());
            }
            let program = if s.component(APISERVER).is_some() {
                APISERVER
            } else {
                KUBELET
            };
            owned(s, &[FileRole::Pki], program, "the PKI")
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242453",
            rule: "SV-242453r961863_rule",
            stig_id: "CNTR-K8-003200",
            severity: Severity::CatII,
            title: "The Kubernetes kubelet KubeConfig file must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            owned(
                s,
                &[FileRole::KubeletKubeconfig],
                KUBELET,
                "the kubelet's kubeconfig",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242454",
            rule: "SV-242454r961863_rule",
            stig_id: "CNTR-K8-003210",
            severity: Severity::CatII,
            title: "The Kubernetes kubeadm.conf must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            let _ = s;
            (Status::NotApplicable, "no kubeadm: Tundra makes its PKI and kubeconfigs with tundra-pki, and has no kubeadm.conf".to_string())
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242455",
            rule: "SV-242455r961863_rule",
            stig_id: "CNTR-K8-003220",
            severity: Severity::CatII,
            title: "The Kubernetes kubeadm.conf must have file permissions set to 644 or more restrictive.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            let _ = s;
            (Status::NotApplicable, "no kubeadm: Tundra makes its PKI and kubeconfigs with tundra-pki, and has no kubeadm.conf".to_string())
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242457",
            rule: "SV-242457r961863_rule",
            stig_id: "CNTR-K8-003240",
            severity: Severity::CatII,
            title: "The Kubernetes kubelet config must be owned by root.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            owned(
                s,
                &[FileRole::KubeletConfig],
                KUBELET,
                "the kubelet's configuration (its --config)",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-001",
            rule: "TUNDRA-001",
            stig_id: "tundra policy",
            severity: Severity::CatI,
            title: "No certificate in a node's PKI is in system:masters, which no RBAC can limit or revoke.",
            ccis: &["CCI-002476", "CCI-000213"],
        },
        judge: |s| {
            if s.pki.is_empty() {
                return (
                    Status::NotApplicable,
                    "this node has no PKI directory".to_string(),
                );
            }
            let masters: Vec<String> = s
                .pki
                .iter()
                .filter(|f| {
                    f.certificates
                        .iter()
                        .any(|c| c.organizations.iter().any(|o| o == "system:masters"))
                })
                .map(|f| f.path.clone())
                .collect();
            if masters.is_empty() {
                let certificates = s.pki.iter().filter(|f| !f.certificates.is_empty()).count();
                (
                    Status::Met,
                    format!("none of the {certificates} certificate files is in system:masters"),
                )
            } else {
                (
                    Status::NotMet,
                    format!("in system:masters: {}", masters.join(", ")),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-002",
            rule: "TUNDRA-002",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "The API server verifies the certificate each kubelet serves with.",
            ccis: &["CCI-002448"],
        },
        judge: |s| {
            flag(
                s,
                APISERVER,
                "kubelet-certificate-authority",
                |v| v.is_some_and(|p| !p.is_empty()),
                "not configured: the API server trusts any certificate a kubelet presents",
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-003",
            rule: "TUNDRA-003",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "A kubelet serves with a certificate from the kubelet-serving CA, not one it signed itself.",
            ccis: &["CCI-002448", "CCI-001184"],
        },
        judge: |s| {
            if let Err(e) = kubelet(s) {
                return e;
            }
            match &s.kubelet_serving {
                None => (
                    Status::NotMet,
                    "the kubelet names no tlsCertFile: it serves with one it signed itself"
                        .to_string(),
                ),
                Some(c) if c.self_signed => (
                    Status::NotMet,
                    format!(
                        "the kubelet's certificate ({}) is self-signed",
                        c.common_name
                    ),
                ),
                Some(c) if c.issuer == KUBELET_SERVING_CA => (
                    Status::Met,
                    format!(
                        "the kubelet serves as {}, issued by {}",
                        c.common_name, c.issuer
                    ),
                ),
                Some(c) => (
                    Status::NotMet,
                    format!(
                        "the kubelet's certificate ({}) is issued by {}, not {KUBELET_SERVING_CA}",
                        c.common_name, c.issuer
                    ),
                ),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-004",
            rule: "TUNDRA-004",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "Every component's certificate lives seven days at most: a short life is the revocation client certificates lack.",
            ccis: &["CCI-000185", "CCI-002450"],
        },
        judge: |s| {
            let leaves = leaf_certificates(s);
            if leaves.is_empty() {
                return (
                    Status::NotApplicable,
                    "this node's PKI holds no component certificate".to_string(),
                );
            }
            let long: Vec<String> = leaves
                .iter()
                .filter(|(_, c)| c.not_after - c.not_before > MAX_LEAF_LIFE)
                .map(|(path, c)| format!("{path} ({} days)", (c.not_after - c.not_before) / 86_400))
                .collect();
            if long.is_empty() {
                (
                    Status::Met,
                    format!(
                        "all {} component certificates live seven days or less",
                        leaves.len()
                    ),
                )
            } else {
                (
                    Status::NotMet,
                    format!("longer than seven days: {}", long.join(", ")),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-005",
            rule: "TUNDRA-005",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "No component's certificate is past half its life: renewal keeps up.",
            ccis: &["CCI-000185"],
        },
        judge: |s| {
            let leaves = leaf_certificates(s);
            if leaves.is_empty() {
                return (
                    Status::NotApplicable,
                    "this node's PKI holds no component certificate".to_string(),
                );
            }
            let stale: Vec<String> = leaves
                .iter()
                .filter(|(_, c)| s.now - c.not_before > (c.not_after - c.not_before) / 2)
                .map(|(path, c)| {
                    if s.now >= c.not_after {
                        format!("{path} (lapsed)")
                    } else {
                        format!("{path} ({} h left)", (c.not_after - s.now) / 3600)
                    }
                })
                .collect();
            if stale.is_empty() {
                (
                    Status::Met,
                    format!(
                        "all {} component certificates have more than half their life left",
                        leaves.len()
                    ),
                )
            } else {
                (
                    Status::NotMet,
                    format!("past half their life: {}", stale.join(", ")),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-006",
            rule: "TUNDRA-006",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "Every CA past half its life has its successor in place: rotation keeps up.",
            ccis: &["CCI-000185"],
        },
        judge: |s| {
            let cas: Vec<&crate::certificate::Certificate> = s
                .pki
                .iter()
                .flat_map(|f| f.certificates.iter().filter(|c| c.is_ca))
                .collect();
            if cas.is_empty() {
                return (
                    Status::NotApplicable,
                    "this node's PKI holds no CA".to_string(),
                );
            }
            let fresh = |c: &crate::certificate::Certificate| {
                s.now - c.not_before <= (c.not_after - c.not_before) / 2
            };
            let mut names: Vec<&str> = cas.iter().map(|c| c.common_name.as_str()).collect();
            names.sort();
            names.dedup();
            let stale: Vec<&str> = names
                .iter()
                .copied()
                .filter(|name| !cas.iter().any(|c| c.common_name == *name && fresh(c)))
                .collect();
            if stale.is_empty() {
                (
                    Status::Met,
                    format!("each of {} CAs has one within half its life", names.len()),
                )
            } else {
                (
                    Status::NotMet,
                    format!(
                        "past half their life, with no successor: {}",
                        stale.join(", ")
                    ),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-007",
            rule: "TUNDRA-007",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "Every Go program the node runs is built with a CMVP-certified Go FIPS module, in FIPS mode by default.",
            ccis: &["CCI-002450", "CCI-000803"],
        },
        judge: |s| {
            let go: Vec<&crate::snapshot::Process> = s
                .processes
                .iter()
                .filter(|p| p.go_build.is_some())
                .collect();
            if go.is_empty() {
                return (
                    Status::NotApplicable,
                    "this node runs no Go program".to_string(),
                );
            }
            let mut faults: Vec<String> = Vec::new();
            for p in &go {
                let build = p.go_build.as_ref().unwrap();
                let module = build.setting("GOFIPS140").unwrap_or("unset");
                let mode = build
                    .setting("DefaultGODEBUG")
                    .unwrap_or("")
                    .split(',')
                    .any(|d| d == "fips140=on" || d == "fips140=only");
                if !CERTIFIED_FIPS_MODULES.contains(&module) || !mode {
                    faults.push(format!(
                        "{} (GOFIPS140 {module}, FIPS mode {})",
                        p.program,
                        if mode { "on" } else { "off" }
                    ));
                }
            }
            faults.sort();
            faults.dedup();
            if faults.is_empty() {
                let mut names: Vec<&str> = go.iter().map(|p| p.program.as_str()).collect();
                names.sort();
                names.dedup();
                (
                    Status::Met,
                    format!(
                        "{} built with a certified module, in FIPS mode",
                        names.join(", ")
                    ),
                )
            } else {
                (
                    Status::NotMet,
                    format!("not so built: {}", faults.join(", ")),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-008",
            rule: "TUNDRA-008",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "The API server encrypts Secrets at rest with AES-GCM or KMS, from an owner-only configuration.",
            ccis: &["CCI-001199", "CCI-002475"],
        },
        judge: |s| {
            let Some(apiserver) = s.component("kube-apiserver") else {
                return (
                    Status::NotApplicable,
                    "this node runs no API server".to_string(),
                );
            };
            let Some(path) = apiserver
                .flags()
                .get("encryption-provider-config")
                .map(str::to_string)
            else {
                return (Status::NotMet, "the API server has no --encryption-provider-config: Secrets are stored as they are".to_string());
            };
            let Some(encryption) = &s.encryption else {
                return (
                    Status::NotMet,
                    format!("{path} does not read as an encryption configuration"),
                );
            };
            let first = encryption
                .providers
                .first()
                .map(String::as_str)
                .unwrap_or("none");
            let mut faults = Vec::new();
            if !matches!(first, "aesgcm" | "kms") {
                faults.push(format!(
                    "Secrets are written by {first}, not AES-GCM or KMS"
                ));
            }
            if encryption.providers.iter().any(|p| p == "secretbox") {
                faults.push("secretbox (XSalsa20-Poly1305) is not FIPS-approved".to_string());
            }
            if encryption.mode & 0o077 != 0 {
                faults.push(format!(
                    "{path} is mode {:o}, readable beyond its owner",
                    encryption.mode
                ));
            }
            if faults.is_empty() {
                (
                    Status::Met,
                    format!(
                        "Secrets written by {first} ({}), from {path}, mode {:o}",
                        encryption.providers.join(", then "),
                        encryption.mode
                    ),
                )
            } else {
                (Status::NotMet, faults.join("; "))
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-009",
            rule: "TUNDRA-009",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "etcd listens on loopback only: its link to the API server never leaves the node, which is what lets it negotiate X25519MLKEM768 (a written divergence).",
            ccis: &["CCI-001184", "CCI-002418"],
        },
        judge: |s| {
            let Some(etcd) = s.component(ETCD) else {
                return (Status::NotApplicable, "this node runs no etcd".to_string());
            };
            let flags = etcd.flags();
            let mut exposed = Vec::new();
            // etcd's own defaults are loopback (http://localhost:2379, :2380): a flag left out exposes nothing.
            for flag in [
                "listen-client-urls",
                "listen-peer-urls",
                "listen-metrics-urls",
            ] {
                for url in flags
                    .get(flag)
                    .unwrap_or("")
                    .split(',')
                    .filter(|u| !u.is_empty())
                {
                    if !loopback_url(url) {
                        exposed.push(format!("--{flag}={url}"));
                    }
                }
            }
            if exposed.is_empty() {
                (Status::Met, "etcd listens on loopback only".to_string())
            } else {
                (
                    Status::NotMet,
                    format!("etcd listens beyond the node: {}", exposed.join(", ")),
                )
            }
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::Process;

    fn process(pid: u32, program: &str, args: &[&str]) -> Process {
        Process {
            pid,
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            go_build: Some(fips_build()),
            exe: Some(format!(
                "/nix/store/0000-kubernetes-1.37.1-{program}/bin/{program}"
            )),
        }
    }

    /// The files the STIG names, as Tundra makes them: the kubelet's configuration from the Nix store (444), the
    /// kubeconfigs tundra-pki writes (600), the CA (644), etcd's data (700 and 600). Owned by the node's root.
    fn hardened_files() -> Vec<crate::snapshot::NodeFile> {
        use crate::snapshot::{FileRole::*, NodeFile};
        let f = |role, path: &str, mode, dir| NodeFile {
            role,
            path: path.into(),
            mode,
            uid: 0,
            gid: 0,
            dir,
        };
        vec![
            f(
                KubeletConfig,
                "/etc/kubelet/kubelet-config.yaml",
                0o444,
                false,
            ),
            f(
                KubeletKubeconfig,
                "/etc/kubernetes/kubelet.conf",
                0o600,
                false,
            ),
            f(
                KubeletClientCa,
                "/etc/kubernetes/pki/kubelet-client-ca.crt",
                0o644,
                false,
            ),
            f(
                KubeProxyKubeconfig,
                "/etc/kubernetes/kube-proxy.conf",
                0o600,
                false,
            ),
            f(
                ControlPlaneKubeconfig,
                "/etc/kubernetes/admin.conf",
                0o600,
                false,
            ),
            f(
                ControlPlaneKubeconfig,
                "/etc/kubernetes/scheduler.conf",
                0o600,
                false,
            ),
            f(EtcdData, "/var/lib/etcd/member", 0o700, true),
            f(EtcdData, "/var/lib/etcd/member/snap/db", 0o600, false),
            f(Pki, "/etc/kubernetes/pki/ca.crt", 0o644, false),
            f(Pki, "/etc/kubernetes/pki/ca.key", 0o600, false),
        ]
    }

    /// A hardened cluster's state, as kubectl writes it: CoreDNS in kube-system, a workload of the user's in its own
    /// namespace, the kubernetes Service in default, and the bound system-namespace policy.
    const HARDENED_CLUSTER: &str = r#"{"kind": "List", "items": [
        {"kind": "Pod", "metadata": {"namespace": "kube-system", "name": "coredns-1",
            "ownerReferences": [{"kind": "ReplicaSet", "name": "coredns-abc"}]},
         "spec": {"containers": [{"name": "coredns", "ports": [{"containerPort": 53}]}]}},
        {"kind": "Pod", "metadata": {"namespace": "app", "name": "web-1",
            "ownerReferences": [{"kind": "ReplicaSet", "name": "web-abc"}]},
         "spec": {"containers": [{"name": "web", "ports": [{"containerPort": 8080}],
            "env": [{"name": "MODE", "value": "prod"}],
            "volumeMounts": [{"name": "creds", "mountPath": "/run/creds"}]}]}},
        {"kind": "Service", "metadata": {"namespace": "default", "name": "kubernetes"}},
        {"kind": "Service", "metadata": {"namespace": "kube-system", "name": "kube-dns"}},
        {"kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": "tundra-system-namespace-components"},
         "spec": {"policyName": "tundra-system-namespace-components"}}
    ]}"#;

    /// The decided audit policy: Secrets, tokens and token reviews at Metadata, every other request at RequestResponse.
    fn decided_policy() -> crate::snapshot::AuditPolicy {
        crate::snapshot::AuditPolicy {
            rules: vec![
                crate::snapshot::AuditRule {
                    level: "Metadata".into(),
                    resources: vec![
                        "secrets".into(),
                        "serviceaccounts/token".into(),
                        "tokenreviews".into(),
                    ],
                    narrowed: false,
                },
                crate::snapshot::AuditRule {
                    level: "RequestResponse".into(),
                    resources: vec![],
                    narrowed: false,
                },
            ],
        }
    }

    fn fips_build() -> crate::gobuild::GoBuild {
        crate::gobuild::GoBuild {
            go_version: "go1.26.10".into(),
            settings: vec![
                ("GOFIPS140".into(), "v1.0.0-c2097c7c".into()),
                ("DefaultGODEBUG".into(), "fips140=on".into()),
                (
                    "-ldflags".into(),
                    "-X k8s.io/component-base/version.gitVersion=v1.37.1 -w -s".into(),
                ),
            ],
        }
    }

    /// A certificate valid from 0 for `days`; a CA's when it is its own issuer.
    fn cert_for(
        cn: &str,
        groups: &[&str],
        issuer: &str,
        days: i64,
    ) -> crate::certificate::Certificate {
        crate::certificate::Certificate {
            common_name: cn.to_string(),
            organizations: groups.iter().map(|g| g.to_string()).collect(),
            issuer: issuer.to_string(),
            self_signed: cn == issuer,
            is_ca: cn == issuer,
            not_before: 0,
            not_after: days * 86_400,
        }
    }

    fn cert(cn: &str, groups: &[&str], issuer: &str) -> crate::certificate::Certificate {
        cert_for(cn, groups, issuer, if cn == issuer { 3650 } else { 7 })
    }

    fn file(
        path: &str,
        mode: u32,
        certificates: Vec<crate::certificate::Certificate>,
    ) -> crate::snapshot::PkiFile {
        crate::snapshot::PkiFile {
            path: path.to_string(),
            mode,
            certificates,
        }
    }

    fn status(snapshot: &Snapshot, vuln: &str) -> Status {
        let check = checks()
            .iter()
            .find(|c| c.rule.vuln == vuln)
            .expect("a check for the rule");
        check.run(snapshot).status
    }

    /// tundra's single node as it is configured today (flake.nix's scripts and kubelet-config.yaml).
    fn as_built() -> Snapshot {
        Snapshot {
            processes: vec![
                process(10, "etcd", &["--data-dir=/var/lib/etcd", "--client-cert-auth=true"]),
                process(11, "kube-apiserver", &["--authorization-mode=Node,RBAC", "--secure-port=6443"]),
                process(12, "kube-controller-manager", &["--leader-elect=false"]),
                process(13, "kube-scheduler", &["--kubeconfig=/etc/kubernetes/scheduler.conf", "--leader-elect=false"]),
                process(14, "kubelet", &["--config=/etc/kubelet/kubelet-config.yaml", "--v=2"]),
            ],
            kubelet_config: Some(
                serde_yaml::from_str(
                    "staticPodPath: /etc/kubernetes/manifests\n\
                     authentication:\n  anonymous:\n    enabled: true\n  webhook:\n    enabled: false\n\
                     authorization:\n  mode: AlwaysAllow\n",
                )
                .unwrap(),
            ),
            pki: vec![
                file("/etc/kubernetes/pki/ca.crt", 0o644, vec![cert("ca", &[], "ca")]),
                file("/etc/kubernetes/pki/ca.key", 0o600, vec![]),
                file("/etc/kubernetes/pki/admin.crt", 0o644, vec![cert_for("kubernetes-admin", &["system:masters"], "ca", 3650)]),
            ],
            ..Default::default()
        }
    }

    /// The same node, hardened as stage 1 and the kubelet's divergence intend.
    fn hardened() -> Snapshot {
        Snapshot {
            processes: vec![
                process(
                    10,
                    "etcd",
                    &[
                        "--auto-tls=false",
                        "--peer-auto-tls=false",
                        "--listen-client-urls=https://127.0.0.1:2379",
                        "--listen-peer-urls=https://127.0.0.1:2380",
                        "--client-cert-auth=true",
                        "--peer-client-cert-auth=true",
                        "--cert-file=/etc/kubernetes/pki/etcd/server.crt",
                        "--key-file=/etc/kubernetes/pki/etcd/server.key",
                        "--peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt",
                        "--peer-key-file=/etc/kubernetes/pki/etcd/peer.key",
                    ],
                ),
                process(
                    11,
                    "kube-apiserver",
                    &[
                        "--anonymous-auth=false",
                        "--tls-min-version=VersionTLS13",
                        "--request-timeout=60s",
                        "--kubelet-certificate-authority=/etc/kubernetes/pki/kubelet-serving-ca.crt",
                        "--encryption-provider-config=/etc/kubernetes/pki/encryption.yaml",
                        "--audit-policy-file=/etc/tundra/audit-policy.yaml",
                        "--audit-log-path=/var/log/kubernetes/audit/audit.log",
                        "--audit-log-maxage=30",
                        "--audit-log-maxbackup=10",
                        "--audit-log-maxsize=100",
                        "--admission-control-config-file=/etc/tundra/admission.yaml",
                        "--authorization-mode=Node,RBAC",
                        "--secure-port=6443",
                        "--client-ca-file=/etc/kubernetes/pki/ca.crt",
                        "--tls-cert-file=/etc/kubernetes/pki/apiserver.crt",
                        "--tls-private-key-file=/etc/kubernetes/pki/apiserver.key",
                        "--etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt",
                        "--etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt",
                        "--etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key",
                        "--kubelet-client-certificate=/etc/kubernetes/pki/apiserver-kubelet-client.crt",
                        "--kubelet-client-key=/etc/kubernetes/pki/apiserver-kubelet-client.key",
                        "--tls-cipher-suites=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                    ],
                ),
                process(
                    12,
                    "kube-controller-manager",
                    &[
                        "--bind-address=127.0.0.1",
                        "--profiling=false",
                        "--tls-min-version=VersionTLS13",
                        "--use-service-account-credentials=true",
                        "--root-ca-file=/etc/kubernetes/pki/ca.crt",
                    ],
                ),
                process(13, "kube-scheduler", &["--bind-address", "127.0.0.1", "--tls-min-version=VersionTLS13"]),
                process(
                    14,
                    "kubelet",
                    &["--config=/etc/kubelet/kubelet-config.yaml", "--kubeconfig=/etc/kubernetes/kubelet.conf"],
                ),
                process(15, "kube-proxy", &["--kubeconfig=/etc/kubernetes/kube-proxy.conf"]),
            ],
            kubelet_config: Some(
                serde_yaml::from_str(
                    "readOnlyPort: 0\nstreamingConnectionIdleTimeout: 5m\n\
                     tlsCertFile: /etc/kubernetes/pki/kubelet-serving.crt\n\
                     tlsPrivateKeyFile: /etc/kubernetes/pki/kubelet-serving.key\n\
                     authentication:\n  anonymous:\n    enabled: false\n  webhook:\n    enabled: false\n\
                     \x20 x509:\n    clientCAFile: /etc/kubernetes/pki/kubelet-client-ca.crt\n\
                     authorization:\n  mode: AlwaysAllow\n",
                )
                .unwrap(),
            ),
            kubelet_client_ca: Some("-----BEGIN CERTIFICATE-----\nkubelet-client\n".to_string()),
            cluster_ca: Some("-----BEGIN CERTIFICATE-----\ncluster\n".to_string()),
            pki: vec![
                file("/etc/kubernetes/pki/ca.crt", 0o644, vec![cert("ca", &[], "ca")]),
                file("/etc/kubernetes/pki/ca.key", 0o600, vec![]),
                file("/etc/kubernetes/pki/admin.crt", 0o644, vec![cert("kubernetes-admin", &["tundra:cluster-admins"], "ca")]),
                file("/etc/kubernetes/pki/kubelet-serving.crt", 0o644, vec![cert("node", &[], KUBELET_SERVING_CA)]),
            ],
            kubelet_serving: Some(cert("node", &[], KUBELET_SERVING_CA)),
            // A day into the certificates' seven.
            now: 86_400,
            encryption: Some(crate::snapshot::Encryption {
                mode: 0o600,
                providers: vec!["aesgcm".into(), "identity".into()],
            }),
            audit_policy: Some(decided_policy()),
            audit_log_dir: Some(true),
            pod_security: Some(crate::snapshot::PodSecurityDefaults {
                enforce: "restricted".into(),
                audit: "restricted".into(),
                warn: "restricted".into(),
                exemptions: vec![],
            }),
            cluster: Some(crate::cluster::parse(HARDENED_CLUSTER).unwrap()),
            files: hardened_files(),
            root_on_host: Some(1000),
            ssh_servers: vec![],
        }
    }

    #[test]
    fn always_allow_with_the_cluster_s_own_ca_is_not_met() {
        let mut snapshot = hardened();
        snapshot.kubelet_client_ca = snapshot.cluster_ca.clone();
        assert_eq!(status(&snapshot, "V-242392"), Status::NotMet);
        snapshot.kubelet_client_ca = None;
        assert_eq!(
            status(&snapshot, "V-242392"),
            Status::NotMet,
            "a CA that could not be read is not shown to be the kubelet's own"
        );
    }

    #[test]
    fn the_node_as_built_meets_none_of_the_open_door_rules() {
        let snapshot = as_built();
        for vuln in [
            "V-242376",
            "V-242377",
            "V-242378",
            "V-242379",
            "V-242380",
            "V-242384",
            "V-242385",
            "V-242390",
            "V-242391",
            "V-242392",
            "V-242397",
            "V-242409",
            "V-242420",
            "V-242424",
            "V-242425",
            "V-242438",
            "V-245541",
            "TUNDRA-001",
            "TUNDRA-002",
            "TUNDRA-003",
            "TUNDRA-004",
            "V-242402",
            "V-242403",
            "V-242461",
            "V-242462",
            "V-242463",
            "V-242464",
            "V-242465",
            "V-254800",
        ] {
            assert_eq!(status(&snapshot, vuln), Status::NotMet, "{vuln}");
        }
        // What the configuration already meets: no read-only port is set, and the default is 0; the PKI's files are
        // as tight as the STIG asks (OpenSSL writes keys owner-only).
        for vuln in [
            "V-242387", "V-242398", "V-242436", "V-242466", "V-242467", "V-254801",
        ] {
            assert_eq!(status(&snapshot, vuln), Status::Met, "{vuln}");
        }
    }

    #[test]
    fn the_hardened_node_meets_every_rule_and_diverges_only_where_decided() {
        let snapshot = hardened();
        for finding in run_all(&snapshot) {
            let expected = if ["V-242392", "V-242403"].contains(&finding.rule.vuln) {
                Status::Divergence
            } else if [
                "V-242408", "V-242405", "V-242444", "V-242399", "V-242437", "V-242454", "V-242455",
            ]
            .contains(&finding.rule.vuln)
            {
                Status::NotApplicable
            } else {
                Status::Met
            };
            assert_eq!(
                finding.status, expected,
                "{}: {}",
                finding.rule.vuln, finding.evidence
            );
        }
    }

    #[test]
    fn an_absent_anonymous_auth_flag_is_anonymous_access_on() {
        let finding = checks()
            .iter()
            .find(|c| c.rule.vuln == "V-242390")
            .unwrap()
            .run(&as_built());
        assert_eq!(finding.status, Status::NotMet);
        assert!(
            finding.evidence.contains("default true"),
            "{}",
            finding.evidence
        );
    }

    #[test]
    fn always_allow_is_a_divergence_only_with_anonymous_off_and_a_client_ca() {
        let mut snapshot = hardened();
        snapshot.kubelet_config = Some(
            serde_yaml::from_str("authentication:\n  anonymous:\n    enabled: false\nauthorization:\n  mode: AlwaysAllow\n")
                .unwrap(),
        );
        assert_eq!(
            status(&snapshot, "V-242392"),
            Status::NotMet,
            "no client CA: anyone with a cluster certificate"
        );
    }

    #[test]
    fn a_kubelet_flag_that_belongs_in_its_configuration_is_a_finding() {
        let mut snapshot = hardened();
        snapshot.processes[4]
            .args
            .push("--read-only-port=0".to_string());
        assert_eq!(status(&snapshot, "V-242387"), Status::NotMet);
    }

    #[test]
    fn a_node_without_a_component_has_its_rules_not_applicable() {
        let mut snapshot = hardened();
        snapshot.processes.retain(|p| p.program != "kubelet");
        snapshot.kubelet_config = None;
        for vuln in [
            "V-242387", "V-242391", "V-242392", "V-242397", "V-242420", "V-245541",
        ] {
            assert_eq!(status(&snapshot, vuln), Status::NotApplicable, "{vuln}");
        }
    }

    #[test]
    fn a_self_signed_or_foreign_serving_certificate_is_not_met() {
        let mut snapshot = hardened();
        snapshot.kubelet_serving = Some(cert("node", &[], "node"));
        assert_eq!(
            status(&snapshot, "TUNDRA-003"),
            Status::NotMet,
            "self-signed"
        );
        snapshot.kubelet_serving = Some(cert("node", &[], "ca"));
        assert_eq!(
            status(&snapshot, "TUNDRA-003"),
            Status::NotMet,
            "issued by the cluster CA"
        );
    }

    #[test]
    fn a_loose_key_is_a_finding_and_names_the_file() {
        let mut snapshot = hardened();
        snapshot.pki.push(file(
            "/etc/kubernetes/pki/nodes/w1/kubelet.key",
            0o644,
            vec![],
        ));
        let finding = checks()
            .iter()
            .find(|c| c.rule.vuln == "V-242467")
            .unwrap()
            .run(&snapshot);
        assert_eq!(finding.status, Status::NotMet);
        assert!(
            finding.evidence.contains("nodes/w1/kubelet.key 644"),
            "{}",
            finding.evidence
        );
    }

    #[test]
    fn a_certificate_past_half_its_life_or_lapsed_is_named() {
        let mut snapshot = hardened();
        snapshot.now = 4 * 86_400;
        let finding = checks()
            .iter()
            .find(|c| c.rule.vuln == "TUNDRA-005")
            .unwrap()
            .run(&snapshot);
        assert_eq!(finding.status, Status::NotMet);
        assert!(
            finding.evidence.contains("72 h left"),
            "{}",
            finding.evidence
        );
        snapshot.now = 8 * 86_400;
        let finding = checks()
            .iter()
            .find(|c| c.rule.vuln == "TUNDRA-005")
            .unwrap()
            .run(&snapshot);
        assert!(finding.evidence.contains("lapsed"), "{}", finding.evidence);
    }

    #[test]
    fn a_ca_past_half_its_life_is_met_only_with_its_successor_beside_it() {
        let mut snapshot = hardened();
        let check = checks()
            .iter()
            .find(|c| c.rule.vuln == "TUNDRA-006")
            .unwrap();
        assert_eq!(check.run(&snapshot).status, Status::Met);
        snapshot.now = 2000 * 86_400;
        let finding = check.run(&snapshot);
        assert_eq!(finding.status, Status::NotMet);
        assert!(finding.evidence.ends_with(": ca"), "{}", finding.evidence);
        let mut successor = cert_for("ca", &[], "ca", 3650);
        successor.not_before = 1999 * 86_400;
        successor.not_after = successor.not_before + 3650 * 86_400;
        snapshot.pki[0].certificates.push(successor);
        assert_eq!(check.run(&snapshot).status, Status::Met);
    }

    #[test]
    fn a_go_program_built_without_the_certified_module_or_fips_mode_is_named() {
        let mut snapshot = hardened();
        let check = checks()
            .iter()
            .find(|c| c.rule.vuln == "TUNDRA-007")
            .unwrap();
        assert_eq!(check.run(&snapshot).status, Status::Met);
        snapshot.processes[0].go_build = Some(crate::gobuild::GoBuild {
            go_version: "go1.26.10".into(),
            settings: vec![
                ("GOFIPS140".into(), "latest".into()),
                ("DefaultGODEBUG".into(), "fips140=on".into()),
            ],
        });
        let program = snapshot.processes[0].program.clone();
        let finding = check.run(&snapshot);
        assert_eq!(finding.status, Status::NotMet);
        assert!(
            finding
                .evidence
                .contains(&format!("{program} (GOFIPS140 latest")),
            "{}",
            finding.evidence
        );
        snapshot.processes[0].go_build = Some(crate::gobuild::GoBuild {
            go_version: "go1.26.10".into(),
            settings: vec![("GOFIPS140".into(), "v1.0.0-c2097c7c".into())],
        });
        assert!(check.run(&snapshot).evidence.contains("FIPS mode off"));
        for p in &mut snapshot.processes {
            p.go_build = None;
        }
        assert_eq!(check.run(&snapshot).status, Status::NotApplicable);
    }

    #[test]
    fn secrets_written_unencrypted_by_secretbox_or_from_a_readable_file_are_named() {
        let mut snapshot = hardened();
        let check = checks()
            .iter()
            .find(|c| c.rule.vuln == "TUNDRA-008")
            .unwrap();
        assert_eq!(check.run(&snapshot).status, Status::Met);
        snapshot.encryption = Some(crate::snapshot::Encryption {
            mode: 0o644,
            providers: vec!["identity".into(), "secretbox".into()],
        });
        let finding = check.run(&snapshot);
        assert_eq!(finding.status, Status::NotMet);
        for said in ["written by identity", "secretbox", "mode 644"] {
            assert!(
                finding.evidence.contains(said),
                "{said}: {}",
                finding.evidence
            );
        }
        snapshot.encryption = None;
        assert_eq!(check.run(&snapshot).status, Status::NotMet);
    }

    #[test]
    fn etcd_listening_beyond_the_node_is_named() {
        let mut snapshot = hardened();
        let check = checks()
            .iter()
            .find(|c| c.rule.vuln == "TUNDRA-009")
            .unwrap();
        assert_eq!(check.run(&snapshot).status, Status::Met);
        let etcd = snapshot
            .processes
            .iter_mut()
            .find(|p| p.program == "etcd")
            .unwrap();
        etcd.args
            .push("--listen-client-urls=https://127.0.0.1:2379,https://10.77.0.11:2379".into());
        let finding = check.run(&snapshot);
        assert_eq!(finding.status, Status::NotMet);
        assert!(
            finding.evidence.contains("https://10.77.0.11:2379"),
            "{}",
            finding.evidence
        );
        assert!(
            !finding.evidence.contains("127.0.0.1"),
            "{}",
            finding.evidence
        );
        for (url, loopback) in [
            ("https://127.0.0.1:2379", true),
            ("http://localhost:2379", true),
            ("https://[::1]:2379", true),
            ("https://0.0.0.0:2379", false),
            ("https://[::]:2380", false),
            ("https://10.77.0.11:2380", false),
        ] {
            assert_eq!(loopback_url(url), loopback, "{url}");
        }
    }

    fn judged(snapshot: &Snapshot, vuln: &str) -> crate::rule::Finding {
        checks()
            .iter()
            .find(|c| c.rule.vuln == vuln)
            .unwrap()
            .run(snapshot)
    }

    #[test]
    fn the_audit_policy_is_met_by_the_stig_s_one_rule_and_a_divergence_only_for_secret_bearing_resources()
     {
        let mut snapshot = hardened();
        let finding = judged(&snapshot, "V-242403");
        assert_eq!(finding.status, Status::Divergence);
        assert!(
            finding
                .evidence
                .contains("secrets, serviceaccounts/token, tokenreviews at Metadata"),
            "{}",
            finding.evidence
        );
        let catch_all = decided_policy().rules[1].clone();
        snapshot.audit_policy = Some(crate::snapshot::AuditPolicy {
            rules: vec![catch_all.clone()],
        });
        assert_eq!(
            judged(&snapshot, "V-242403").status,
            Status::Met,
            "the STIG's own policy"
        );
        // Lowering anything else, or dropping it, is not the decided divergence.
        for earlier in [
            crate::snapshot::AuditRule {
                level: "Metadata".into(),
                resources: vec!["configmaps".into()],
                narrowed: false,
            },
            crate::snapshot::AuditRule {
                level: "None".into(),
                resources: vec!["secrets".into()],
                narrowed: false,
            },
            crate::snapshot::AuditRule {
                level: "Metadata".into(),
                resources: vec![],
                narrowed: true,
            },
        ] {
            snapshot.audit_policy = Some(crate::snapshot::AuditPolicy {
                rules: vec![earlier.clone(), catch_all.clone()],
            });
            assert_eq!(
                judged(&snapshot, "V-242403").status,
                Status::NotMet,
                "{earlier:?}"
            );
        }
        // A last rule that is not RequestResponse for everything records too little.
        snapshot.audit_policy = Some(crate::snapshot::AuditPolicy {
            rules: vec![crate::snapshot::AuditRule {
                level: "Metadata".into(),
                resources: vec![],
                narrowed: false,
            }],
        });
        assert_eq!(judged(&snapshot, "V-242403").status, Status::NotMet);
        snapshot.audit_policy = None;
        assert_eq!(judged(&snapshot, "V-242403").status, Status::NotMet);
        assert_eq!(judged(&snapshot, "V-242461").status, Status::NotMet);
    }

    #[test]
    fn the_audit_log_s_path_rotation_and_retention_are_judged_by_their_flags() {
        let mut snapshot = hardened();
        for vuln in [
            "V-242398", "V-242402", "V-242461", "V-242462", "V-242463", "V-242464", "V-242465",
        ] {
            assert_eq!(
                judged(&snapshot, vuln).status,
                Status::Met,
                "{vuln}: {}",
                judged(&snapshot, vuln).evidence
            );
        }
        snapshot.audit_log_dir = Some(false);
        assert_eq!(
            judged(&snapshot, "V-242465").status,
            Status::NotMet,
            "a path in no directory"
        );
        let apiserver = snapshot
            .processes
            .iter_mut()
            .find(|p| p.program == "kube-apiserver")
            .unwrap();
        apiserver.args.retain(|a| !a.starts_with("--audit-log"));
        apiserver.args.push("--audit-log-maxsize=50".into());
        apiserver
            .args
            .push("--feature-gates=DynamicAuditing=true".into());
        for vuln in [
            "V-242398", "V-242402", "V-242462", "V-242463", "V-242464", "V-242465",
        ] {
            assert_eq!(judged(&snapshot, vuln).status, Status::NotMet, "{vuln}");
        }
        assert!(
            judged(&snapshot, "V-242462")
                .evidence
                .contains("--audit-log-maxsize=50")
        );
    }

    #[test]
    fn pod_security_is_met_only_by_restricted_everywhere_with_nothing_exempted() {
        let mut snapshot = hardened();
        assert_eq!(judged(&snapshot, "V-254800").status, Status::Met);
        let mut ps = snapshot.pod_security.clone().unwrap();
        ps.enforce = "baseline".into();
        snapshot.pod_security = Some(ps.clone());
        let finding = judged(&snapshot, "V-254800");
        assert_eq!(finding.status, Status::NotMet);
        assert!(
            finding.evidence.contains("enforce is baseline"),
            "{}",
            finding.evidence
        );
        ps.enforce = "restricted".into();
        ps.exemptions = vec!["namespaces:polar".into()];
        snapshot.pod_security = Some(ps);
        assert!(
            judged(&snapshot, "V-254800")
                .evidence
                .contains("namespaces:polar")
        );
        snapshot.pod_security = None;
        assert_eq!(judged(&snapshot, "V-254800").status, Status::NotMet);
        let apiserver = snapshot
            .processes
            .iter_mut()
            .find(|p| p.program == "kube-apiserver")
            .unwrap();
        apiserver
            .args
            .push("--disable-admission-plugins=PodSecurity,ValidatingAdmissionPolicy".into());
        assert_eq!(judged(&snapshot, "V-254801").status, Status::NotMet);
        let finding = judged(&snapshot, "V-242436");
        assert_eq!(finding.status, Status::NotMet);
        assert!(
            finding.evidence.contains("ValidatingAdmissionPolicy"),
            "{}",
            finding.evidence
        );
    }

    #[test]
    fn the_cluster_s_checks_name_what_breaks_them_and_are_not_applicable_without_its_state() {
        let mut snapshot = hardened();
        for vuln in ["V-242383", "V-242414", "V-242415", "V-242417"] {
            assert_eq!(
                judged(&snapshot, vuln).status,
                Status::Met,
                "{vuln}: {}",
                judged(&snapshot, vuln).evidence
            );
        }
        let broken = r#"{"kind": "List", "items": [
            {"kind": "Pod", "metadata": {"namespace": "default", "name": "stray"},
             "spec": {"containers": [{"name": "c"}]}},
            {"kind": "Pod", "metadata": {"namespace": "app", "name": "web-1",
                "ownerReferences": [{"kind": "ReplicaSet"}]},
             "spec": {"containers": [{"name": "web", "ports": [{"containerPort": 80, "hostPort": 80}],
                "env": [{"name": "PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "p"}}}],
                "envFrom": [{"secretRef": {"name": "all"}}]}]}},
            {"kind": "Pod", "metadata": {"namespace": "kube-system", "name": "by-hand"},
             "spec": {"containers": [{"name": "c"}]}},
            {"kind": "Deployment", "metadata": {"namespace": "kube-public", "name": "d"}}
        ]}"#;
        snapshot.cluster = Some(crate::cluster::parse(broken).unwrap());
        let said = |vuln| {
            let f = judged(&snapshot, vuln);
            assert_eq!(f.status, Status::NotMet, "{vuln}");
            f.evidence
        };
        assert!(
            said("V-242383").contains("default/Pod/stray")
                && said("V-242383").contains("kube-public/Deployment/d")
        );
        assert!(said("V-242414").contains("app/web-1 ([80])"));
        assert!(
            said("V-242415").contains("web:PASSWORD, web:envFrom"),
            "{}",
            said("V-242415")
        );
        let separation = said("V-242417");
        assert!(
            separation.contains("kube-system/by-hand") && separation.contains("not bound"),
            "{separation}"
        );
        snapshot.cluster = None;
        for vuln in ["V-242383", "V-242414", "V-242415", "V-242417"] {
            assert_eq!(
                judged(&snapshot, vuln).status,
                Status::NotApplicable,
                "{vuln}"
            );
        }
    }

    #[test]
    fn the_components_flags_are_judged_as_the_stig_words_them() {
        let mut snapshot = hardened();
        let apiserver = snapshot
            .processes
            .iter_mut()
            .find(|p| p.program == "kube-apiserver")
            .unwrap();
        apiserver.args.retain(|a| {
            !a.starts_with("--authorization-mode")
                && !a.starts_with("--tls-private-key-file")
                && !a.starts_with("--tls-cipher-suites")
        });
        apiserver
            .args
            .push("--authorization-mode=Node,RBAC,AlwaysAllow".into());
        apiserver.args.push("--tls-cipher-suites=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA".into());
        apiserver
            .args
            .push("--token-auth-file=/etc/tokens.csv".into());
        apiserver.args.push("--feature-gates=AllAlpha=true".into());
        let etcd = snapshot
            .processes
            .iter_mut()
            .find(|p| p.program == "etcd")
            .unwrap();
        etcd.args
            .retain(|a| !a.starts_with("--peer-client-cert-auth"));
        for vuln in [
            "V-242382", "V-242418", "V-242422", "V-245543", "V-242400", "V-242426",
        ] {
            assert_eq!(
                judged(&snapshot, vuln).status,
                Status::NotMet,
                "{vuln}: {}",
                judged(&snapshot, vuln).evidence
            );
        }
        assert!(
            judged(&snapshot, "V-242422")
                .evidence
                .contains("--tls-private-key-file")
        );
        assert!(
            judged(&snapshot, "V-242400")
                .evidence
                .contains("kube-apiserver")
        );
    }

    #[test]
    fn files_more_permissive_than_644_are_named_and_a_directory_may_be_searched() {
        let mut snapshot = hardened();
        for f in &mut snapshot.files {
            if f.path.ends_with("kube-proxy.conf")
                || f.path.ends_with("admin.conf")
                || f.path.ends_with("snap/db")
            {
                f.mode = 0o664;
            }
        }
        let said = |s: &Snapshot, vuln| {
            let f = judged(s, vuln);
            assert_eq!(f.status, Status::NotMet, "{vuln}: {}", f.evidence);
            f.evidence
        };
        assert!(said(&snapshot, "V-242447").contains("/etc/kubernetes/kube-proxy.conf (664)"));
        assert!(said(&snapshot, "V-242460").contains("admin.conf (664)"));
        let etcd = said(&snapshot, "V-242459");
        assert!(
            etcd.contains("snap/db (664)") && !etcd.contains("member ("),
            "a 700 directory is within: {etcd}"
        );
        let mut snapshot = hardened();
        snapshot
            .files
            .retain(|f| f.role != crate::snapshot::FileRole::KubeletConfig);
        assert!(said(&snapshot, "V-242407").contains("not found"));
        let mut snapshot = hardened();
        snapshot
            .processes
            .iter_mut()
            .find(|p| p.program == "kubelet")
            .unwrap()
            .args
            .push("--client-ca-file=/x".into());
        assert!(said(&snapshot, "V-242449").contains("--client-ca-file"));
        let mut snapshot = hardened();
        snapshot.files.push(crate::snapshot::NodeFile {
            role: crate::snapshot::FileRole::Manifest,
            path: "/etc/kubernetes/manifests/x.yaml".into(),
            mode: 0o666,
            uid: 0,
            gid: 0,
            dir: false,
        });
        assert!(said(&snapshot, "V-242408").contains("x.yaml (666)"));
    }

    #[test]
    fn ownership_is_the_node_s_root_and_what_else_owns_a_file_is_named() {
        let mut snapshot = hardened();
        let f = judged(&snapshot, "V-242451");
        assert_eq!(f.status, Status::Met, "{}", f.evidence);
        assert!(
            f.evidence.contains("host uid 1000"),
            "the mapping is named: {}",
            f.evidence
        );
        for f in &mut snapshot.files {
            if f.path.ends_with("ca.key") {
                f.uid = 970;
            }
            if f.path.ends_with("kube-proxy.conf") {
                f.gid = 5;
            }
        }
        assert!(
            judged(&snapshot, "V-242451")
                .evidence
                .contains("ca.key (970:0)")
        );
        assert_eq!(
            judged(&snapshot, "V-242448").status,
            Status::NotMet,
            "a group but root's is not root:root"
        );
        snapshot.ssh_servers = vec!["/usr/sbin/sshd".into()];
        snapshot.processes.push(process(40, "sshd", &[]));
        assert_eq!(judged(&snapshot, "V-242394").status, Status::NotMet);
        assert!(
            judged(&snapshot, "V-242393")
                .evidence
                .contains("sshd (pid 40)")
        );
        for p in &mut snapshot.processes {
            p.exe = Some(format!(
                "/nix/store/0000-kubernetes-1.11.0-{0}/bin/{0}",
                p.program
            ));
        }
        assert_eq!(judged(&snapshot, "V-242396").status, Status::NotMet);
    }

    #[test]
    fn every_check_has_a_distinct_rule() {
        let mut ids: Vec<&str> = checks().iter().map(|c| c.rule.vuln).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n);
    }
}
