//! DISA's Kubernetes STIG, Version 2 Release 6: the rules checked so far, and their checks.
//!
//! Each check judges the effective value a component runs with: a flag left out is the component's default for
//! Kubernetes 1.37, which the check states. Where the STIG's own check is a `grep` that passes on a flag's absence while
//! the default is the unsafe value (`--anonymous-auth`), the check here does not pass.

use serde_yaml::Value;

use crate::duration;
use crate::rule::{
    Finding, Judgement, Rule, Severity, Subject, diverges, for_review, met, not_applicable, not_met,
};
use crate::snapshot::{FileRole, Snapshot};

/// A rule and how it is judged.
pub struct Check {
    pub rule: Rule,
    pub judge: fn(&Snapshot) -> Judgement,
}

impl Check {
    pub fn run(&'static self, snapshot: &Snapshot) -> Finding {
        let Judgement {
            status,
            evidence,
            faults,
            decided,
        } = (self.judge)(snapshot);
        Finding {
            rule: &self.rule,
            status,
            evidence,
            faults,
            decided,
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

/// The control plane's kubeconfigs, in `/etc/kubernetes` (V-242446, V-242460).
pub const CONTROL_PLANE_KUBECONFIGS: [&str; 3] =
    ["admin.conf", "scheduler.conf", "controller-manager.conf"];

/// `program`'s flag `name`, judged by `ok` on its value (`None` when not given); not applicable when the node does not
/// run `program`.
fn flag(
    snapshot: &Snapshot,
    program: &str,
    name: &str,
    ok: impl Fn(Option<&str>) -> bool,
    default: &str,
) -> Judgement {
    let Some(process) = snapshot.component(program) else {
        return not_applicable(format!("this node runs no {program}"));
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
    if ok(value) {
        met(said)
    } else {
        not_met(
            said,
            [Subject::Flag {
                program: program.to_string(),
                name: name.to_string(),
                found: value.map(str::to_string),
            }],
        )
    }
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
/// The kernel's tunables the kubelet protects with `protectKernelDefaults`, by their `/proc/sys` names, and the values it
/// requires: Kubernetes 1.37.1's `setupKernelTunables` (pkg/kubelet/cm/container_manager_linux.go), its names and values
/// from staging/src/k8s.io/component-helpers/node/util/sysctl/sysctl.go.
pub const KUBELET_PROTECTED: &[(&str, i64)] = &[
    ("vm/overcommit_memory", 1),
    ("vm/panic_on_oom", 0),
    ("kernel/panic", 10),
    ("kernel/panic_on_oops", 1),
    ("kernel/keys/root_maxkeys", 1_000_000),
    ("kernel/keys/root_maxbytes", 25_000_000),
];

fn kubelet(snapshot: &Snapshot) -> Result<crate::flags::Flags, Judgement> {
    match snapshot.component(KUBELET) {
        Some(p) => Ok(p.flags()),
        None => Err(not_applicable("this node runs no kubelet".to_string())),
    }
}

/// A kubelet flag the STIG forbids, because its configuration file must say it instead.
fn forbidden_kubelet_flag(flags: &crate::flags::Flags, name: &str) -> Option<Judgement> {
    flags.get(name).map(|v| {
        not_met(
            format!(
                "the kubelet runs with --{name}={v}; the setting belongs in its configuration file"
            ),
            [Subject::Flag {
                program: KUBELET.to_string(),
                name: name.to_string(),
                found: Some(v.to_string()),
            }],
        )
    })
}

/// `program`'s `names` flags, each set and not empty: a certificate and its key, given together or not at all.
fn both(snapshot: &Snapshot, program: &str, names: [&str; 2]) -> Judgement {
    let Some(process) = snapshot.component(program) else {
        return not_applicable(format!("this node runs no {program}"));
    };
    let flags = process.flags();
    let missing: Vec<&str> = names
        .into_iter()
        .filter(|n| flags.get(n).is_none_or(str::is_empty))
        .collect();
    if missing.is_empty() {
        met(names
            .map(|n| format!("--{n}={}", flags.get(n).unwrap_or("")))
            .join(" "))
    } else {
        not_met(
            format!("{program} runs without --{}", missing.join(", --")),
            missing.iter().map(|n| Subject::Flag {
                program: program.to_string(),
                name: n.to_string(),
                found: flags.get(n).map(str::to_string),
            }),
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
) -> Judgement {
    if snapshot.component(program).is_none() {
        return not_applicable(format!("this node runs no {program}"));
    }
    let files: Vec<&crate::snapshot::NodeFile> = snapshot
        .files
        .iter()
        .filter(|f| roles.contains(&f.role))
        .collect();
    if files.is_empty() {
        return not_met(
            format!(
                "{what}: not found where the component says it is{}",
                unseen(snapshot)
            ),
            expected_files(snapshot, roles),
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
        met(format!("{what}: {}{more}", shown.join(", ")))
    } else {
        not_met(
            format!("{what} more permissive than 644: {}", listed(&loose)),
            files
                .iter()
                .filter(|f| !within(f))
                .map(|f| Subject::FileMode {
                    path: f.path.clone(),
                    found: f.mode,
                    wanted: f.mode & if f.dir { 0o755 } else { 0o644 },
                }),
        )
    }
}

/// What is at fault when the files of `roles` are not found: each file a component names that the node does not have
/// (the control plane's kubeconfigs are at fixed paths); where the component names none, the flag or setting that
/// should name it.
fn expected_files(snapshot: &Snapshot, roles: &[FileRole]) -> Vec<Subject> {
    let missing = |path: String| Subject::FileMissing { path };
    let by_flag = |program: &str, name: &str| match snapshot
        .component(program)
        .and_then(|p| p.flags().get(name).map(str::to_string))
    {
        Some(path) => missing(path),
        None => flag_of(snapshot, program, name),
    };
    roles
        .iter()
        .flat_map(|role| match role {
            FileRole::KubeletConfig => vec![by_flag(KUBELET, "config")],
            FileRole::KubeletKubeconfig => vec![by_flag(KUBELET, "kubeconfig")],
            FileRole::KubeProxyKubeconfig => vec![by_flag(KUBE_PROXY, "kubeconfig")],
            FileRole::EtcdData => vec![by_flag(ETCD, "data-dir")],
            FileRole::KubeletClientCa => {
                let key = ["authentication", "x509", "clientCAFile"];
                match snapshot
                    .kubelet_setting(&key)
                    .and_then(Value::as_str)
                    .filter(|p| !p.is_empty())
                {
                    Some(path) => vec![missing(path.to_string())],
                    None => vec![kubelet_setting(snapshot, &key)],
                }
            }
            FileRole::ControlPlaneKubeconfig => CONTROL_PLANE_KUBECONFIGS
                .iter()
                .map(|c| format!("/etc/kubernetes/{c}"))
                .filter(|path| !snapshot.files.iter().any(|f| &f.path == path))
                .map(missing)
                .collect(),
            FileRole::Manifest | FileRole::Pki => Vec::new(),
        })
        .collect()
}

/// The files of `roles` on a node that runs `program`, each owned by the node's root (`root:root` as the node sees
/// it: uid and gid 0 in its user namespace, on a rootless node the unprivileged host user that runs it).
fn owned(snapshot: &Snapshot, roles: &[FileRole], program: &str, what: &str) -> Judgement {
    if snapshot.component(program).is_none() {
        return not_applicable(format!("this node runs no {program}"));
    }
    let files: Vec<&crate::snapshot::NodeFile> = snapshot
        .files
        .iter()
        .filter(|f| roles.contains(&f.role))
        .collect();
    if files.is_empty() {
        if roles == [FileRole::Manifest] {
            return not_applicable(
                "no static pod manifests: the kubelet runs none (V-242397)".to_string(),
            );
        }
        return not_met(
            format!(
                "{what}: not found where the component says it is{}",
                unseen(snapshot)
            ),
            expected_files(snapshot, roles),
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
        met(format!(
            "{what}: {} files, each root:root in the node (uid 0 in its user namespace{host})",
            files.len()
        ))
    } else {
        not_met(
            format!("{what} not root:root: {}", listed(&others)),
            files
                .iter()
                .filter(|f| f.uid != 0 || f.gid != 0)
                .map(|f| Subject::FileOwner {
                    path: f.path.clone(),
                    uid: f.uid,
                    gid: f.gid,
                    wanted: (0, 0),
                }),
        )
    }
}

/// Where the checker could not read, said: files there are unseen, not missing, so the evidence must not say "not
/// found" of them. The checks are run as the node's root, which a rootless node's harness runs in its user namespace.
fn unseen(snapshot: &Snapshot) -> String {
    if snapshot.unreadable.is_empty() {
        String::new()
    } else {
        format!(
            "; cannot be read by the checker: {} (run the checks as the node's root)",
            snapshot.unreadable.join(", ")
        )
    }
}

/// The Kubernetes version a component's binary was built as, from the binary it runs: Tundra's live in the Nix store
/// as `kubernetes-<version>-<output>` (Go records no -ldflags in the build information, where the version is set).
fn kubernetes_version(process: &crate::snapshot::Process) -> Option<String> {
    version_in_path(process.exe.as_ref()?)
}

/// The Kubernetes version a binary's Nix store path names (`/nix/store/…-kubernetes-1.37.1-kubelet/bin/kubelet`).
fn version_in_path(path: &str) -> Option<String> {
    crate::inventory::store_version(path)
        .filter(|(package, _)| package == "kubernetes")
        .map(|(_, version)| format!("v{version}"))
}

/// The kubelet's configuration setting at `key`, as found, at fault.
fn kubelet_setting(snapshot: &Snapshot, key: &[&str]) -> Subject {
    let file = snapshot
        .component(KUBELET)
        .and_then(|k| k.flags().get("config").map(str::to_string))
        .unwrap_or_default();
    let found = snapshot.kubelet_setting(key).map(|v| setting_text(Some(v)));
    setting(KUBELET, &file, &key.join("."), found)
}

/// A setting in `program`'s configuration `file`, at fault.
fn setting(program: &str, file: &str, key: &str, found: Option<String>) -> Subject {
    Subject::Setting {
        program: program.to_string(),
        file: file.to_string(),
        key: key.to_string(),
        found,
    }
}

/// The API server's audit policy, at fault.
fn audit_setting(snapshot: &Snapshot) -> Subject {
    let file = snapshot
        .component(APISERVER)
        .and_then(|a| a.flags().get("audit-policy-file").map(str::to_string))
        .unwrap_or_default();
    setting(APISERVER, &file, "rules", None)
}

/// `program`'s flag `name`, as found, at fault.
fn flag_of(snapshot: &Snapshot, program: &str, name: &str) -> Subject {
    Subject::Flag {
        program: program.to_string(),
        name: name.to_string(),
        found: snapshot
            .component(program)
            .and_then(|p| p.flags().get(name).map(str::to_string)),
    }
}

/// A cluster object, from `<namespace>/<kind>/<name>`, at fault.
fn object_at(at: &str) -> Subject {
    let mut parts = at.splitn(3, '/');
    let (namespace, kind, name) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    Subject::Object {
        kind: kind.to_string(),
        namespace: namespace.to_string(),
        name: name.to_string(),
    }
}

/// A pod, at fault.
fn pod(pod: &crate::cluster::Pod) -> Subject {
    Subject::Object {
        kind: "Pod".to_string(),
        namespace: pod.namespace.clone(),
        name: pod.name.clone(),
    }
}

/// The kubelet's serving certificate, at fault: the file its configuration names.
fn kubelet_serving(snapshot: &Snapshot) -> Subject {
    Subject::Certificate {
        path: snapshot
            .kubelet_setting(&["tlsCertFile"])
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    }
}

/// What a check found wrong, each in words and as what is at fault: the words joined by `separator`.
fn said(faults: &[(String, Vec<Subject>)], separator: &str) -> String {
    faults
        .iter()
        .map(|(words, _)| words.as_str())
        .collect::<Vec<_>>()
        .join(separator)
}

/// Whether a Go build runs in FIPS mode by default.
fn fips_mode(build: &crate::gobuild::GoBuild) -> bool {
    build
        .setting("DefaultGODEBUG")
        .unwrap_or("")
        .split(',')
        .any(|d| d == "fips140=on" || d == "fips140=only")
}

/// Whether a Go program is built with a certified FIPS module, in FIPS mode by default.
fn fips_built(process: &crate::snapshot::Process) -> bool {
    process.go_build.as_ref().is_some_and(|b| {
        CERTIFIED_FIPS_MODULES.contains(&b.setting("GOFIPS140").unwrap_or("unset")) && fips_mode(b)
    })
}

/// The user and group etcd runs as, where it runs as other than the node's root.
fn etcd_user(snapshot: &Snapshot) -> Option<(u32, u32)> {
    snapshot
        .component(ETCD)
        .and_then(|e| e.user)
        .filter(|(uid, _)| *uid != 0)
}

/// The keys etcd's flags name: its own, as server and as peer.
fn etcd_key_files(snapshot: &Snapshot) -> Vec<&str> {
    let Some(etcd) = snapshot.component(ETCD) else {
        return Vec::new();
    };
    ["key-file", "peer-key-file"]
        .iter()
        .filter_map(|flag| {
            etcd.args
                .iter()
                .find_map(|a| a.strip_prefix(&format!("--{flag}=")[..]))
        })
        .collect()
}

/// Who may read Secrets across the cluster by need: the cluster's own components and its administrators. The groups
/// every identity is in (`system:authenticated`, `system:serviceaccounts`) and anyone else are named.
fn own_secret_reader(subject: &crate::cluster::BindingSubject) -> bool {
    match subject.kind.as_str() {
        "Group" => ["system:masters", "tundra:cluster-admins"].contains(&subject.name.as_str()),
        "User" => subject.name == "system:kube-controller-manager",
        "ServiceAccount" => subject.namespace == "kube-system",
        _ => false,
    }
}

/// Whether a key or variable looks like one a secret is kept under: words a person would judge, not values (never
/// read). Only the key's own name counts, the part after its last `:` (`<namespace>/<name>:<key>`,
/// `<container>:<variable>`), so that a ConfigMap named for tokens (the API server's
/// `kube-apiserver-legacy-service-account-token-tracking`) is not judged by its name.
fn looks_secret(at: &str) -> bool {
    let name = at.rsplit(':').next().unwrap_or(at);
    let name = name.to_ascii_lowercase().replace(['-', '_', '.'], "");
    [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "privatekey",
        "credential",
    ]
    .iter()
    .any(|word| name.contains(word))
}

/// A component's listeners held to the ports its image registers (V-242410 to V-242413): the same both ways, each where
/// the register binds it. The register is the system's documentation of its ports, protocols and services; the STIG
/// also asks each be held to DoD's PPSM Category Assurance List, which by decision does not apply
/// (`ppsm-cal-not-applicable`), so a component as registered diverges rather than meets.
fn ports_as_registered(snapshot: &Snapshot, component: &str) -> Judgement {
    if snapshot.component(component).is_none() {
        return not_applicable(format!("this node runs no {component}"));
    }
    let Some(register) = &snapshot.registered_ports else {
        return no_register();
    };
    let registered: Vec<&crate::snapshot::RegisteredPort> = register
        .iter()
        .filter(|r| r.component == component)
        .collect();
    let listening: Vec<&crate::snapshot::Listener> = snapshot
        .listeners
        .iter()
        .filter(|l| l.program == component)
        .collect();
    let unregistered: Vec<&&crate::snapshot::Listener> = listening
        .iter()
        .filter(|l| !registered.iter().any(|r| registers(r, l)))
        .collect();
    let silent: Vec<&&crate::snapshot::RegisteredPort> = registered
        .iter()
        .filter(|r| !listening.iter().any(|l| registers(r, l)))
        .collect();
    if unregistered.is_empty() && silent.is_empty() {
        let ports: Vec<String> = registered
            .iter()
            .map(|r| {
                format!(
                    "{}/{} on {} ({}: {}; from {})",
                    r.port, r.protocol, r.bind, r.service, r.purpose, r.from
                )
            })
            .collect();
        return diverges(
            format!(
                "{component} listens on exactly what the register names: {}; held to the register, not to DoD's PPSM \
                 list, by decision",
                if ports.is_empty() {
                    "nothing".to_string()
                } else {
                    ports.join("; ")
                }
            ),
            "ppsm-cal-not-applicable",
        );
    }
    let mut said: Vec<String> = unregistered
        .iter()
        .map(|l| format!("listening, not registered: {}", said_listener(l)))
        .collect();
    said.extend(silent.iter().map(|r| {
        format!(
            "registered, not listening: {}/{} on {}",
            r.port, r.protocol, r.bind
        )
    }));
    let faults = unregistered
        .iter()
        .map(|l| listener_fault(l, true))
        .chain(silent.iter().map(|r| Subject::Listener {
            program: component.to_string(),
            protocol: r.protocol.clone(),
            address: r.bind.clone(),
            port: r.port,
            found: false,
        }));
    not_met(format!("{component}: {}", said.join("; ")), faults)
}

/// Whether a register entry names a listener: its component's, its protocol, its address and its port.
fn registers(r: &crate::snapshot::RegisteredPort, l: &crate::snapshot::Listener) -> bool {
    r.component == l.program && r.protocol == l.protocol && r.bind == l.address && r.port == l.port
}

fn said_listener(l: &crate::snapshot::Listener) -> String {
    format!(
        "{}/{} on {} ({})",
        l.port,
        l.protocol,
        l.address,
        if l.program.is_empty() {
            "no process of the node's"
        } else {
            &l.program
        }
    )
}

fn listener_fault(l: &crate::snapshot::Listener, found: bool) -> Subject {
    Subject::Listener {
        program: l.program.clone(),
        protocol: l.protocol.clone(),
        address: l.address.clone(),
        port: l.port,
        found,
    }
}

/// No register of the node's ports: none of them is documented.
fn no_register() -> Judgement {
    not_met(
        format!(
            "the node's image registers no ports ({}): a port not documented is a finding",
            crate::host::PORTS_REGISTER
        ),
        [Subject::FileMissing {
            path: crate::host::PORTS_REGISTER.to_string(),
        }],
    )
}

/// An image's repository and version: its digest, else its tag, else `latest` (`nginx` is `nginx:latest`).
fn image_version(image: &str) -> (String, String) {
    if let Some((repo, digest)) = image.split_once('@') {
        return (repo.to_string(), digest.to_string());
    }
    let last = image.rfind('/').map_or(0, |i| i + 1);
    match image[last..].rfind(':') {
        Some(i) => (
            image[..last + i].to_string(),
            image[last + i + 1..].to_string(),
        ),
        None => (image.to_string(), "latest".to_string()),
    }
}

/// How many minor versions `version` is older than `server` (negative when newer), when both are Kubernetes versions
/// (`v1.37.1`) of the same major version.
fn skew(server: &str, version: &str) -> Option<i64> {
    let minor = |v: &str| -> Option<(i64, i64)> {
        let mut parts = v.trim_start_matches('v').split(['.', '-', '+']);
        Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
    };
    let (sm, sn) = minor(server)?;
    let (vm, vn) = minor(version)?;
    (sm == vm).then_some(sn - vn)
}

/// A cluster check given no cluster state.
fn no_cluster() -> Judgement {
    not_applicable(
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

/// The kinds whose bodies the audit log keeps: their fields hold structure, names and public material, never a
/// secret's value (the maintainer, 2026-12-13). Every other kind, a custom resource or a subresource included, is
/// recorded at Metadata. policies/audit-policy.yaml lists the same, and a test holds the two in step.
pub const BODIES_KEPT: &[&str] = &[
    "namespaces",
    "nodes",
    "services",
    "endpoints",
    "serviceaccounts",
    "persistentvolumeclaims",
    "limitranges",
    "resourcequotas",
    "componentstatuses",
    "bindings",
    "roles.rbac.authorization.k8s.io",
    "rolebindings.rbac.authorization.k8s.io",
    "clusterroles.rbac.authorization.k8s.io",
    "clusterrolebindings.rbac.authorization.k8s.io",
    "subjectaccessreviews.authorization.k8s.io",
    "localsubjectaccessreviews.authorization.k8s.io",
    "selfsubjectaccessreviews.authorization.k8s.io",
    "selfsubjectrulesreviews.authorization.k8s.io",
    "selfsubjectreviews.authentication.k8s.io",
    "leases.coordination.k8s.io",
    "priorityclasses.scheduling.k8s.io",
    "runtimeclasses.node.k8s.io",
    "poddisruptionbudgets.policy",
    "endpointslices.discovery.k8s.io",
    "networkpolicies.networking.k8s.io",
    "ingressclasses.networking.k8s.io",
    "servicecidrs.networking.k8s.io",
    "ipaddresses.networking.k8s.io",
    "validatingadmissionpolicies.admissionregistration.k8s.io",
    "validatingadmissionpolicybindings.admissionregistration.k8s.io",
    "mutatingadmissionpolicies.admissionregistration.k8s.io",
    "mutatingadmissionpolicybindings.admissionregistration.k8s.io",
    "validatingwebhookconfigurations.admissionregistration.k8s.io",
    "mutatingwebhookconfigurations.admissionregistration.k8s.io",
    "apiservices.apiregistration.k8s.io",
    "customresourcedefinitions.apiextensions.k8s.io",
    "flowschemas.flowcontrol.apiserver.k8s.io",
    "prioritylevelconfigurations.flowcontrol.apiserver.k8s.io",
    "storageversionmigrations.storagemigration.k8s.io",
    "certificatesigningrequests.certificates.k8s.io",
    "clustertrustbundles.certificates.k8s.io",
    "podcertificaterequests.certificates.k8s.io",
    "csidrivers.storage.k8s.io",
    "csinodes.storage.k8s.io",
    "csistoragecapacities.storage.k8s.io",
    "resourceslices.resource.k8s.io",
    "devicetaintrules.resource.k8s.io",
    "horizontalpodautoscalers.autoscaling",
];

/// The API server's `name` flag, a number at least `least`.
fn at_least(snapshot: &Snapshot, name: &str, least: u64, default: &str) -> Judgement {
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
fn pki_modes(snapshot: &Snapshot, ext: &str, allowed: u32) -> Judgement {
    let files: Vec<_> = snapshot
        .pki
        .iter()
        .filter(|f| f.path.ends_with(ext))
        .collect();
    if files.is_empty() {
        return not_applicable(format!("this node has no {ext} files in its PKI"));
    }
    let loose: Vec<String> = files
        .iter()
        .filter(|f| f.mode & !allowed != 0)
        .map(|f| format!("{} {:o}", f.path, f.mode))
        .collect();
    if loose.is_empty() {
        met(format!(
            "all {} {ext} files are {:o} or tighter",
            files.len(),
            allowed
        ))
    } else {
        not_met(
            format!("more permissive than {:o}: {}", allowed, loose.join(", ")),
            files
                .iter()
                .filter(|f| f.mode & !allowed != 0)
                .map(|f| Subject::FileMode {
                    path: f.path.clone(),
                    found: f.mode,
                    wanted: f.mode & allowed,
                }),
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
                None => met(
                    "readOnlyPort is not set: 0 for a kubelet given a configuration file"
                        .to_string(),
                ),
                Some(v) if v.as_u64() == Some(0) => met("readOnlyPort: 0".to_string()),
                Some(v) => not_met(
                    format!("readOnlyPort: {}", setting_text(Some(v))),
                    [kubelet_setting(s, &["readOnlyPort"])],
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
                Some(false) => met(said),
                _ => not_met(
                    said,
                    [kubelet_setting(
                        s,
                        &["authentication", "anonymous", "enabled"],
                    )],
                ),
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
                (Some("Webhook"), _, _, _) => met("authorization.mode: Webhook".to_string()),
                (Some("AlwaysAllow"), Some(false), Some(false) | None, Some(ca)) if !own_ca => {
                    not_met(
                        format!(
                            "authorization.mode: AlwaysAllow with callers authenticated by {ca}, which is not a CA of \
                         the kubelet's own (it is the cluster's, or could not be read): every certificate the \
                         cluster issued may call this kubelet with everything allowed"
                        ),
                        [kubelet_setting(
                            s,
                            &["authentication", "x509", "clientCAFile"],
                        )],
                    )
                }
                (Some("AlwaysAllow"), Some(false), Some(false) | None, Some(ca)) => diverges(
                    format!(
                        "authorization.mode: AlwaysAllow, by decision: anonymous access off, no webhook, callers \
                         authenticated only by client certificates from {ca}, a CA of the kubelet's own, not the \
                         cluster's, issuing only the API server's certificate; who may reach the kubelet is decided \
                         by RBAC at the API server"
                    ),
                    "kubelet-authorization-own-ca",
                ),
                _ => not_met(
                    format!(
                        "authorization.mode: {}; anonymous access {}; client CA {}",
                        mode.unwrap_or("not set (default AlwaysAllow)"),
                        match anonymous {
                            Some(false) => "off",
                            _ => "on",
                        },
                        client_ca.unwrap_or("not set"),
                    ),
                    [
                        Some(kubelet_setting(s, &["authorization", "mode"])),
                        (anonymous != Some(false)).then(|| {
                            kubelet_setting(s, &["authentication", "anonymous", "enabled"])
                        }),
                        client_ca.is_none().then(|| {
                            kubelet_setting(s, &["authentication", "x509", "clientCAFile"])
                        }),
                    ]
                    .into_iter()
                    .flatten(),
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
                None => {
                    met("staticPodPath is not set: the kubelet runs no static pods".to_string())
                }
                Some(path) => not_met(
                    format!("staticPodPath: {path}"),
                    [kubelet_setting(s, &["staticPodPath"])],
                ),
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
                Some(path) => met(format!("authentication.x509.clientCAFile: {path}")),
                None => not_met(
                    format!("authentication.x509.clientCAFile: {}", setting_text(ca)),
                    [kubelet_setting(
                        s,
                        &["authentication", "x509", "clientCAFile"],
                    )],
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
                Some(path) => met(format!("tlsPrivateKeyFile: {path}")),
                None => not_met(
                    format!("tlsPrivateKeyFile: {}", setting_text(set)),
                    [kubelet_setting(s, &["tlsPrivateKeyFile"])],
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
                Some(path) => met(format!("tlsCertFile: {path}")),
                None => not_met(
                    format!("tlsCertFile: {}", setting_text(set)),
                    [kubelet_setting(s, &["tlsCertFile"])],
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
                Some(d) if d >= 300_000_000_000 => met(said),
                _ => not_met(
                    said,
                    [kubelet_setting(s, &["streamingConnectionIdleTimeout"])],
                ),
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
                return not_applicable("this node runs no API server and no kubelet".to_string());
            }
            let mut faults = Vec::new();
            if let Some(a) = apiserver
                && a.flags()
                    .get("feature-gates")
                    .is_some_and(|g| g.contains("DynamicAuditing=true"))
            {
                faults.push((
                    "the API server's --feature-gates enable DynamicAuditing".to_string(),
                    vec![flag_of(s, APISERVER, "feature-gates")],
                ));
            }
            if let Some(k) = kubelet
                && k.flags().has("feature-gates")
            {
                faults.push((
                    "the kubelet runs with --feature-gates on its command line".to_string(),
                    vec![flag_of(s, KUBELET, "feature-gates")],
                ));
            }
            if s.kubelet_config
                .as_ref()
                .and_then(|c| c.get("featureGates")?.get("DynamicAuditing")?.as_bool())
                == Some(true)
            {
                faults.push((
                    "the kubelet's featureGates enable DynamicAuditing".to_string(),
                    vec![kubelet_setting(s, &["featureGates", "DynamicAuditing"])],
                ));
            }
            if faults.is_empty() {
                met("DynamicAuditing is enabled nowhere".to_string())
            } else {
                not_met(
                    said(&faults, "; "),
                    faults.into_iter().flat_map(|(_, at)| at),
                )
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
                return not_applicable("this node runs no API server".to_string());
            }
            let Some(policy) = &s.audit_policy else {
                return not_met(
                    "the API server has no audit policy that reads as one".to_string(),
                    [flag_of(s, APISERVER, "audit-policy-file")],
                );
            };
            let Some((last, earlier)) = policy.rules.split_last() else {
                return not_met(
                    "the audit policy has no rules: nothing is recorded".to_string(),
                    [audit_setting(s)],
                );
            };
            let said = |r: &crate::snapshot::AuditRule| {
                format!(
                    "{} for {}{}",
                    r.level,
                    if r.resources.is_empty() {
                        "every resource".to_string()
                    } else {
                        r.resources.join(", ")
                    },
                    if r.narrowed { ", narrowed" } else { "" }
                )
            };
            // A request no rule matches is not recorded at all.
            if !last.resources.is_empty() || last.narrowed {
                return not_met(
                    format!(
                        "the last rule, {}, does not record every request",
                        said(last)
                    ),
                    [audit_setting(s)],
                );
            }
            match last.level.as_str() {
                // The STIG's letter: every request with its bodies, nothing lowered.
                "RequestResponse" if earlier.iter().all(|r| r.level == "RequestResponse") => {
                    met("every request recorded at RequestResponse".to_string())
                }
                // Bodies for every kind but those excepted: a kind not reasoned about keeps its bodies, which the
                // decision refuses (a record never carries what might hold a secret).
                "RequestResponse" => not_met(
                    format!(
                        "bodies recorded for every kind not excepted ({}), kinds not reasoned about among them",
                        earlier.iter().map(said).collect::<Vec<_>>().join("; ")
                    ),
                    [audit_setting(s)],
                ),
                // The decided shape: every request at Metadata, bodies only for the kinds reasoned to carry none.
                "Metadata" => {
                    let wrong: Vec<String> = earlier
                        .iter()
                        .filter(|r| match r.level.as_str() {
                            "Metadata" => false,
                            "RequestResponse" => {
                                r.narrowed
                                    || r.resources.is_empty()
                                    || r.resources
                                        .iter()
                                        .any(|x| !BODIES_KEPT.contains(&x.as_str()))
                            }
                            _ => true,
                        })
                        .map(said)
                        .collect();
                    if wrong.is_empty() {
                        let kept: usize = earlier
                            .iter()
                            .filter(|r| r.level == "RequestResponse")
                            .map(|r| r.resources.len())
                            .sum();
                        diverges(
                            format!(
                                "every request recorded at Metadata (who, what, when, the result), and its bodies \
                                 only for {kept} kinds reasoned to carry no secret: by decision, a record never carries \
                                 what might hold one"
                            ),
                            "audit-secrets-at-metadata",
                        )
                    } else {
                        not_met(
                            format!(
                                "recorded otherwise than decided (Metadata, or bodies for a kind reasoned to carry no \
                                 secret): {}",
                                wrong.join("; ")
                            ),
                            [audit_setting(s)],
                        )
                    }
                }
                _ => not_met(
                    format!("the last rule records every request at {}", last.level),
                    [audit_setting(s)],
                ),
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
                return not_applicable("this node runs no API server".to_string());
            };
            match (apiserver.flags().get("audit-policy-file"), &s.audit_policy) {
                (None, _) => not_met(
                    "the API server runs without --audit-policy-file".to_string(),
                    [flag_of(s, APISERVER, "audit-policy-file")],
                ),
                (Some(path), None) => not_met(
                    format!("{path} does not read as an audit policy"),
                    [audit_setting(s)],
                ),
                (Some(path), Some(p)) if p.rules.is_empty() => {
                    not_met(format!("{path} has no rules"), [audit_setting(s)])
                }
                (Some(path), Some(p)) => met(format!(
                    "{path}: an audit policy of {} rules",
                    p.rules.len()
                )),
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
                return not_applicable("this node runs no API server".to_string());
            };
            match (apiserver.flags().get("audit-log-path"), s.audit_log_dir) {
                (None, _) => not_met(
                    "the API server runs without --audit-log-path".to_string(),
                    [flag_of(s, APISERVER, "audit-log-path")],
                ),
                (Some(path), Some(true)) if path != "-" => {
                    met(format!("{path}, in a directory the node has"))
                }
                (Some(path), _) => not_met(
                    format!("{path} is not a path in a directory the node has"),
                    [flag_of(s, APISERVER, "audit-log-path")],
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
                return not_applicable("this node runs no API server".to_string());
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
                met("ValidatingAdmissionWebhook and ValidatingAdmissionPolicy are on (defaults, not disabled)".to_string())
            } else {
                not_met(
                    format!("--disable-admission-plugins turns off {}", off.join(", ")),
                    [flag_of(s, APISERVER, "disable-admission-plugins")],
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
                return not_applicable("this node runs no API server".to_string());
            };
            let Some(path) = apiserver
                .flags()
                .get("admission-control-config-file")
                .map(str::to_string)
            else {
                return not_met(
                    "the API server runs without --admission-control-config-file".to_string(),
                    [flag_of(s, APISERVER, "admission-control-config-file")],
                );
            };
            let Some(ps) = &s.pod_security else {
                return not_met(
                    format!("{path} configures no PodSecurity plugin"),
                    [setting(APISERVER, &path, "plugins.PodSecurity", None)],
                );
            };
            let mut faults = Vec::new();
            for (mode, level) in [
                ("enforce", &ps.enforce),
                ("audit", &ps.audit),
                ("warn", &ps.warn),
            ] {
                if level != "restricted" {
                    faults.push((
                        format!("{mode} is {level}, not restricted"),
                        vec![setting(
                            APISERVER,
                            &path,
                            &format!("plugins.PodSecurity.defaults.{mode}"),
                            Some(level.clone()),
                        )],
                    ));
                }
            }
            if !ps.exemptions.is_empty() {
                faults.push((
                    format!("exempted by name: {}", ps.exemptions.join(", ")),
                    vec![setting(
                        APISERVER,
                        &path,
                        "plugins.PodSecurity.exemptions",
                        Some(ps.exemptions.join(",")),
                    )],
                ));
            }
            if faults.is_empty() {
                met(format!(
                    "{path}: restricted enforced, audited and warned by default, nothing exempted"
                ))
            } else {
                not_met(
                    format!("{path}: {}", said(&faults, "; ")),
                    faults.into_iter().flat_map(|(_, at)| at),
                )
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
                return not_applicable("this node runs no API server and no kubelet".to_string());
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
                    faults.push((
                        "the API server disables PodSecurity".to_string(),
                        vec![flag_of(s, APISERVER, "disable-admission-plugins")],
                    ));
                }
                if flags
                    .get("feature-gates")
                    .is_some_and(|g| g.contains("PodSecurity=false"))
                {
                    faults.push((
                        "the API server's --feature-gates turn PodSecurity off".to_string(),
                        vec![flag_of(s, APISERVER, "feature-gates")],
                    ));
                }
            }
            if let Some(k) = kubelet
                && k.flags().has("feature-gates")
            {
                faults.push((
                    "the kubelet runs with --feature-gates on its command line".to_string(),
                    vec![flag_of(s, KUBELET, "feature-gates")],
                ));
            }
            if faults.is_empty() {
                met("PodSecurity admission is on (GA since 1.25, not disabled), and no static pods (V-242397)".to_string())
            } else {
                not_met(
                    said(&faults, "; "),
                    faults.into_iter().flat_map(|(_, at)| at),
                )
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
                met("default, kube-public and kube-node-lease hold nothing but the kubernetes Service".to_string())
            } else {
                not_met(
                    format!("in the namespaces that must be empty: {}", listed(&others)),
                    others.iter().map(|o| object_at(o)),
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
                met(format!(
                    "no user pod of {} asks for a host port below 1024",
                    cluster.pods.len()
                ))
            } else {
                not_met(
                    format!("host ports below 1024: {}", listed(&privileged)),
                    cluster
                        .pods
                        .iter()
                        .filter(|p| {
                            !crate::cluster::SYSTEM_NAMESPACES.contains(&p.namespace.as_str())
                        })
                        .filter(|p| p.host_ports.iter().any(|port| *port < 1024))
                        .map(pod),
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
                met(format!(
                    "no pod of {} takes a Secret through its environment",
                    cluster.pods.len()
                ))
            } else {
                not_met(
                    format!("Secrets through the environment: {}", listed(&taking)),
                    cluster
                        .pods
                        .iter()
                        .filter(|p| !p.env_secrets.is_empty())
                        .map(pod),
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
                faults.push((
                    format!(
                        "pods in kube-public or kube-node-lease: {}",
                        listed(&elsewhere)
                    ),
                    elsewhere
                        .iter()
                        .map(|at| object_at(&at.replacen('/', "/Pod/", 1)))
                        .collect(),
                ));
            }
            let by_hand: Vec<String> = system
                .iter()
                .filter(|p| p.owners.is_empty())
                .map(|p| p.at())
                .collect();
            if !by_hand.is_empty() {
                faults.push((
                    format!(
                        "pods in kube-system made by hand, no controller's: {}",
                        listed(&by_hand)
                    ),
                    by_hand
                        .iter()
                        .map(|at| object_at(&at.replacen('/', "/Pod/", 1)))
                        .collect(),
                ));
            }
            if !cluster
                .bound_policies
                .iter()
                .any(|p| p == "tundra-system-namespace-components")
            {
                faults.push(("tundra-system-namespace-components is not bound: nothing holds who puts workloads into kube-system".to_string(), vec![object_at("/ValidatingAdmissionPolicyBinding/tundra-system-namespace-components")]));
            }
            if faults.is_empty() {
                met(format!(
                    "kube-system holds {} pods, each a controller's, and only the cluster's own bootstrap and controllers \
                         may put workloads there (tundra-system-namespace-components)",
                    system.len()
                ))
            } else {
                not_met(
                    said(&faults, "; "),
                    faults.into_iter().flat_map(|(_, at)| at),
                )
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
                return not_applicable("this node runs no API server".to_string());
            };
            let modes = a
                .flags()
                .get("authorization-mode")
                .unwrap_or("")
                .to_string();
            let has = |m: &str| modes.split(',').any(|x| x == m);
            if has("Node") && has("RBAC") && !has("AlwaysAllow") {
                met(format!("--authorization-mode={modes}"))
            } else {
                not_met(
                    format!(
                        "--authorization-mode={modes:?}: Node and RBAC both, and never AlwaysAllow"
                    ),
                    [flag_of(s, APISERVER, "authorization-mode")],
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
                met("no component enables AllAlpha".to_string())
            } else {
                not_met(
                    format!(
                        "AllAlpha enabled by: {}{}",
                        gates.join(", "),
                        if kubelet {
                            " the kubelet's featureGates"
                        } else {
                            ""
                        }
                    ),
                    gates
                        .iter()
                        .map(|p| flag_of(s, p, "feature-gates"))
                        .chain(kubelet.then(|| kubelet_setting(s, &["featureGates", "AllAlpha"]))),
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
            vuln: "V-242434",
            rule: "SV-242434r961131_rule",
            stig_id: "CNTR-K8-001620",
            severity: Severity::CatI,
            title: "Kubernetes Kubelet must enable kernel protection.",
            ccis: &["CCI-001084"],
        },
        judge: |s| {
            let flags = match kubelet(s) {
                Ok(f) => f,
                Err(e) => return e,
            };
            if let Some(found) = forbidden_kubelet_flag(&flags, "protect-kernel-defaults") {
                return found;
            }
            if s.kubelet_setting(&["protectKernelDefaults"])
                .and_then(|v| v.as_bool())
                == Some(true)
            {
                return met("protectKernelDefaults: true".to_string());
            }
            // Off: a divergence only where the kernel holds other values than the kubelet's, which the host owns.
            let others: Vec<String> = KUBELET_PROTECTED
                .iter()
                .filter_map(|(name, wanted)| {
                    let held = s.kernel_tunables.iter().find(|(n, _)| n == name)?.1?;
                    (held != *wanted).then(|| format!("{name} {held} (the kubelet's {wanted})"))
                })
                .collect();
            if others.is_empty() {
                return not_met(
                    format!(
                        "protectKernelDefaults: {}, and the kernel shows no reason for it: {}",
                        setting_text(s.kubelet_setting(&["protectKernelDefaults"])),
                        if s.kernel_tunables.iter().all(|(_, v)| v.is_none()) {
                            "its tunables could not be read"
                        } else {
                            "it holds the kubelet's values"
                        }
                    ),
                    [kubelet_setting(s, &["protectKernelDefaults"])],
                );
            }
            diverges(
                format!(
                    "protectKernelDefaults off, by decision: the kernel is the host's and holds other values than the \
                     kubelet's ({}), which a rootless node cannot set",
                    others.join(", ")
                ),
                "kernel-tunables-the-hosts",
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
                return not_applicable(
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
                return not_met("the kubelet runs with --client-ca-file on its command line, not in its configuration".to_string(), [flag_of(s, KUBELET, "client-ca-file")]);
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
                met("no SSH server runs in the node".to_string())
            } else {
                not_met(
                    format!("an SSH server runs: {}", running.join(", ")),
                    s.processes
                        .iter()
                        .filter(|p| p.program == "sshd" || p.program == "dropbear")
                        .map(|p| Subject::Program {
                            program: p.program.clone(),
                            pid: Some(p.pid),
                        }),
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
                met("the node has no SSH server (sshd, dropbear) to enable".to_string())
            } else {
                not_met(
                    format!("the node has an SSH server: {}", s.ssh_servers.join(", ")),
                    s.ssh_servers.iter().map(|path| Subject::Program {
                        program: path.clone(),
                        pid: None,
                    }),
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
                met("no pod is the Kubernetes dashboard (k8s-app=kubernetes-dashboard)".to_string())
            } else {
                not_met(
                    format!("the dashboard runs: {}", listed(&dashboard)),
                    dashboard
                        .iter()
                        .map(|at| object_at(&at.replacen('/', "/Pod/", 1))),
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
                return not_applicable(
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
                met(format!(
                    "kubectl is built with the components, from Kubernetes {version} (1.12.9 or newer)"
                ))
            } else {
                not_met(
                    format!("Kubernetes {version}: kubectl before 1.12.9"),
                    s.processes
                        .iter()
                        .filter(|p| kubernetes_version(p).is_some())
                        .map(|p| Subject::Program {
                            program: p.program.clone(),
                            pid: Some(p.pid),
                        }),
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
            not_applicable("DynamicKubeletConfig was removed in Kubernetes 1.24, so it cannot be enabled on this release".to_string())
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
            not_applicable("PodSecurityPolicy was removed in Kubernetes 1.25; Pod Security admission holds pods instead (V-254800)".to_string())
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
                return not_met("the kubelet runs with --client-ca-file on its command line, not in its configuration".to_string(), [flag_of(s, KUBELET, "client-ca-file")]);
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
                return not_applicable("this node has no PKI".to_string());
            }
            let program = if s.component(APISERVER).is_some() {
                APISERVER
            } else {
                KUBELET
            };
            // etcd's own keys, as its flags name them, owned by the user it runs as (V-242445): by decision, the only
            // files of the PKI not root's.
            let etcd_keys: Vec<&crate::snapshot::NodeFile> = match etcd_user(s) {
                Some(user) => {
                    let named = etcd_key_files(s);
                    s.files
                        .iter()
                        .filter(|f| f.role == FileRole::Pki && named.contains(&f.path.as_str()))
                        .filter(|f| (f.uid, f.gid) == user)
                        .collect()
                }
                None => Vec::new(),
            };
            let mut rest = s.clone();
            rest.files
                .retain(|f| !etcd_keys.iter().any(|k| k.path == f.path));
            let judged = owned(&rest, &[FileRole::Pki], program, "the PKI");
            if judged.status == crate::rule::Status::Met && !etcd_keys.is_empty() {
                let keys: Vec<&str> = etcd_keys.iter().map(|f| f.path.as_str()).collect();
                return diverges(
                    format!(
                        "{}; but etcd's own keys, {}, are etcd's: it runs as a user of its own (V-242445) and reads them",
                        judged.evidence,
                        keys.join(", ")
                    ),
                    "etcd-owns-its-keys",
                );
            }
            judged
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
            not_applicable("no kubeadm: Tundra makes its PKI and kubeconfigs with tundra-pki, and has no kubeadm.conf".to_string())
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
            not_applicable("no kubeadm: Tundra makes its PKI and kubeconfigs with tundra-pki, and has no kubeadm.conf".to_string())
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
            vuln: "V-242445",
            rule: "SV-242445r961863_rule",
            stig_id: "CNTR-K8-003120",
            severity: Severity::CatII,
            title: "The Kubernetes component etcd must be owned by etcd.",
            ccis: &["CCI-000366"],
        },
        judge: |s| {
            let Some(etcd) = s.component(ETCD) else {
                return not_applicable("this node runs no etcd".to_string());
            };
            let program = Subject::Program {
                program: etcd.program.clone(),
                pid: Some(etcd.pid),
            };
            let Some(user) = etcd_user(s) else {
                return not_met(
                    format!(
                        "etcd (pid {}) runs as the node's root, not a user of its own",
                        etcd.pid
                    ),
                    [program],
                );
            };
            let name = s.user_name(user.0).unwrap_or("no name");
            if name != "etcd" {
                return not_met(
                    format!("etcd runs as {name} ({}:{}), not etcd", user.0, user.1),
                    [program],
                );
            }
            let data: Vec<&crate::snapshot::NodeFile> = s
                .files
                .iter()
                .filter(|f| f.role == FileRole::EtcdData)
                .collect();
            if data.is_empty() {
                return not_met(
                    format!(
                        "etcd's data: not found where its --data-dir says{}",
                        unseen(s)
                    ),
                    expected_files(s, &[FileRole::EtcdData]),
                );
            }
            let others: Vec<&&crate::snapshot::NodeFile> =
                data.iter().filter(|f| (f.uid, f.gid) != user).collect();
            if others.is_empty() {
                met(format!(
                    "etcd runs as etcd ({}:{}), and owns its data: {} files",
                    user.0,
                    user.1,
                    data.len()
                ))
            } else {
                let shown: Vec<String> = others
                    .iter()
                    .map(|f| format!("{} ({}:{})", f.path, f.uid, f.gid))
                    .collect();
                not_met(
                    format!("etcd's data not etcd:etcd: {}", listed(&shown)),
                    others.iter().map(|f| Subject::FileOwner {
                        path: f.path.clone(),
                        uid: f.uid,
                        gid: f.gid,
                        wanted: user,
                    }),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-274882",
            rule: "SV-274882r1137640_rule",
            stig_id: "CNTR-K8-001162",
            severity: Severity::CatI,
            title: "Kubernetes Secrets must be encrypted at rest.",
            ccis: &["CCI-000213"],
        },
        judge: |s| {
            let Some(apiserver) = s.component(APISERVER) else {
                return not_applicable("this node runs no API server".to_string());
            };
            let Some(path) = apiserver
                .flags()
                .get("encryption-provider-config")
                .map(str::to_string)
            else {
                return not_met(
                    "the API server has no --encryption-provider-config: Secrets are stored as they are".to_string(),
                    [flag_of(s, APISERVER, "encryption-provider-config")],
                );
            };
            let Some(encryption) = &s.encryption else {
                return not_met(
                    format!("{path} names no provider for Secrets"),
                    [setting(APISERVER, &path, "resources", None)],
                );
            };
            match encryption.providers.first().map(String::as_str) {
                Some("identity") | None => not_met(
                    format!("{path}: Secrets are written by identity, unencrypted"),
                    [setting(
                        APISERVER,
                        &path,
                        "resources.providers",
                        encryption.providers.first().cloned(),
                    )],
                ),
                Some(first) => met(format!(
                    "{path}: Secrets are written by {first}, not identity"
                )),
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-274883",
            rule: "SV-274883r1107239_rule",
            stig_id: "CNTR-K8-001161",
            severity: Severity::CatI,
            title: "Sensitive information must be stored using Kubernetes Secrets or an external Secret store provider.",
            ccis: &["CCI-004062"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            let keys: Vec<&String> = cluster
                .config_keys
                .iter()
                .filter(|k| looks_secret(k))
                .collect();
            let literals: Vec<String> = cluster
                .pods
                .iter()
                .flat_map(|p| {
                    p.env_literals
                        .iter()
                        .filter(|v| looks_secret(v))
                        .map(move |v| format!("{}:{v}", p.at()))
                })
                .collect();
            let mut said: Vec<String> = keys.iter().map(|k| format!("ConfigMap key {k}")).collect();
            said.extend(literals.iter().map(|v| format!("literal variable {v}")));
            let evidence = if said.is_empty() {
                format!(
                    "no ConfigMap key of {} and no literal variable of {} pods is named like a secret (names only are read)",
                    cluster.config_keys.len(),
                    cluster.pods.len()
                )
            } else {
                format!(
                    "named like a secret, for a person to judge: {}",
                    listed(&said)
                )
            };
            let config_map = |k: &String| {
                let at = k.split(':').next().unwrap_or("");
                object_at(&at.replacen('/', "/ConfigMap/", 1))
            };
            let pods = cluster
                .pods
                .iter()
                .filter(|p| p.env_literals.iter().any(|v| looks_secret(v)))
                .map(pod);
            for_review(evidence, keys.iter().map(|k| config_map(k)).chain(pods))
        },
    },
    Check {
        rule: Rule {
            vuln: "V-274884",
            rule: "SV-274884r1107245_rule",
            stig_id: "CNTR-K8-001163",
            severity: Severity::CatII,
            title: "Kubernetes must limit Secret access on a need-to-know basis.",
            ccis: &["CCI-002476"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            let readers: Vec<&str> = cluster
                .cluster_roles
                .iter()
                .filter(|r| r.rules.iter().any(crate::cluster::RoleRule::reads_secrets))
                .map(|r| r.name.as_str())
                .collect();
            let mut granted = Vec::new();
            let mut at = Vec::new();
            for binding in cluster
                .cluster_role_bindings
                .iter()
                .filter(|b| readers.contains(&b.role.as_str()))
            {
                let others: Vec<String> = binding
                    .subjects
                    .iter()
                    .filter(|subject| !own_secret_reader(subject))
                    .map(|subject| match subject.kind.as_str() {
                        "ServiceAccount" => {
                            format!("ServiceAccount {}/{}", subject.namespace, subject.name)
                        }
                        kind => format!("{kind} {}", subject.name),
                    })
                    .collect();
                if !others.is_empty() {
                    granted.push(format!(
                        "{} ({}): {}",
                        binding.name,
                        binding.role,
                        others.join(", ")
                    ));
                    at.push(object_at(&format!("/ClusterRoleBinding/{}", binding.name)));
                }
            }
            if granted.is_empty() {
                met(format!(
                    "of {} ClusterRoles that read Secrets, each is bound cluster-wide only to the cluster's own \
                     components and its administrators",
                    readers.len()
                ))
            } else {
                not_met(
                    format!("Secrets readable cluster-wide by: {}", listed(&granted)),
                    at,
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242410",
            rule: "SV-242410r1043177_rule",
            stig_id: "CNTR-K8-000920",
            severity: Severity::CatII,
            title: "The Kubernetes API Server must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
            ccis: &["CCI-000382"],
        },
        judge: |s| ports_as_registered(s, APISERVER),
    },
    Check {
        rule: Rule {
            vuln: "V-242411",
            rule: "SV-242411r1043177_rule",
            stig_id: "CNTR-K8-000930",
            severity: Severity::CatII,
            title: "The Kubernetes Scheduler must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
            ccis: &["CCI-000382"],
        },
        judge: |s| ports_as_registered(s, SCHEDULER),
    },
    Check {
        rule: Rule {
            vuln: "V-242412",
            rule: "SV-242412r1043177_rule",
            stig_id: "CNTR-K8-000940",
            severity: Severity::CatII,
            title: "The Kubernetes Controllers must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
            ccis: &["CCI-000382"],
        },
        judge: |s| ports_as_registered(s, CONTROLLER_MANAGER),
    },
    Check {
        rule: Rule {
            vuln: "V-242413",
            rule: "SV-242413r1043177_rule",
            stig_id: "CNTR-K8-000950",
            severity: Severity::CatII,
            title: "The Kubernetes etcd must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
            ccis: &["CCI-000382"],
        },
        judge: |s| ports_as_registered(s, ETCD),
    },
    Check {
        rule: Rule {
            vuln: "V-242442",
            rule: "SV-242442r1188293_rule",
            stig_id: "CNTR-K8-002700",
            severity: Severity::CatII,
            title: "Kubernetes must remove old components after updated versions have been installed.",
            ccis: &["CCI-002617"],
        },
        judge: |s| {
            let Some(cluster) = &s.cluster else {
                return no_cluster();
            };
            // Each image repository, the versions its pods run, and the pods that run each.
            let mut repos: std::collections::BTreeMap<
                String,
                std::collections::BTreeMap<String, Vec<String>>,
            > = Default::default();
            for p in &cluster.pods {
                for image in &p.images {
                    let (repo, version) = image_version(image);
                    repos
                        .entry(repo)
                        .or_default()
                        .entry(version)
                        .or_default()
                        .push(p.at());
                }
            }
            let several: Vec<(&String, &std::collections::BTreeMap<String, Vec<String>>)> = repos
                .iter()
                .filter(|(_, versions)| versions.len() > 1)
                .collect();
            if several.is_empty() {
                return met(format!(
                    "each of the {} images the cluster's pods run is in one version",
                    repos.len()
                ));
            }
            let said: Vec<String> = several
                .iter()
                .map(|(repo, versions)| {
                    let each: Vec<String> = versions
                        .iter()
                        .map(|(v, pods)| format!("{v} ({})", listed(pods)))
                        .collect();
                    format!("{repo}: {}", each.join(", "))
                })
                .collect();
            let pods: Vec<Subject> = several
                .iter()
                .flat_map(|(_, versions)| versions.values().flatten())
                .map(|at| object_at(&at.replacen('/', "/Pod/", 1)))
                .collect();
            not_met(
                format!(
                    "images in more than one version (a rollout under way, or an old one left): {}",
                    said.join("; ")
                ),
                pods,
            )
        },
    },
    Check {
        rule: Rule {
            vuln: "V-242443",
            rule: "SV-242443r1137649_rule",
            stig_id: "CNTR-K8-002720",
            severity: Severity::CatII,
            title: "Kubernetes must contain the latest updates as authorized by IAVMs, CTOs, DTMs, and STIGs.",
            ccis: &["CCI-002635"],
        },
        judge: |s| {
            // The API server's version: this node's own, else what the cluster's state says it answered.
            let server = s
                .component(APISERVER)
                .and_then(kubernetes_version)
                .or_else(|| s.cluster.as_ref().and_then(|c| c.server_version.clone()));
            let Some(server) = server else {
                return not_applicable(
                    "no API server on this node and no cluster state: the skew is judged against the API server's \
                     version, where it runs or from the cluster's state"
                        .to_string(),
                );
            };
            let mut held = Vec::new();
            let mut wrong = Vec::new();
            let mut faults = Vec::new();
            let mut judge = |what: String,
                             version: &str,
                             older: i64,
                             newer: i64,
                             fault: Subject| {
                match skew(&server, version) {
                    Some(d) if d <= older && -d <= newer => held.push(format!("{what} {version}")),
                    _ => {
                        wrong.push(format!(
                            "{what} {version} (with the API server at {server}: up to {older} minor older, {newer} newer)"
                        ));
                        faults.push(fault);
                    }
                }
            };
            // The version-skew policy (kubernetes.io/releases/version-skew-policy, read 2026-12-13).
            for (program, older) in [
                (CONTROLLER_MANAGER, 1),
                (SCHEDULER, 1),
                (KUBELET, 3),
                (KUBE_PROXY, 3),
            ] {
                if let Some(p) = s.component(program)
                    && let Some(v) = kubernetes_version(p)
                {
                    judge(
                        program.to_string(),
                        &v,
                        older,
                        0,
                        Subject::Program {
                            program: program.to_string(),
                            pid: Some(p.pid),
                        },
                    );
                }
            }
            if let Some(path) = &s.kubectl
                && let Some(v) = version_in_path(path)
            {
                judge(
                    "kubectl".to_string(),
                    &v,
                    1,
                    1,
                    Subject::Program {
                        program: path.clone(),
                        pid: None,
                    },
                );
            }
            for node in s.cluster.iter().flat_map(|c| &c.nodes) {
                judge(
                    format!("node {}'s kubelet", node.name),
                    &node.kubelet,
                    3,
                    0,
                    Subject::Object {
                        kind: "Node".into(),
                        namespace: String::new(),
                        name: node.name.clone(),
                    },
                );
            }
            // kube-proxy within three minor versions of the kubelet beside it, either way.
            if let (Some(kubelet), Some(proxy)) = (
                s.component(KUBELET).and_then(kubernetes_version),
                s.component(KUBE_PROXY).and_then(kubernetes_version),
            ) && !matches!(skew(&kubelet, &proxy), Some(d) if d.abs() <= 3)
            {
                wrong.push(format!(
                    "kube-proxy {proxy} beside the kubelet {kubelet}: up to 3 minor apart"
                ));
                faults.push(Subject::Program {
                    program: KUBE_PROXY.to_string(),
                    pid: s.component(KUBE_PROXY).map(|p| p.pid),
                });
            }
            if wrong.is_empty() {
                met(format!(
                    "within the version-skew policy of the API server at {server}: {}",
                    if held.is_empty() {
                        "nothing else here".to_string()
                    } else {
                        held.join(", ")
                    }
                ))
            } else {
                not_met(
                    format!("past the version-skew policy: {}", wrong.join("; ")),
                    faults,
                )
            }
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
                return not_applicable("this node has no PKI directory".to_string());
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
                met(format!(
                    "none of the {certificates} certificate files is in system:masters"
                ))
            } else {
                not_met(
                    format!("in system:masters: {}", masters.join(", ")),
                    masters
                        .iter()
                        .map(|path| Subject::Certificate { path: path.clone() }),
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
                None => not_met(
                    "the kubelet names no tlsCertFile: it serves with one it signed itself"
                        .to_string(),
                    [kubelet_setting(s, &["tlsCertFile"])],
                ),
                Some(c) if c.self_signed => not_met(
                    format!(
                        "the kubelet's certificate ({}) is self-signed",
                        c.common_name
                    ),
                    [kubelet_serving(s)],
                ),
                Some(c) if c.issuer == KUBELET_SERVING_CA => met(format!(
                    "the kubelet serves as {}, issued by {}",
                    c.common_name, c.issuer
                )),
                Some(c) => not_met(
                    format!(
                        "the kubelet's certificate ({}) is issued by {}, not {KUBELET_SERVING_CA}",
                        c.common_name, c.issuer
                    ),
                    [kubelet_serving(s)],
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
                return not_applicable(
                    "this node's PKI holds no component certificate".to_string(),
                );
            }
            let long: Vec<String> = leaves
                .iter()
                .filter(|(_, c)| c.not_after - c.not_before > MAX_LEAF_LIFE)
                .map(|(path, c)| format!("{path} ({} days)", (c.not_after - c.not_before) / 86_400))
                .collect();
            if long.is_empty() {
                met(format!(
                    "all {} component certificates live seven days or less",
                    leaves.len()
                ))
            } else {
                not_met(
                    format!("longer than seven days: {}", long.join(", ")),
                    leaves
                        .iter()
                        .filter(|(_, c)| c.not_after - c.not_before > MAX_LEAF_LIFE)
                        .map(|(path, _)| Subject::Certificate {
                            path: path.to_string(),
                        }),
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
                return not_applicable(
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
                met(format!(
                    "all {} component certificates have more than half their life left",
                    leaves.len()
                ))
            } else {
                not_met(
                    format!("past half their life: {}", stale.join(", ")),
                    leaves
                        .iter()
                        .filter(|(_, c)| s.now - c.not_before > (c.not_after - c.not_before) / 2)
                        .map(|(path, _)| Subject::Certificate {
                            path: path.to_string(),
                        }),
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
                return not_applicable("this node's PKI holds no CA".to_string());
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
                met(format!(
                    "each of {} CAs has one within half its life",
                    names.len()
                ))
            } else {
                not_met(
                    format!(
                        "past half their life, with no successor: {}",
                        stale.join(", ")
                    ),
                    s.pki
                        .iter()
                        .filter(|f| {
                            f.certificates
                                .iter()
                                .any(|c| c.is_ca && stale.contains(&c.common_name.as_str()))
                        })
                        .map(|f| Subject::Certificate {
                            path: f.path.clone(),
                        }),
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
                return not_applicable("this node runs no Go program".to_string());
            }
            let mut faults: Vec<String> = Vec::new();
            for p in &go {
                let build = p.go_build.as_ref().unwrap();
                let module = build.setting("GOFIPS140").unwrap_or("unset");
                let mode = fips_mode(build);
                if !fips_built(p) {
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
                met(format!(
                    "{} built with a certified module, in FIPS mode",
                    names.join(", ")
                ))
            } else {
                not_met(
                    format!("not so built: {}", faults.join(", ")),
                    go.iter()
                        .filter(|p| !fips_built(p))
                        .map(|p| Subject::Program {
                            program: p.program.clone(),
                            pid: Some(p.pid),
                        }),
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
                return not_applicable("this node runs no API server".to_string());
            };
            let Some(path) = apiserver
                .flags()
                .get("encryption-provider-config")
                .map(str::to_string)
            else {
                return not_met("the API server has no --encryption-provider-config: Secrets are stored as they are".to_string(), [flag_of(s, APISERVER, "encryption-provider-config")]);
            };
            let Some(encryption) = &s.encryption else {
                return not_met(
                    format!("{path} does not read as an encryption configuration"),
                    [setting(APISERVER, &path, "resources", None)],
                );
            };
            let first = encryption
                .providers
                .first()
                .map(String::as_str)
                .unwrap_or("none");
            let mut faults = Vec::new();
            if !matches!(first, "aesgcm" | "kms") {
                faults.push((
                    format!("Secrets are written by {first}, not AES-GCM or KMS"),
                    vec![setting(
                        APISERVER,
                        &path,
                        "resources.providers",
                        Some(first.to_string()),
                    )],
                ));
            }
            if encryption.providers.iter().any(|p| p == "secretbox") {
                faults.push((
                    "secretbox (XSalsa20-Poly1305) is not FIPS-approved".to_string(),
                    vec![setting(
                        APISERVER,
                        &path,
                        "resources.providers",
                        Some("secretbox".to_string()),
                    )],
                ));
            }
            if encryption.mode & 0o077 != 0 {
                faults.push((
                    format!(
                        "{path} is mode {:o}, readable beyond its owner",
                        encryption.mode
                    ),
                    vec![Subject::FileMode {
                        path: path.clone(),
                        found: encryption.mode,
                        wanted: encryption.mode & !0o077,
                    }],
                ));
            }
            if faults.is_empty() {
                met(format!(
                    "Secrets written by {first} ({}), from {path}, mode {:o}",
                    encryption.providers.join(", then "),
                    encryption.mode
                ))
            } else {
                not_met(
                    said(&faults, "; "),
                    faults.into_iter().flat_map(|(_, at)| at),
                )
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
                return not_applicable("this node runs no etcd".to_string());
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
                        exposed.push((format!("--{flag}={url}"), vec![flag_of(s, ETCD, flag)]));
                    }
                }
            }
            if exposed.is_empty() {
                met("etcd listens on loopback only".to_string())
            } else {
                not_met(
                    format!("etcd listens beyond the node: {}", said(&exposed, ", ")),
                    exposed.into_iter().flat_map(|(_, at)| at),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-010",
            rule: "TUNDRA-010",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "Nothing listens on a node but the ports its image registers.",
            ccis: &["CCI-000382"],
        },
        judge: |s| {
            let Some(register) = &s.registered_ports else {
                return no_register();
            };
            let unregistered: Vec<&crate::snapshot::Listener> = s
                .listeners
                .iter()
                .filter(|l| !register.iter().any(|r| registers(r, l)))
                .collect();
            if unregistered.is_empty() {
                met(format!(
                    "every one of the node's {} listeners is registered: {}",
                    s.listeners.len(),
                    s.listeners
                        .iter()
                        .map(said_listener)
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            } else {
                not_met(
                    format!(
                        "listening, not registered: {}",
                        unregistered
                            .iter()
                            .map(|l| said_listener(l))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    unregistered.iter().map(|l| listener_fault(l, true)),
                )
            }
        },
    },
    Check {
        rule: Rule {
            vuln: "TUNDRA-011",
            rule: "TUNDRA-011",
            stig_id: "tundra policy",
            severity: Severity::CatII,
            title: "No component the node runs links a module, or a Go standard library, with a known vulnerability.",
            ccis: &["CCI-001067", "CCI-002605"],
        },
        judge: |s| {
            let Some(advisories) = &s.advisories else {
                return not_applicable(
                    "no vulnerability database was given (--vulnerabilities): the checks read none from the network"
                        .to_string(),
                );
            };
            let inventory = crate::inventory::inventory(s);
            let found = crate::vulns::judge(&inventory, advisories);
            if found.is_empty() {
                return met(format!(
                    "none of {} components' modules or Go standard libraries is in an affected range of {} advisories",
                    inventory.components.len(),
                    advisories.len()
                ));
            }
            let said: Vec<String> = found
                .iter()
                .map(|v| {
                    format!(
                        "{}: {} {} ({}{})",
                        v.program,
                        v.package,
                        v.version,
                        v.advisory,
                        v.fixed
                            .as_ref()
                            .map(|f| format!(", fixed in {f}"))
                            .unwrap_or_default()
                    )
                })
                .collect();
            not_met(
                format!(
                    "known vulnerabilities, by module (whether the vulnerable code is linked is not yet judged): {}",
                    listed(&said)
                ),
                found.into_iter().map(|v| Subject::Vulnerable {
                    program: v.program,
                    package: v.package,
                    version: v.version,
                    advisory: v.advisory,
                    fixed: v.fixed,
                }),
            )
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::Status;

    /// The resources whose request and response bodies are the secret itself: never recorded with them.
    const SECRET_BEARING: &[&str] = &[
        "secrets",
        "serviceaccounts/token",
        "tokenreviews.authentication.k8s.io",
    ];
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
            user: Some(if program == "etcd" { ETCD_USER } else { (0, 0) }),
        }
    }

    /// The node's listeners as a hardened single node has them (read from one, 2026-12-13), but containerd's, which the
    /// fixture does not run.
    fn hardened_listeners() -> Vec<crate::snapshot::Listener> {
        [
            ("etcd", 10, "127.0.0.1", 2379),
            ("etcd", 10, "127.0.0.1", 2380),
            ("kube-apiserver", 11, "0.0.0.0", 6443),
            ("kubelet", 14, "127.0.0.1", 10248),
            ("kube-proxy", 15, "127.0.0.1", 10249),
            ("kubelet", 14, "0.0.0.0", 10250),
            ("kube-proxy", 15, "127.0.0.1", 10256),
            ("kube-controller-manager", 12, "127.0.0.1", 10257),
            ("kube-scheduler", 13, "127.0.0.1", 10259),
        ]
        .iter()
        .map(|(program, pid, address, port)| crate::snapshot::Listener {
            protocol: "tcp".into(),
            address: address.to_string(),
            port: *port,
            program: program.to_string(),
            pid: Some(*pid),
        })
        .collect()
    }

    /// The register as the flake's ports table makes it.
    fn hardened_register() -> Vec<crate::snapshot::RegisteredPort> {
        [
            ("kube-apiserver", "api", "0.0.0.0", 6443),
            ("etcd", "client", "127.0.0.1", 2379),
            ("etcd", "peer", "127.0.0.1", 2380),
            ("kube-controller-manager", "secure", "127.0.0.1", 10257),
            ("kube-scheduler", "secure", "127.0.0.1", 10259),
            ("kubelet", "api", "0.0.0.0", 10250),
            ("kubelet", "healthz", "127.0.0.1", 10248),
            ("kube-proxy", "healthz", "127.0.0.1", 10256),
            ("kube-proxy", "metrics", "127.0.0.1", 10249),
            ("containerd", "streaming", "127.0.0.1", 10010),
        ]
        .iter()
        .map(
            |(component, role, bind, port)| crate::snapshot::RegisteredPort {
                component: component.to_string(),
                role: role.to_string(),
                protocol: "tcp".into(),
                bind: bind.to_string(),
                port: *port,
                service: "https".into(),
                purpose: "a purpose".into(),
                from: "someone".into(),
            },
        )
        .collect()
    }

    /// The user Tundra runs etcd as (node-common.dhall).
    const ETCD_USER: (u32, u32) = (970, 970);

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
        let etcd = |role, path: &str, mode, dir| NodeFile {
            uid: ETCD_USER.0,
            gid: ETCD_USER.1,
            ..f(role, path, mode, dir)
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
            etcd(EtcdData, "/var/lib/etcd/member", 0o700, true),
            etcd(EtcdData, "/var/lib/etcd/member/snap/db", 0o600, false),
            f(Pki, "/etc/kubernetes/pki/ca.crt", 0o644, false),
            f(Pki, "/etc/kubernetes/pki/ca.key", 0o600, false),
            etcd(Pki, "/etc/kubernetes/pki/etcd/server.key", 0o600, false),
            etcd(Pki, "/etc/kubernetes/pki/etcd/peer.key", 0o600, false),
            f(Pki, "/etc/kubernetes/pki/etcd/server.crt", 0o644, false),
        ]
    }

    /// A hardened cluster's state, as kubectl writes it: CoreDNS in kube-system, a workload of the user's in its own
    /// namespace, the kubernetes Service in default, and the bound system-namespace policy.
    const HARDENED_CLUSTER: &str = r#"{"kind": "List", "items": [
        {"kind": "Pod", "metadata": {"namespace": "kube-system", "name": "coredns-1",
            "ownerReferences": [{"kind": "ReplicaSet", "name": "coredns-abc"}]},
         "spec": {"containers": [{"name": "coredns", "image": "registry.k8s.io/coredns/coredns:v1.12.0", "ports": [{"containerPort": 53}]}]}},
        {"kind": "Pod", "metadata": {"namespace": "app", "name": "web-1",
            "ownerReferences": [{"kind": "ReplicaSet", "name": "web-abc"}]},
         "spec": {"containers": [{"name": "web", "image": "localhost:5000/web:1.0", "ports": [{"containerPort": 8080}],
            "env": [{"name": "MODE", "value": "prod"}],
            "volumeMounts": [{"name": "creds", "mountPath": "/run/creds"}]}]}},
        {"kind": "Service", "metadata": {"namespace": "default", "name": "kubernetes"}},
        {"kind": "Service", "metadata": {"namespace": "kube-system", "name": "kube-dns"}},
        {"kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": "tundra-system-namespace-components"},
         "spec": {"policyName": "tundra-system-namespace-components"}},
        {"kind": "ClusterRole", "metadata": {"name": "cluster-admin"},
         "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        {"kind": "ClusterRole", "metadata": {"name": "system:kube-controller-manager"},
         "rules": [{"apiGroups": [""], "resources": ["secrets", "serviceaccounts"], "verbs": ["get", "list", "watch"]}]},
        {"kind": "ClusterRole", "metadata": {"name": "view"},
         "rules": [{"apiGroups": [""], "resources": ["pods", "configmaps"], "verbs": ["get", "list", "watch"]}]},
        {"kind": "ClusterRoleBinding", "metadata": {"name": "cluster-admin"},
         "roleRef": {"name": "cluster-admin"},
         "subjects": [{"kind": "Group", "name": "system:masters"}]},
        {"kind": "ClusterRoleBinding", "metadata": {"name": "tundra:cluster-admins"},
         "roleRef": {"name": "cluster-admin"},
         "subjects": [{"kind": "Group", "name": "tundra:cluster-admins"}]},
        {"kind": "ClusterRoleBinding", "metadata": {"name": "system:kube-controller-manager"},
         "roleRef": {"name": "system:kube-controller-manager"},
         "subjects": [{"kind": "User", "name": "system:kube-controller-manager"}]},
        {"kind": "ClusterRoleBinding", "metadata": {"name": "system:controller:expand-controller"},
         "roleRef": {"name": "system:kube-controller-manager"},
         "subjects": [{"kind": "ServiceAccount", "name": "expand-controller", "namespace": "kube-system"}]},
        {"kind": "ClusterRoleBinding", "metadata": {"name": "viewers"},
         "roleRef": {"name": "view"},
         "subjects": [{"kind": "Group", "name": "system:authenticated"}]},
        {"kind": "ConfigMap", "metadata": {"namespace": "kube-system", "name": "coredns"},
         "data": {"Corefile": "..."}},
        {"kind": "Node", "metadata": {"name": "u7s-node"}, "status": {"nodeInfo": {"kubeletVersion": "v1.37.1"}}},
        {"kind": "ConfigMap", "metadata": {"namespace": "kube-system",
            "name": "kube-apiserver-legacy-service-account-token-tracking"},
         "data": {"since": "2026-12-13"}}
    ]}"#;

    /// A cluster that breaks each of the cluster's checks: a stray pod in default and a Deployment in kube-public, a
    /// host port and Secrets in the environment, a pod made by hand in kube-system, and no system-namespace policy.
    const BROKEN_CLUSTER: &str = r#"{"kind": "List", "items": [
        {"kind": "Pod", "metadata": {"namespace": "default", "name": "stray"},
         "spec": {"containers": [{"name": "c"}]}},
        {"kind": "Pod", "metadata": {"namespace": "app", "name": "web-1",
            "ownerReferences": [{"kind": "ReplicaSet"}]},
         "spec": {"containers": [{"name": "web", "ports": [{"containerPort": 80, "hostPort": 80}],
            "env": [{"name": "PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "p"}}}],
            "envFrom": [{"secretRef": {"name": "all"}}]}]}},
        {"kind": "Pod", "metadata": {"namespace": "kube-system", "name": "by-hand"},
         "spec": {"containers": [{"name": "c"}]}},
        {"kind": "Deployment", "metadata": {"namespace": "kube-public", "name": "d"}},
        {"kind": "Pod", "metadata": {"namespace": "app", "name": "api-1",
            "ownerReferences": [{"kind": "ReplicaSet"}]},
         "spec": {"containers": [{"name": "api", "image": "localhost:5000/web:1.1", "env": [{"name": "API_TOKEN", "value": "x"}, {"name": "MODE", "value": "prod"}]}]}},
        {"kind": "Pod", "metadata": {"namespace": "app", "name": "web-2",
            "ownerReferences": [{"kind": "ReplicaSet"}]},
         "spec": {"containers": [{"name": "web", "image": "localhost:5000/web:1.0"}]}},
        {"kind": "ConfigMap", "metadata": {"namespace": "app", "name": "db"},
         "data": {"db-password": "x", "host": "db"}},
        {"kind": "ClusterRole", "metadata": {"name": "secret-reader"},
         "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]},
        {"kind": "ClusterRoleBinding", "metadata": {"name": "everyone-reads-secrets"},
         "roleRef": {"name": "secret-reader"},
         "subjects": [{"kind": "Group", "name": "system:authenticated"},
                      {"kind": "ServiceAccount", "name": "web", "namespace": "app"},
                      {"kind": "Group", "name": "system:masters"}]}
        ]}"#;

    /// The decided audit policy: Secrets, tokens and token reviews at Metadata, every other request at RequestResponse.
    fn decided_policy() -> crate::snapshot::AuditPolicy {
        crate::host::audit_policy_from(include_str!("../../policies/audit-policy.yaml"))
            .expect("policies/audit-policy.yaml reads as an audit policy")
    }

    fn fips_build() -> crate::gobuild::GoBuild {
        crate::gobuild::GoBuild {
            go_version: "go1.26.10".into(),
            settings: vec![
                ("GOFIPS140".into(), "v1.0.0-c2097c7c".into()),
                ("DefaultGODEBUG".into(), "fips140=on".into()),
            ],
            ..Default::default()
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

    /// The kubelet's kernel protection (V-242434): on, met; off where the kernel holds other values than the kubelet's
    /// (a host's own, as on a development machine, which a rootless node cannot set), a divergence naming its decision;
    /// off where the kernel holds the kubelet's values already, as Polar's base image sets them, not met, and where they
    /// cannot be read, not met either, since nothing shows the host owns them; the flag, a finding however it is set.
    #[test]
    fn kernel_protection_is_met_on_and_diverges_only_where_the_host_holds_other_tunables() {
        let kubelets_own = || -> Vec<(String, Option<i64>)> {
            KUBELET_PROTECTED
                .iter()
                .map(|(n, v)| (n.to_string(), Some(*v)))
                .collect()
        };
        let mut s = as_built();
        s.kernel_tunables = kubelets_own();
        assert_eq!(
            status(&s, "V-242434"),
            Status::NotMet,
            "off, where nothing stops it being on"
        );

        let mut on = s.clone();
        let mut config = on.kubelet_config.take().unwrap();
        config["protectKernelDefaults"] = serde_yaml::Value::Bool(true);
        on.kubelet_config = Some(config);
        assert_eq!(status(&on, "V-242434"), Status::Met);

        let mut host = as_built();
        host.kernel_tunables = kubelets_own();
        host.kernel_tunables[0].1 = Some(0); // vm/overcommit_memory, as whitey has it
        let found = judged(&host, "V-242434");
        assert_eq!(found.status, Status::Divergence);
        assert_eq!(found.decided, Some("kernel-tunables-the-hosts"));
        assert!(
            found.evidence.contains("vm/overcommit_memory"),
            "{}",
            found.evidence
        );

        let mut unread = as_built();
        unread.kernel_tunables = KUBELET_PROTECTED
            .iter()
            .map(|(n, _)| (n.to_string(), None))
            .collect();
        assert_eq!(
            status(&unread, "V-242434"),
            Status::NotMet,
            "unread is no evidence the host owns them"
        );

        let mut flagged = on.clone();
        flagged.processes[2] = process(
            14,
            "kubelet",
            &[
                "--config=/etc/kubelet/kubelet-config.yaml",
                "--protect-kernel-defaults=true",
            ],
        );
        assert_eq!(
            status(&flagged, "V-242434"),
            Status::NotMet,
            "the flag is a finding, however it is set"
        );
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
            // A development host's own kernel (whitey's, 2026-12-14): three of the kubelet's values it does not hold.
            kernel_tunables: KUBELET_PROTECTED
                .iter()
                .map(|(name, wanted)| {
                    let held = match *name {
                        "vm/overcommit_memory" | "kernel/panic" | "kernel/panic_on_oops" => 0,
                        _ => *wanted,
                    };
                    (name.to_string(), Some(held))
                })
                .collect(),
            users: vec![
                ("root".into(), 0, 0),
                ("etcd".into(), ETCD_USER.0, ETCD_USER.1),
            ],
            unreadable: vec![],
            listeners: hardened_listeners(),
            registered_ports: Some(hardened_register()),
            kubectl: Some("/nix/store/0000-kubernetes-1.37.1/bin/kubectl".into()),
            advisories: None,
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
            let expected = if [
                "V-242392", "V-242403", "V-242451", "V-242410", "V-242411", "V-242412", "V-242413",
                // A development host's kernel, which the node cannot set (kernel-tunables-the-hosts).
                "V-242434",
            ]
            .contains(&finding.rule.vuln)
            {
                Status::Divergence
            } else if [
                "V-242408",
                "V-242405",
                "V-242444",
                "V-242399",
                "V-242437",
                "V-242454",
                "V-242455",
                "TUNDRA-011",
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
            ..Default::default()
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
            ..Default::default()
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

    /// The policy as Tundra ships it is the decided one: secret-bearing kinds first at Metadata, bodies for exactly the
    /// kinds reasoned to carry no secret, and everything else at Metadata. The file and BODIES_KEPT are one list.
    #[test]
    fn the_shipped_audit_policy_keeps_bodies_for_exactly_the_kinds_reasoned_to_carry_none() {
        let policy = decided_policy();
        assert_eq!(policy.rules.len(), 3, "{policy:?}");
        let (first, kept, last) = (&policy.rules[0], &policy.rules[1], &policy.rules[2]);
        assert_eq!(
            (first.level.as_str(), first.resources.clone()),
            (
                "Metadata",
                SECRET_BEARING.iter().map(|x| x.to_string()).collect()
            )
        );
        let mut file: Vec<&str> = kept.resources.iter().map(String::as_str).collect();
        let mut ours: Vec<&str> = BODIES_KEPT.to_vec();
        file.sort();
        ours.sort();
        assert_eq!(file, ours, "policies/audit-policy.yaml and BODIES_KEPT");
        assert_eq!(kept.level, "RequestResponse");
        assert!(last.level == "Metadata" && last.resources.is_empty() && !last.narrowed);
        for secret in SECRET_BEARING {
            assert!(
                !BODIES_KEPT.contains(secret),
                "{secret} has its bodies kept"
            );
        }
        for unreasoned in [
            "configmaps",
            "pods",
            "deployments.apps",
            "events",
            "events.events.k8s.io",
            "storageclasses.storage.k8s.io",
            "persistentvolumes",
            "ingresses.networking.k8s.io",
            "gitrepositories.source.toolkit.fluxcd.io",
            "pods/exec",
        ] {
            assert!(
                !BODIES_KEPT.contains(&unreasoned),
                "{unreasoned} may hold a secret, and has its bodies kept"
            );
        }
    }

    #[test]
    fn the_audit_policy_is_met_by_the_stig_s_letter_divergent_as_decided_and_otherwise_not_met() {
        let mut snapshot = hardened();
        let finding = judged(&snapshot, "V-242403");
        assert_eq!(finding.status, Status::Divergence, "{}", finding.evidence);
        assert_eq!(finding.decided, Some("audit-secrets-at-metadata"));
        assert!(
            finding
                .evidence
                .contains(&format!("{} kinds", BODIES_KEPT.len())),
            "{}",
            finding.evidence
        );
        let rule = |level: &str, resources: &[&str], narrowed: bool| crate::snapshot::AuditRule {
            level: level.into(),
            resources: resources.iter().map(|r| r.to_string()).collect(),
            narrowed,
        };
        let judge = |rules: Vec<crate::snapshot::AuditRule>| {
            let mut s = hardened();
            s.audit_policy = Some(crate::snapshot::AuditPolicy { rules });
            judged(&s, "V-242403").status
        };
        assert_eq!(
            judge(vec![rule("RequestResponse", &[], false)]),
            Status::Met,
            "the STIG's own policy"
        );
        // The old shape: bodies for everything but secrets keeps the bodies of kinds not reasoned about.
        assert_eq!(
            judge(vec![
                rule("Metadata", SECRET_BEARING, false),
                rule("RequestResponse", &[], false)
            ]),
            Status::NotMet
        );
        // Bodies for a kind that may hold a secret, a rule that drops or records only requests, a narrowed last rule.
        for wrong in [
            vec![
                rule("RequestResponse", &["configmaps"], false),
                rule("Metadata", &[], false),
            ],
            vec![
                rule(
                    "RequestResponse",
                    &["roles.rbac.authorization.k8s.io"],
                    true,
                ),
                rule("Metadata", &[], false),
            ],
            vec![
                rule("None", &["events"], false),
                rule("Metadata", &[], false),
            ],
            vec![
                rule("Request", &["pods"], false),
                rule("Metadata", &[], false),
            ],
            vec![rule("Metadata", &[], true)],
            vec![rule("None", &[], false)],
        ] {
            assert_eq!(judge(wrong.clone()), Status::NotMet, "{wrong:?}");
        }
        // Lowering more to Metadata stays within the decision.
        assert_eq!(
            judge(vec![
                rule("Metadata", &["leases.coordination.k8s.io"], false),
                rule("Metadata", &[], false)
            ]),
            Status::Divergence
        );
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
        snapshot.cluster = Some(crate::cluster::parse(BROKEN_CLUSTER).unwrap());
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
        // Every file root's but etcd's own two keys, by decision (etcd_must_run_as_etcd_and_own_its_data_…).
        assert_eq!(f.status, Status::Divergence, "{}", f.evidence);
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

    /// What the node agent reports must be data: a rule not met names what is at fault, so the agent can say what and
    /// propose who remedies it, without reading English.
    #[test]
    fn every_rule_not_met_names_what_is_at_fault() {
        let mut snapshot = as_built();
        snapshot.cluster = Some(crate::cluster::parse(BROKEN_CLUSTER).unwrap());
        let unnamed: Vec<String> = run_all(&snapshot)
            .iter()
            .filter(|f| f.status == Status::NotMet && f.faults.is_empty())
            .map(|f| format!("{}: {}", f.rule.vuln, f.evidence))
            .collect();
        assert!(
            unnamed.is_empty(),
            "{} not met with nothing named:\n{}",
            unnamed.len(),
            unnamed.join("\n")
        );
    }

    #[test]
    fn every_divergence_rests_on_a_recorded_decision_that_names_its_rule() {
        for finding in run_all(&hardened()) {
            let at = |f: &crate::rule::Finding| format!("{}: {}", f.rule.vuln, f.evidence);
            match (finding.status, finding.decided) {
                (Status::Divergence, Some(id)) => {
                    let decision =
                        crate::decision::decision(id).unwrap_or_else(|| panic!("no decision {id}"));
                    assert!(
                        decision.rules.contains(&finding.rule.vuln),
                        "{id} does not name {}",
                        at(&finding)
                    );
                }
                (Status::Divergence, None) => {
                    panic!("a divergence resting on no decision: {}", at(&finding))
                }
                (_, Some(id)) => panic!(
                    "{id} named by a finding that is not a divergence: {}",
                    at(&finding)
                ),
                _ => {}
            }
        }
    }

    #[test]
    fn a_file_s_remedy_only_tightens_and_is_the_node_s() {
        let mut snapshot = hardened();
        for f in &mut snapshot.files {
            if f.path.ends_with("admin.conf") {
                f.mode = 0o4666;
            }
        }
        let finding = judged(&snapshot, "V-242460");
        let fault = &finding.faults[0];
        assert_eq!(fault.remedy, crate::rule::Remedy::Node);
        assert_eq!(
            fault.subject,
            Subject::FileMode {
                path: "/etc/kubernetes/admin.conf".into(),
                found: 0o4666,
                wanted: 0o644
            }
        );
        let json = serde_json::to_value(&finding).unwrap();
        assert_eq!(json["faults"][0]["found"], "4666");
        assert_eq!(json["faults"][0]["subject"], "file_mode");
        assert_eq!(json["faults"][0]["remedy"], "node");
        let flagged = judged(&as_built(), "V-242376");
        assert_eq!(
            flagged.faults[0].remedy,
            crate::rule::Remedy::Image,
            "a flag is built into the image"
        );
    }

    #[test]
    fn etcd_must_run_as_etcd_and_own_its_data_and_only_its_own_keys_may_be_its() {
        let hardened = hardened();
        let f = judged(&hardened, "V-242445");
        assert_eq!(f.status, Status::Met, "{}", f.evidence);
        let pki = judged(&hardened, "V-242451");
        assert_eq!(pki.decided, Some("etcd-owns-its-keys"));
        assert!(pki.evidence.contains("etcd/server.key") && pki.evidence.contains("etcd/peer.key"));

        let mut as_root = hardened.clone();
        as_root
            .processes
            .iter_mut()
            .find(|p| p.program == "etcd")
            .unwrap()
            .user = Some((0, 0));
        let f = judged(&as_root, "V-242445");
        assert_eq!(f.status, Status::NotMet);
        assert!(
            matches!(f.faults[0].subject, Subject::Program { .. }),
            "only an image runs it as another"
        );
        // Run as root, etcd's keys are not its: the PKI's rule is not met, with no decision to rest on.
        assert_eq!(judged(&as_root, "V-242451").status, Status::NotMet);

        let mut root_data = hardened.clone();
        for f in &mut root_data.files {
            if f.path.ends_with("snap/db") {
                (f.uid, f.gid) = (0, 0);
            }
        }
        let f = judged(&root_data, "V-242445");
        assert_eq!(f.status, Status::NotMet);
        assert_eq!(
            f.faults[0].subject,
            Subject::FileOwner {
                path: "/var/lib/etcd/member/snap/db".into(),
                uid: 0,
                gid: 0,
                wanted: ETCD_USER
            }
        );
        assert_eq!(f.faults[0].remedy, crate::rule::Remedy::Node);

        // A key etcd's flags do not name, given to etcd, is not excused.
        let mut stray = hardened.clone();
        stray.files.push(crate::snapshot::NodeFile {
            role: FileRole::Pki,
            path: "/etc/kubernetes/pki/apiserver.key".into(),
            mode: 0o600,
            uid: ETCD_USER.0,
            gid: ETCD_USER.1,
            dir: false,
        });
        let f = judged(&stray, "V-242451");
        assert_eq!(f.status, Status::NotMet);
        assert!(
            f.evidence.contains("apiserver.key") && !f.evidence.contains("server.key,"),
            "{}",
            f.evidence
        );
    }

    #[test]
    fn secrets_are_read_only_by_need_and_secret_looking_names_go_to_a_person() {
        let hardened = hardened();
        for vuln in ["V-274882", "V-274883", "V-274884"] {
            let f = judged(&hardened, vuln);
            assert_eq!(f.status, Status::Met, "{vuln}: {}", f.evidence);
        }
        let mut broken = hardened.clone();
        broken.cluster = Some(crate::cluster::parse(BROKEN_CLUSTER).unwrap());
        let f = judged(&broken, "V-274884");
        assert_eq!(f.status, Status::NotMet);
        assert!(
            f.evidence.contains("Group system:authenticated")
                && f.evidence.contains("ServiceAccount app/web")
                && !f.evidence.contains("system:masters"),
            "{}",
            f.evidence
        );
        assert_eq!(
            f.faults[0].subject,
            Subject::Object {
                kind: "ClusterRoleBinding".into(),
                namespace: "".into(),
                name: "everyone-reads-secrets".into()
            }
        );
        assert_eq!(f.faults[0].remedy, crate::rule::Remedy::Cluster);

        let f = judged(&broken, "V-274883");
        assert_eq!(f.status, Status::Review, "{}", f.evidence);
        assert!(
            f.evidence.contains("app/db:db-password")
                && f.evidence.contains("app/api-1:api:API_TOKEN"),
            "{}",
            f.evidence
        );
        assert!(
            !f.evidence.contains("host") && !f.evidence.contains("MODE"),
            "only names like a secret: {}",
            f.evidence
        );
        assert_eq!(f.faults.len(), 2);

        let mut identity = hardened.clone();
        identity.encryption.as_mut().unwrap().providers = vec!["identity".into(), "aesgcm".into()];
        assert_eq!(judged(&identity, "V-274882").status, Status::NotMet);
    }

    #[test]
    fn each_component_listens_on_exactly_what_the_register_names() {
        let hardened = hardened();
        for vuln in ["V-242410", "V-242411", "V-242412", "V-242413"] {
            let f = judged(&hardened, vuln);
            assert_eq!(f.status, Status::Divergence, "{vuln}: {}", f.evidence);
            assert_eq!(f.decided, Some("ppsm-cal-not-applicable"));
        }
        assert_eq!(judged(&hardened, "TUNDRA-010").status, Status::Met);
        assert!(
            judged(&hardened, "V-242413")
                .evidence
                .contains("2379/tcp on 127.0.0.1")
        );

        // A port the API server listens on that the register does not name: only an image changes that.
        let mut stray = hardened.clone();
        stray.listeners.push(crate::snapshot::Listener {
            protocol: "tcp".into(),
            address: "0.0.0.0".into(),
            port: 8080,
            program: "kube-apiserver".into(),
            pid: Some(11),
        });
        let f = judged(&stray, "V-242410");
        assert_eq!(f.status, Status::NotMet);
        assert_eq!(
            f.faults[0].subject,
            Subject::Listener {
                program: "kube-apiserver".into(),
                protocol: "tcp".into(),
                address: "0.0.0.0".into(),
                port: 8080,
                found: true
            }
        );
        assert_eq!(f.faults[0].remedy, crate::rule::Remedy::Image);
        assert_eq!(judged(&stray, "TUNDRA-010").status, Status::NotMet);
        assert_eq!(
            judged(&stray, "V-242413").status,
            Status::Divergence,
            "etcd is untouched"
        );

        // A registered port nothing listens on: the register is wrong, or the component is.
        let mut silent = hardened.clone();
        silent.listeners.retain(|l| l.program != "kube-scheduler");
        let f = judged(&silent, "V-242411");
        assert_eq!(f.status, Status::NotMet);
        assert!(matches!(
            f.faults[0].subject,
            Subject::Listener {
                found: false,
                port: 10259,
                ..
            }
        ));

        // Wider than registered: kube-proxy's health on every address, registered on the loopback.
        let mut wide = hardened.clone();
        for l in &mut wide.listeners {
            if l.port == 10256 {
                l.address = "0.0.0.0".into();
            }
        }
        let f = judged(&wide, "TUNDRA-010");
        assert_eq!(f.status, Status::NotMet);
        assert!(
            f.evidence.contains("10256/tcp on 0.0.0.0 (kube-proxy)"),
            "{}",
            f.evidence
        );

        // No register: nothing is documented.
        let mut none = hardened.clone();
        none.registered_ports = None;
        for vuln in ["V-242410", "V-242411", "V-242412", "V-242413", "TUNDRA-010"] {
            let f = judged(&none, vuln);
            assert_eq!(f.status, Status::NotMet, "{vuln}");
            assert!(matches!(f.faults[0].subject, Subject::FileMissing { .. }));
        }
    }

    #[test]
    fn an_image_in_two_versions_is_named_with_its_pods() {
        assert_eq!(judged(&hardened(), "V-242442").status, Status::Met);
        let mut broken = hardened();
        broken.cluster = Some(crate::cluster::parse(BROKEN_CLUSTER).unwrap());
        let f = judged(&broken, "V-242442");
        assert_eq!(f.status, Status::NotMet);
        assert!(
            f.evidence
                .contains("localhost:5000/web: 1.0 (app/web-2), 1.1 (app/api-1)"),
            "{}",
            f.evidence
        );
        assert_eq!(f.faults.len(), 2);
        assert_eq!(f.faults[0].remedy, crate::rule::Remedy::Cluster);
        assert_eq!(
            image_version("localhost:5000/web:1.0"),
            ("localhost:5000/web".into(), "1.0".into())
        );
        assert_eq!(
            image_version("localhost:5000/web"),
            ("localhost:5000/web".into(), "latest".into())
        );
        assert_eq!(
            image_version("nginx@sha256:ab"),
            ("nginx".into(), "sha256:ab".into())
        );
        assert_eq!(
            judged(
                &{
                    let mut s = hardened();
                    s.cluster = None;
                    s
                },
                "V-242442"
            )
            .status,
            Status::NotApplicable
        );
    }

    #[test]
    fn versions_are_held_to_the_skew_policy_against_the_api_server() {
        let hardened = hardened();
        let f = judged(&hardened, "V-242443");
        assert_eq!(f.status, Status::Met, "{}", f.evidence);
        assert!(
            f.evidence.contains("kubectl v1.37.1")
                && f.evidence.contains("node u7s-node's kubelet v1.37.1"),
            "{}",
            f.evidence
        );
        let at = |program: &str, version: &str| {
            let mut s = hardened.clone();
            for p in &mut s.processes {
                if p.program == program {
                    p.exe = Some(format!(
                        "/nix/store/0000-kubernetes-{version}-{program}/bin/{program}"
                    ));
                }
            }
            judged(&s, "V-242443")
        };
        assert_eq!(
            at("kubelet", "1.34.2").status,
            Status::Met,
            "three minor older is allowed"
        );
        assert_eq!(
            at("kubelet", "1.33.0").status,
            Status::NotMet,
            "four is not"
        );
        assert_eq!(
            at("kubelet", "1.38.0").status,
            Status::NotMet,
            "never newer than the API server"
        );
        assert_eq!(at("kube-scheduler", "1.36.0").status, Status::Met);
        let f = at("kube-scheduler", "1.35.0");
        assert_eq!(
            f.status,
            Status::NotMet,
            "the scheduler at most one minor older"
        );
        assert!(
            matches!(&f.faults[0].subject, Subject::Program { program, .. } if program == "kube-scheduler")
        );
        let mut kubectl = hardened.clone();
        kubectl.kubectl = Some("/nix/store/0000-kubernetes-1.39.0/bin/kubectl".into());
        assert_eq!(
            judged(&kubectl, "V-242443").status,
            Status::NotMet,
            "kubectl within one minor, either way"
        );
        kubectl.kubectl = Some("/nix/store/0000-kubernetes-1.38.0/bin/kubectl".into());
        assert_eq!(judged(&kubectl, "V-242443").status, Status::Met);
        // Another node's kubelet, from the cluster's state.
        let mut old = hardened.clone();
        let mut cluster = old.cluster.clone().unwrap();
        cluster.nodes.push(crate::cluster::NodeVersion {
            name: "w1".into(),
            kubelet: "v1.33.4".into(),
        });
        old.cluster = Some(cluster);
        let f = judged(&old, "V-242443");
        assert_eq!(f.status, Status::NotMet);
        assert!(
            matches!(&f.faults[0].subject, Subject::Object { kind, name, .. } if kind == "Node" && name == "w1")
        );
        // A worker: no API server, so its own components are held to the server's version only through the state.
        let mut worker = hardened.clone();
        worker
            .processes
            .retain(|p| p.program == "kubelet" || p.program == "kube-proxy");
        worker.cluster = None;
        assert_eq!(judged(&worker, "V-242443").status, Status::NotApplicable);
        let mut cluster = hardened.cluster.clone().unwrap();
        cluster.server_version = Some("v1.37.1".into());
        worker.cluster = Some(cluster);
        assert_eq!(judged(&worker, "V-242443").status, Status::Met);
        assert_eq!(skew("v1.37.1", "v1.36.9"), Some(1));
        assert_eq!(
            skew("v1.37.1", "v2.37.0"),
            None,
            "another major is no skew the policy allows"
        );
    }

    proptest::proptest! {
        /// The skew policy, for any versions: a kubelet is within it exactly when it is no newer than the API server and
        /// at most three minor older; kubectl exactly when it is within one minor, either way.
        #[test]
        fn the_skew_policy_holds_for_any_versions(server in 20i64..60, kubelet in 20i64..60, kubectl in 20i64..60) {
            let mut s = hardened();
            for p in &mut s.processes {
                p.exe = Some(format!("/nix/store/0000-kubernetes-1.{server}.0-{0}/bin/{0}", p.program));
                if p.program == "kubelet" || p.program == "kube-proxy" {
                    p.exe = Some(format!("/nix/store/0000-kubernetes-1.{kubelet}.0-{0}/bin/{0}", p.program));
                }
            }
            s.kubectl = Some(format!("/nix/store/0000-kubernetes-1.{kubectl}.0/bin/kubectl"));
            s.cluster = None;
            let within = (0..=3).contains(&(server - kubelet)) && (server - kubectl).abs() <= 1;
            let status = judged(&s, "V-242443").status;
            proptest::prop_assert_eq!(status == Status::Met, within, "server 1.{} kubelet 1.{} kubectl 1.{}", server, kubelet, kubectl);
        }
    }

    #[test]
    fn a_component_with_a_known_vulnerability_is_named_with_its_fix() {
        let stdlib = |fixed: &str| {
            crate::vulns::advisory_from(&format!(
                r#"{{"id":"GO-2026-0001","aliases":["CVE-2026-1"],"summary":"net/http: a flaw",
                "affected":[{{"package":{{"name":"stdlib","ecosystem":"Go"}},
                "ranges":[{{"type":"SEMVER","events":[{{"introduced":"1.26.0-0"}},{{"fixed":"{fixed}"}}]}}]}}]}}"#
            ))
            .unwrap()
        };
        let mut s = hardened();
        s.advisories = Some(vec![stdlib("1.26.11")]);
        let f = judged(&s, "TUNDRA-011");
        assert_eq!(f.status, Status::NotMet);
        assert!(
            f.evidence
                .contains("kube-apiserver: stdlib 1.26.10 (GO-2026-0001, fixed in 1.26.11)"),
            "{}",
            f.evidence
        );
        assert_eq!(f.faults[0].remedy, crate::rule::Remedy::Image);
        assert!(
            matches!(&f.faults[0].subject, Subject::Vulnerable { advisory, .. } if advisory == "GO-2026-0001")
        );
        s.advisories = Some(vec![stdlib("1.26.10")]);
        assert_eq!(
            judged(&s, "TUNDRA-011").status,
            Status::Met,
            "fixed in the release it runs"
        );
        s.advisories = None;
        assert_eq!(judged(&s, "TUNDRA-011").status, Status::NotApplicable);
    }

    // A finding travels to the node agent in the cluster as JSON and is read back there (report::Record): every finding
    // of a node that meets the rules, and of one that meets none, reads back as itself.
    #[test]
    fn every_finding_reads_back_as_it_was_written() {
        for snapshot in [hardened(), Snapshot::default()] {
            let findings = run_all(&snapshot);
            let written: serde_json::Value =
                serde_json::from_str(&crate::report::json(&findings).unwrap()).unwrap();
            let read: Vec<crate::report::Record> = serde_json::from_value(written.clone()).unwrap();
            let made: Vec<crate::report::Record> = findings.iter().map(Into::into).collect();
            assert_eq!(read, made);
            assert_eq!(serde_json::to_value(&read).unwrap(), written);
        }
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
