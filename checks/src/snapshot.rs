//! What the checks read: a node's state, taken once, so that every check judges the same moment and a check can be
//! tested against a state written by hand.

use crate::certificate::Certificate;
use crate::flags::Flags;
use crate::gobuild::GoBuild;

/// A process of the node: its program and its arguments after the program name.
#[derive(Debug, Clone)]
pub struct Process {
    pub pid: u32,
    /// The program's file name (`kube-apiserver`), from its first argument, not `comm`, which the kernel cuts to 15
    /// characters (`kube-controller` for the controller manager).
    pub program: String,
    pub args: Vec<String>,
    /// What its binary records of its build, for a Go program (read from `/proc/<pid>/exe`).
    pub go_build: Option<GoBuild>,
    /// The path of the binary it runs (`/proc/<pid>/exe`), as the node has it.
    pub exe: Option<String>,
    /// The user and group it runs as, as the node sees them (inside its user namespace): (0, 0) is the node's root.
    pub user: Option<(u32, u32)>,
}

impl Process {
    pub fn flags(&self) -> Flags {
        Flags::parse(&self.args)
    }
}

/// A node's state, as the checks read it.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub processes: Vec<Process>,
    /// The kubelet's configuration, from the file its `--config` names; `None` when the node runs no kubelet, or the
    /// kubelet names no file.
    pub kubelet_config: Option<serde_yaml::Value>,
    /// The CA certificate the kubelet authenticates its callers by (its `authentication.x509.clientCAFile`), as read.
    pub kubelet_client_ca: Option<String>,
    /// The cluster's own CA certificate (`/etc/kubernetes/pki/ca.crt`), as read: what the API server and every
    /// component's certificate is issued by.
    pub cluster_ca: Option<String>,
    /// Every file under the node's PKI directory (`/etc/kubernetes/pki`), with its mode and, for a certificate file,
    /// the certificates in it.
    pub pki: Vec<PkiFile>,
    /// The certificate the kubelet serves with (its `tlsCertFile`), when it names one.
    pub kubelet_serving: Option<Certificate>,
    /// When the snapshot was taken, in seconds since the epoch: what a certificate's life is judged against.
    pub now: i64,
    /// The API server's encryption of Secrets at rest, from the file its `--encryption-provider-config` names: never
    /// its keys.
    pub encryption: Option<Encryption>,
    /// The API server's audit policy, from the file its `--audit-policy-file` names; `None` when it names none, or the
    /// file does not read as one.
    pub audit_policy: Option<AuditPolicy>,
    /// Whether the directory of the API server's `--audit-log-path` exists in the node.
    pub audit_log_dir: Option<bool>,
    /// The Pod Security defaults from the API server's `--admission-control-config-file`; `None` when it names none, or
    /// the file configures no PodSecurity plugin.
    pub pod_security: Option<PodSecurityDefaults>,
    /// The cluster's state, when the checks are given it (`--cluster`): its API's answer, read by whoever collected it.
    pub cluster: Option<crate::cluster::Cluster>,
    /// The files the STIG names by what they are, as the node has them: each with its mode and owner (as the node
    /// sees it).
    pub files: Vec<NodeFile>,
    /// The host's uid that the node's root (uid 0 in its user namespace) is, when it is one.
    pub root_on_host: Option<u32>,
    /// The SSH servers the node has (sshd, dropbear), by path: none, on a Tundra node.
    pub ssh_servers: Vec<String>,
    /// The kernel's tunables the kubelet protects with `protectKernelDefaults` (`kubernetes::KUBELET_PROTECTED`), each by
    /// its `/proc/sys` name, as the kernel holds it; `None` where it cannot be read. A rootless node cannot set them: they
    /// are the host's, whoever owns the kernel.
    pub kernel_tunables: Vec<(String, Option<i64>)>,
    /// The node's users, from its `/etc/passwd`: (name, uid, gid).
    pub users: Vec<(String, u32, u32)>,
    /// The directories the checker could not read (permission denied): its files there are unseen, not missing.
    pub unreadable: Vec<String>,
    /// Every socket listening in the node's network namespace (TCP listening, UDP bound), with the process holding it.
    pub listeners: Vec<Listener>,
    /// The ports the node's image registers (`/etc/tundra/ports.json`), or none when it carries no register.
    pub registered_ports: Option<Vec<RegisteredPort>>,
    /// The binary the node's `kubectl` is, its symlinks followed inside the node, when it has one.
    pub kubectl: Option<String>,
    /// The vulnerability advisories the node's components are judged against (Go's vulnerability database), when
    /// given: never read from the network, given as files.
    pub advisories: Option<Vec<crate::vulns::Advisory>>,
}

/// A socket listening in the node: its protocol (`tcp`, `udp`), address and port, and the process that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// The program holding it (`kube-apiserver`), or empty when no process of the node's holds it.
    pub program: String,
    pub pid: Option<u32>,
}

/// A port the image registers: the component that listens on it, under what name, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredPort {
    pub component: String,
    pub role: String,
    pub protocol: String,
    pub bind: String,
    pub port: u16,
    pub service: String,
    pub purpose: String,
    pub from: String,
}

/// What a file the STIG names is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRole {
    /// The kubelet's configuration (its `--config`).
    KubeletConfig,
    /// The kubelet's kubeconfig (its `--kubeconfig`).
    KubeletKubeconfig,
    /// The CA the kubelet authenticates its clients by (its configuration's `clientCAFile`).
    KubeletClientCa,
    /// kube-proxy's kubeconfig (its `--kubeconfig`).
    KubeProxyKubeconfig,
    /// `admin.conf`, `scheduler.conf`, `controller-manager.conf`.
    ControlPlaneKubeconfig,
    /// A file or directory under etcd's `--data-dir`.
    EtcdData,
    /// A static pod manifest (`/etc/kubernetes/manifests`).
    Manifest,
    /// A file or directory under the PKI (`/etc/kubernetes/pki`).
    Pki,
}

/// A file of the node's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeFile {
    pub role: FileRole,
    /// Its path in the node.
    pub path: String,
    /// Its permission bits.
    pub mode: u32,
    /// Its owner and group as the node sees them (inside its user namespace): 0 is the node's root.
    pub uid: u32,
    pub gid: u32,
    pub dir: bool,
}

/// The PodSecurity admission plugin's configuration, as the checks need it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodSecurityDefaults {
    /// The levels for a namespace without labels: `enforce`, `audit`, `warn` (`privileged`, `baseline`, `restricted`).
    pub enforce: String,
    pub audit: String,
    pub warn: String,
    /// What is exempted by name: `namespaces:<name>`, `usernames:<name>`, `runtimeClasses:<name>`.
    pub exemptions: Vec<String>,
}

/// An audit policy (`audit.k8s.io/v1 Policy`): its rules, in order; the first that matches a request decides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditPolicy {
    pub rules: Vec<AuditRule>,
}

/// One rule of an audit policy, as the checks need it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditRule {
    /// `None`, `Metadata`, `Request` or `RequestResponse`.
    pub level: String,
    /// The resources it names, as `kubectl api-resources` names them (`secrets`, `serviceaccounts/token`,
    /// `tokenreviews.authentication.k8s.io`); empty for every resource.
    pub resources: Vec<String>,
    /// Whether it is narrowed otherwise: to users, groups, verbs, namespaces or non-resource URLs.
    pub narrowed: bool,
}

/// How the API server stores Secrets, as its encryption configuration says: what the checks need, and no key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Encryption {
    /// The file's permission bits.
    pub mode: u32,
    /// The providers for Secrets, in order (`aesgcm`, `identity`): the first encrypts what is written.
    pub providers: Vec<String>,
}

/// A file under the node's PKI directory.
#[derive(Debug, Clone)]
pub struct PkiFile {
    /// Its path in the node.
    pub path: String,
    /// Its permission bits (`0o644`).
    pub mode: u32,
    /// The certificates in it, for a `.crt` file.
    pub certificates: Vec<Certificate>,
}

impl Snapshot {
    /// The name the node gives `uid`.
    pub fn user_name(&self, uid: u32) -> Option<&str> {
        self.users
            .iter()
            .find(|(_, u, _)| *u == uid)
            .map(|(name, _, _)| name.as_str())
    }

    /// The process running `program`, if the node runs one.
    pub fn component(&self, program: &str) -> Option<&Process> {
        self.processes.iter().find(|p| p.program == program)
    }

    /// The value at `path` in the kubelet's configuration (`["authentication", "anonymous", "enabled"]`).
    pub fn kubelet_setting(&self, path: &[&str]) -> Option<&serde_yaml::Value> {
        let mut value = self.kubelet_config.as_ref()?;
        for key in path {
            value = value.get(*key)?;
        }
        Some(value)
    }
}
