//! A snapshot of a running node, taken from the host through `/proc`, with no command run in the node.
//!
//! A rootless node's processes are the host user's own processes in another PID namespace, so the host user reads them
//! directly: the node's are those whose `/proc/<pid>/ns/pid` is the node's, and a file in the node is read through
//! `/proc/<pid>/root` of one of its processes.

use std::fs;
use std::path::{Path, PathBuf};

use std::os::unix::fs::PermissionsExt as _;

use anyhow::{Context, Result};

use crate::certificate::parse_pem;
use crate::snapshot::{
    AuditPolicy, AuditRule, Encryption, PkiFile, PodSecurityDefaults, Process, Snapshot,
};

/// Where nix-usernetes keeps the cluster's CA certificate, in every node.
pub const CLUSTER_CA: &str = "/etc/kubernetes/pki/ca.crt";

/// The node's PKI directory: its CAs, certificates and keys.
pub const PKI_DIR: &str = "/etc/kubernetes/pki";

/// The snapshot of the node whose PID namespace `pid` is in (the node container's first process, for one).
pub fn snapshot(pid: u32) -> Result<Snapshot> {
    snapshot_from(Path::new("/proc"), pid)
}

/// As [`snapshot`], from a `/proc` at `proc_root`: a test gives a directory laid out as `/proc` is.
pub fn snapshot_from(proc_root: &Path, pid: u32) -> Result<Snapshot> {
    let namespace = fs::read_link(proc_root.join(pid.to_string()).join("ns/pid"))
        .with_context(|| format!("cannot read the PID namespace of process {pid}"))?;
    let mut processes = Vec::new();
    for entry in fs::read_dir(proc_root).context("cannot list /proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        // Another user's process, or one that has ended, is not the node's.
        match fs::read_link(entry.path().join("ns/pid")) {
            Ok(ns) if ns == namespace => {}
            _ => continue,
        }
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let mut args: Vec<String> = cmdline
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        if args.is_empty() {
            continue;
        }
        let program = Path::new(&args.remove(0))
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // The binary the process runs, not the one at its path now; a process whose binary cannot be read (it ended)
        // is judged as no Go program.
        let go_build = crate::gobuild::read(&entry.path().join("exe"))
            .ok()
            .flatten();
        processes.push(Process {
            pid,
            program,
            args,
            go_build,
        });
    }
    processes.sort_by_key(|p| p.pid);
    let kubelet_config = match processes.iter().find(|p| p.program == "kubelet") {
        Some(kubelet) => match kubelet.flags().get("config") {
            Some(path) => {
                let file = in_root(proc_root, kubelet.pid, path);
                let text = fs::read_to_string(&file).with_context(|| {
                    format!("cannot read the kubelet's configuration {}", file.display())
                })?;
                Some(
                    serde_yaml::from_str(&text)
                        .context("the kubelet's configuration is not YAML")?,
                )
            }
            None => None,
        },
        None => None,
    };
    // Read through any of the node's processes: they share its mount namespace.
    let reader = processes.first().map(|p| p.pid).unwrap_or(pid);
    let kubelet_client_ca = kubelet_config
        .as_ref()
        .and_then(|c: &serde_yaml::Value| {
            c.get("authentication")?
                .get("x509")?
                .get("clientCAFile")?
                .as_str()
        })
        .filter(|path| !path.is_empty())
        .and_then(|path| fs::read_to_string(in_root(proc_root, reader, path)).ok());
    let cluster_ca = fs::read_to_string(in_root(proc_root, reader, CLUSTER_CA)).ok();
    let mut pki = Vec::new();
    walk_pki(&in_root(proc_root, reader, PKI_DIR), PKI_DIR, &mut pki);
    pki.sort_by(|a, b| a.path.cmp(&b.path));
    let kubelet_serving = kubelet_config
        .as_ref()
        .and_then(|c: &serde_yaml::Value| c.get("tlsCertFile")?.as_str())
        .filter(|path| !path.is_empty())
        .and_then(|path| fs::read_to_string(in_root(proc_root, reader, path)).ok())
        .and_then(|text| parse_pem(&text).into_iter().next());
    let encryption = processes
        .iter()
        .find(|p| p.program == "kube-apiserver")
        .and_then(|apiserver| {
            let path = apiserver
                .flags()
                .get("encryption-provider-config")?
                .to_string();
            encryption(&in_root(proc_root, apiserver.pid, &path))
        });
    let apiserver = processes.iter().find(|p| p.program == "kube-apiserver");
    let audit_policy = apiserver.and_then(|a| {
        let path = a.flags().get("audit-policy-file")?.to_string();
        audit_policy(&in_root(proc_root, a.pid, &path))
    });
    let audit_log_dir = apiserver.and_then(|a| {
        let path = a.flags().get("audit-log-path")?.to_string();
        let dir = Path::new(&path).parent()?.to_str()?.to_string();
        Some(in_root(proc_root, a.pid, &dir).is_dir())
    });
    let pod_security = apiserver.and_then(|a| {
        let path = a.flags().get("admission-control-config-file")?.to_string();
        pod_security(&in_root(proc_root, a.pid, &path))
    });
    Ok(Snapshot {
        processes,
        kubelet_config,
        kubelet_client_ca,
        cluster_ca,
        pki,
        kubelet_serving,
        now: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
        encryption,
        audit_policy,
        audit_log_dir,
        pod_security,
        // Given by whoever collected it (main's --cluster), never read here.
        cluster: None,
    })
}

/// Every file under `dir` (the node's `path`), with its mode, and the certificates in a `.crt` file.
fn walk_pki(dir: &Path, path: &str, out: &mut Vec<PkiFile>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let node_path = format!("{path}/{name}");
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            walk_pki(&entry.path(), &node_path, out);
        } else if meta.is_file() {
            let certificates = if name.ends_with(".crt") {
                fs::read_to_string(entry.path())
                    .map(|t| parse_pem(&t))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            out.push(PkiFile {
                path: node_path,
                mode: meta.permissions().mode() & 0o7777,
                certificates,
            });
        }
    }
}

/// `path`, as process `pid` sees it.
/// The API server's encryption configuration at `file`, as the checks need it: its mode and the providers for Secrets,
/// in order. The keys in it are read with the file and dropped with it, never kept.
fn encryption(file: &Path) -> Option<Encryption> {
    let mode = fs::metadata(file).ok()?.permissions().mode() & 0o7777;
    let config: serde_yaml::Value = serde_yaml::from_str(&fs::read_to_string(file).ok()?).ok()?;
    let resources = config.get("resources")?.as_sequence()?;
    let secrets = resources.iter().find(|r| {
        r.get("resources")
            .and_then(|v| v.as_sequence())
            .is_some_and(|names| names.iter().any(|n| n.as_str() == Some("secrets")))
    })?;
    let providers = secrets
        .get("providers")?
        .as_sequence()?
        .iter()
        .filter_map(|p| p.as_mapping()?.keys().next()?.as_str().map(str::to_string))
        .collect();
    Some(Encryption { mode, providers })
}

/// The audit policy at `file`: each rule's level, the resources it names, and whether it is narrowed otherwise.
fn audit_policy(file: &Path) -> Option<AuditPolicy> {
    let policy: serde_yaml::Value = serde_yaml::from_str(&fs::read_to_string(file).ok()?).ok()?;
    if policy.get("kind")?.as_str()? != "Policy" {
        return None;
    }
    let listed = |rule: &serde_yaml::Value, key: &str| {
        rule.get(key)
            .and_then(|v| v.as_sequence())
            .is_some_and(|s| !s.is_empty())
    };
    let rules = policy
        .get("rules")?
        .as_sequence()?
        .iter()
        .map(|rule| AuditRule {
            level: rule
                .get("level")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            resources: rule
                .get("resources")
                .and_then(|v| v.as_sequence())
                .into_iter()
                .flatten()
                .flat_map(|group| {
                    group
                        .get("resources")
                        .and_then(|v| v.as_sequence())
                        .into_iter()
                        .flatten()
                        .filter_map(|r| r.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .collect(),
            narrowed: [
                "users",
                "userGroups",
                "verbs",
                "namespaces",
                "nonResourceURLs",
            ]
            .iter()
            .any(|k| listed(rule, k)),
        })
        .collect();
    Some(AuditPolicy { rules })
}

/// The PodSecurity plugin's defaults and exemptions in the admission configuration at `file`.
fn pod_security(file: &Path) -> Option<PodSecurityDefaults> {
    let config: serde_yaml::Value = serde_yaml::from_str(&fs::read_to_string(file).ok()?).ok()?;
    let plugin = config
        .get("plugins")?
        .as_sequence()?
        .iter()
        .find(|p| p.get("name").and_then(|n| n.as_str()) == Some("PodSecurity"))?;
    let configuration = plugin.get("configuration")?;
    let defaults = configuration.get("defaults");
    let level = |key: &str| {
        defaults
            .and_then(|d| d.get(key))
            .and_then(|v| v.as_str())
            .unwrap_or("privileged")
            .to_string()
    };
    let exemptions = ["namespaces", "usernames", "runtimeClasses"]
        .iter()
        .flat_map(|kind| {
            configuration
                .get("exemptions")
                .and_then(|e| e.get(*kind))
                .and_then(|v| v.as_sequence())
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(|n| format!("{kind}:{n}")))
                .collect::<Vec<_>>()
        })
        .collect();
    Some(PodSecurityDefaults {
        enforce: level("enforce"),
        audit: level("audit"),
        warn: level("warn"),
        exemptions,
    })
}

fn in_root(proc_root: &Path, pid: u32, path: &str) -> PathBuf {
    proc_root
        .join(pid.to_string())
        .join("root")
        .join(path.trim_start_matches('/'))
}
