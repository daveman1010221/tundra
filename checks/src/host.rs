//! A snapshot of a running node, taken from the host through `/proc`, with no command run in the node.
//!
//! A rootless node's processes are the host user's own processes in another PID namespace, so the host user reads them
//! directly: the node's are those whose `/proc/<pid>/ns/pid` is the node's, and a file in the node is read through
//! `/proc/<pid>/root` of one of its processes.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::snapshot::{Process, Snapshot};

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
        processes.push(Process { pid, program, args });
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
    Ok(Snapshot {
        processes,
        kubelet_config,
    })
}

/// `path`, as process `pid` sees it.
fn in_root(proc_root: &Path, pid: u32, path: &str) -> PathBuf {
    proc_root
        .join(pid.to_string())
        .join("root")
        .join(path.trim_start_matches('/'))
}
