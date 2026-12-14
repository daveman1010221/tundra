//! What a node runs, read from the running node: each program, the binary it runs and that binary's version, and for a
//! Go program the Go release it was built with and every module linked into it. A runtime inventory, the node's own
//! software bill of materials as it is, not as an image said it would be: what a vulnerability is judged against
//! (vulns.rs), and what the node agent reports.

use serde::{Deserialize, Serialize};

use crate::gobuild::Module;
use crate::snapshot::Snapshot;

/// A node's runtime inventory: each binary it runs, once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub components: Vec<Component>,
}

/// One binary the node runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// The program's name (`kube-apiserver`).
    pub program: String,
    /// The processes that run it.
    pub pids: Vec<u32>,
    /// The binary, as the node has it (`/nix/store/…-kubernetes-1.37.1-apiserver/bin/kube-apiserver`).
    pub binary: Option<String>,
    /// The package and version its Nix store path names (`kubernetes`, `1.37.1`).
    pub package: Option<String>,
    pub version: Option<String>,
    /// For a Go program: the Go release it was built with (`go1.26.10`), its main module, every module linked.
    pub go: Option<String>,
    pub main: Option<Module>,
    pub modules: Vec<Module>,
}

/// The node's runtime inventory, from a snapshot of it: one component for each binary its processes run.
pub fn inventory(snapshot: &Snapshot) -> Inventory {
    let mut components: Vec<Component> = Vec::new();
    for p in &snapshot.processes {
        if let Some(c) = components
            .iter_mut()
            .find(|c| c.binary.is_some() && c.binary == p.exe)
        {
            c.pids.push(p.pid);
            continue;
        }
        let (package, version) = p
            .exe
            .as_deref()
            .and_then(store_version)
            .map_or((None, None), |(n, v)| (Some(n), Some(v)));
        let go = p.go_build.as_ref();
        components.push(Component {
            program: p.program.clone(),
            pids: vec![p.pid],
            binary: p.exe.clone(),
            package,
            version,
            go: go.map(|b| b.go_version.clone()),
            main: go.and_then(|b| b.main.clone()),
            modules: go.map(|b| b.deps.clone()).unwrap_or_default(),
        });
    }
    components.sort_by(|a, b| a.program.cmp(&b.program));
    Inventory { components }
}

/// The package and version a Nix store path names: `/nix/store/<hash>-<name>-<version>[-<output>]/…` (`kubernetes`,
/// `1.37.1` from `…-kubernetes-1.37.1-apiserver`); none for a path outside the store or a name with no version.
pub fn store_version(path: &str) -> Option<(String, String)> {
    let entry = path.strip_prefix("/nix/store/")?.split('/').next()?;
    let (_hash, name) = entry.split_once('-')?;
    // The version is the first dash-separated part that starts with a digit; the package, what comes before it.
    let parts: Vec<&str> = name.split('-').collect();
    let at = parts
        .iter()
        .position(|p| p.starts_with(|c: char| c.is_ascii_digit()))?;
    if at == 0 {
        return None;
    }
    Some((parts[..at].join("-"), parts[at].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_path_names_its_package_and_version() {
        let cases = [
            (
                "/nix/store/3agv-kubernetes-1.37.1-apiserver/bin/kube-apiserver",
                Some(("kubernetes", "1.37.1")),
            ),
            (
                "/nix/store/abcd-etcd-3.6.5/bin/etcd",
                Some(("etcd", "3.6.5")),
            ),
            (
                "/nix/store/abcd-vigil-rs-4.0.1/bin/vigild",
                Some(("vigil-rs", "4.0.1")),
            ),
            ("/nix/store/abcd-tundra-check/bin/tundra-check", None),
            ("/usr/bin/kubelet", None),
        ];
        for (path, want) in cases {
            assert_eq!(
                store_version(path),
                want.map(|(n, v)| (n.to_string(), v.to_string())),
                "{path}"
            );
        }
    }
}
