//! The cluster's state, as the cluster's checks need it, from what its API answered: a `kubectl get … -o json` List of
//! pods, workloads, Services and admission policy bindings. tundra-check is given it (`--cluster`) and never reads the API
//! itself: whoever collects it does, with a read-only identity of its own (tundra-pki's `tundra:check`, in `tundra:auditors`), so
//! the checks hold no credential and judge only what they are given.

use anyhow::{Context, Result};
use serde_json::Value;

/// Kubernetes's own namespaces: nothing of a user's belongs in them.
pub const SYSTEM_NAMESPACES: [&str; 3] = ["kube-system", "kube-public", "kube-node-lease"];

/// The namespaces the STIG asks be empty of a user's resources (V-242383): the kinds `kubectl get all` lists.
pub const EMPTY_NAMESPACES: [&str; 3] = ["default", "kube-public", "kube-node-lease"];

/// The kinds `kubectl get all` lists.
pub const ALL_KINDS: [&str; 10] = [
    "Pod",
    "Service",
    "ReplicationController",
    "Deployment",
    "DaemonSet",
    "StatefulSet",
    "ReplicaSet",
    "Job",
    "CronJob",
    "HorizontalPodAutoscaler",
];

/// A cluster's state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cluster {
    pub pods: Vec<Pod>,
    /// Every object of `kubectl get all`'s kinds in default, kube-public and kube-node-lease, as
    /// `<namespace>/<kind>/<name>`.
    pub in_empty_namespaces: Vec<String>,
    /// The admission policies bound in the cluster, by name.
    pub bound_policies: Vec<String>,
    /// The cluster's ClusterRoles, each with its rules.
    pub cluster_roles: Vec<Role>,
    /// The cluster's ClusterRoleBindings.
    pub cluster_role_bindings: Vec<Binding>,
    /// Each ConfigMap's keys, by name only (never a value): `<namespace>/<name>:<key>`.
    pub config_keys: Vec<String>,
    /// Each node, with the version its kubelet reports.
    pub nodes: Vec<NodeVersion>,
    /// The API server's version, as it answered `/version` (`v1.37.1`), when the state carries it.
    pub server_version: Option<String>,
}

/// A node, and the version its kubelet reports (`status.nodeInfo.kubeletVersion`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeVersion {
    pub name: String,
    pub kubelet: String,
}

/// A role: its name and its rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub rules: Vec<RoleRule>,
}

/// One rule of a role: what it allows on which resources of which API groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleRule {
    pub api_groups: Vec<String>,
    pub resources: Vec<String>,
    pub verbs: Vec<String>,
}

impl RoleRule {
    /// Whether the rule lets its subjects read Secrets (get, list or watch them; `*` counts).
    pub fn reads_secrets(&self) -> bool {
        let any = |list: &[String], wanted: &[&str]| {
            list.iter()
                .any(|x| x == "*" || wanted.contains(&x.as_str()))
        };
        any(&self.api_groups, &[""])
            && any(&self.resources, &["secrets"])
            && any(&self.verbs, &["get", "list", "watch"])
    }
}

/// A binding: its name, the role it binds, and to whom.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Binding {
    pub name: String,
    /// The ClusterRole it binds.
    pub role: String,
    pub subjects: Vec<BindingSubject>,
}

/// Whom a binding binds: a `User`, a `Group` or a `ServiceAccount` (with its namespace).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingSubject {
    pub kind: String,
    pub name: String,
    pub namespace: String,
}

/// A pod, as the checks need it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pod {
    pub namespace: String,
    pub name: String,
    /// The kinds of its owners (`ReplicaSet`); none for a pod made by hand.
    pub owners: Vec<String>,
    /// Every host port its containers ask for.
    pub host_ports: Vec<i64>,
    /// Every Secret its containers take through their environment: `<container>:<variable>` for `env`,
    /// `<container>:envFrom` for `envFrom`.
    pub env_secrets: Vec<String>,
    /// Its `k8s-app` label, which the dashboard's pods carry (`kubernetes-dashboard`).
    pub k8s_app: Option<String>,
    /// Every variable its containers are given as a literal value (`env` with `value`), by name only:
    /// `<container>:<variable>`.
    pub env_literals: Vec<String>,
    /// The image each of its containers runs, as its spec names it (`docker.io/library/nginx:1.27`).
    pub images: Vec<String>,
}

impl Pod {
    pub fn at(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }
}

/// The cluster's state in a List of objects, as `kubectl get … -o json` writes it.
pub fn parse(json: &str) -> Result<Cluster> {
    let list: Value = serde_json::from_str(json).context("the cluster's state is not JSON")?;
    let items = list
        .get("items")
        .and_then(Value::as_array)
        .context("the cluster's state is not a List of objects")?;
    let mut cluster = Cluster::default();
    for item in items {
        let kind = item["kind"].as_str().unwrap_or("");
        let namespace = item["metadata"]["namespace"].as_str().unwrap_or("");
        let name = item["metadata"]["name"].as_str().unwrap_or("");
        let names = |v: &Value| -> Vec<String> {
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        };
        match kind {
            "ClusterRole" => {
                cluster.cluster_roles.push(Role {
                    name: name.to_string(),
                    rules: item["rules"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|r| RoleRule {
                            api_groups: names(&r["apiGroups"]),
                            resources: names(&r["resources"]),
                            verbs: names(&r["verbs"]),
                        })
                        .collect(),
                });
                continue;
            }
            "ClusterRoleBinding" => {
                cluster.cluster_role_bindings.push(Binding {
                    name: name.to_string(),
                    role: item["roleRef"]["name"].as_str().unwrap_or("").to_string(),
                    subjects: item["subjects"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|s| BindingSubject {
                            kind: s["kind"].as_str().unwrap_or("").to_string(),
                            name: s["name"].as_str().unwrap_or("").to_string(),
                            namespace: s["namespace"].as_str().unwrap_or("").to_string(),
                        })
                        .collect(),
                });
                continue;
            }
            "Node" => {
                cluster.nodes.push(NodeVersion {
                    name: name.to_string(),
                    kubelet: item["status"]["nodeInfo"]["kubeletVersion"]
                        .as_str()
                        .unwrap_or("")
                        .to_string(),
                });
                continue;
            }
            // Not an object of the API's: the collector puts the server's `/version` among the items, so kinded.
            "ServerVersion" => {
                cluster.server_version = item["gitVersion"].as_str().map(str::to_string);
                continue;
            }
            "ConfigMap" => {
                for key in item["data"]
                    .as_object()
                    .into_iter()
                    .chain(item["binaryData"].as_object())
                    .flat_map(|m| m.keys())
                {
                    cluster
                        .config_keys
                        .push(format!("{namespace}/{name}:{key}"));
                }
                continue;
            }
            _ => {}
        }
        if kind == "ValidatingAdmissionPolicyBinding" {
            if let Some(policy) = item["spec"]["policyName"].as_str() {
                cluster.bound_policies.push(policy.to_string());
            }
            continue;
        }
        if EMPTY_NAMESPACES.contains(&namespace) && ALL_KINDS.contains(&kind) {
            cluster
                .in_empty_namespaces
                .push(format!("{namespace}/{kind}/{name}"));
        }
        if kind == "Pod" {
            cluster.pods.push(pod(item, namespace, name));
        }
    }
    Ok(cluster)
}

fn pod(item: &Value, namespace: &str, name: &str) -> Pod {
    let spec = &item["spec"];
    let containers = ["containers", "initContainers", "ephemeralContainers"]
        .iter()
        .flat_map(|key| spec[*key].as_array().cloned().unwrap_or_default());
    let mut pod = Pod {
        namespace: namespace.to_string(),
        name: name.to_string(),
        owners: item["metadata"]["ownerReferences"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o["kind"].as_str().map(str::to_string))
            .collect(),
        k8s_app: item["metadata"]["labels"]["k8s-app"]
            .as_str()
            .map(str::to_string),
        ..Default::default()
    };
    for container in containers {
        let cname = container["name"].as_str().unwrap_or("");
        if let Some(image) = container["image"].as_str() {
            pod.images.push(image.to_string());
        }
        for port in container["ports"].as_array().into_iter().flatten() {
            if let Some(host) = port["hostPort"].as_i64().filter(|p| *p != 0) {
                pod.host_ports.push(host);
            }
        }
        for env in container["env"].as_array().into_iter().flatten() {
            let variable = env["name"].as_str().unwrap_or("");
            if !env["valueFrom"]["secretKeyRef"].is_null() {
                pod.env_secrets.push(format!("{cname}:{variable}"));
            }
            if env["value"].is_string() {
                pod.env_literals.push(format!("{cname}:{variable}"));
            }
        }
        if container["envFrom"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|f| !f["secretRef"].is_null())
        {
            pod.env_secrets.push(format!("{cname}:envFrom"));
        }
    }
    pod
}
