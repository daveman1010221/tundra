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
        for port in container["ports"].as_array().into_iter().flatten() {
            if let Some(host) = port["hostPort"].as_i64().filter(|p| *p != 0) {
                pod.host_ports.push(host);
            }
        }
        for env in container["env"].as_array().into_iter().flatten() {
            if !env["valueFrom"]["secretKeyRef"].is_null() {
                pod.env_secrets
                    .push(format!("{cname}:{}", env["name"].as_str().unwrap_or("")));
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
