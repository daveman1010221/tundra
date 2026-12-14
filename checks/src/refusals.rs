//! Requests the cluster refused, read from the API server's audit log: what was asked, by whom, and why it was refused,
//! typed, with the remedy where one is known. A refusal is a workload's mistake (it asked for what it need not, or the
//! wrong way) or a probe (someone tried what they may not): either is worth a record.
//!
//! Three kinds, by what refused:
//! - Tundra's admission policies, each check by its index (the binding audits as well as denies, so the event carries
//!   `validation.policy.admission.k8s.io/validation_failure`): what was refused and, where known, another way;
//! - Pod Security admission (`pod-security.kubernetes.io/enforce-policy`, `…/audit-violations`): the fields to set;
//! - authorization (`authorization.k8s.io/decision: forbid`): who tried what, with no remedy proposed, since whether
//!   they should may is a person's decision.
//!
//! Only names and reasons are kept, never a request's body: a refused object may carry what should never be recorded.

use serde::Serialize;
use serde_json::Value;

/// A refused request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refusal {
    /// When the API server received it (RFC 3339).
    pub at: String,
    /// Who asked, and their groups.
    pub user: String,
    pub groups: Vec<String>,
    pub verb: String,
    pub resource: String,
    pub namespace: String,
    pub name: String,
    /// The object's owner (`Job/pi`), for one a controller made: the workload, not the pod. Read from the request's
    /// body, so known only for a kind whose bodies the audit policy keeps; a pod's are not (policies/audit-policy.yaml),
    /// and for a pod the user who asked (a controller's service account) is what names the workload's kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Whether the one who asked is one of the cluster's own components (a node's kubelet, the controller manager, a
    /// kube-system service account): its refusals are mostly the cluster at work (a kubelet refused a pod it no longer
    /// runs), but a component refused what it never asks for is the first sign of one taken over.
    pub by_component: bool,
    pub why: Why,
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Why {
    /// One of Tundra's admission policies, by one of its checks.
    Policy {
        policy: String,
        check: usize,
        /// What the check refuses, in a few words, where the check is known.
        refused: Option<&'static str>,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        proposal: Option<Proposal>,
    },
    /// Pod Security admission: the level enforced and each violation, as it names the field to set.
    PodSecurity {
        level: String,
        violations: Vec<String>,
    },
    /// Authorization: no role allows it.
    Forbidden { reason: String },
}

/// Another way to what was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Proposal {
    pub by: Who,
    pub what: &'static str,
}

/// Who can take the other way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// The workload's own, by changing what it asks for.
    Workload,
    /// The node agent in the cluster, by a signed change naming the extra for the workload's service account.
    Cluster,
    /// No one yet: what was asked is refused to every pod, and only the maintainer's decision can open a way.
    Decision,
}

/// One check of one of Tundra's admission policies: its index in the policy (the order in policies/, which a test
/// holds), the start of its message, what it refuses, and the other way where there is one.
pub struct PolicyCheck {
    pub policy: &'static str,
    pub check: usize,
    pub message: &'static str,
    pub refused: &'static str,
    pub proposal: Option<Proposal>,
}

const fn check(
    policy: &'static str,
    check: usize,
    message: &'static str,
    refused: &'static str,
    proposal: Option<Proposal>,
) -> PolicyCheck {
    PolicyCheck {
        policy,
        check,
        message,
        refused,
        proposal,
    }
}

const fn by(by: Who, what: &'static str) -> Option<Proposal> {
    Some(Proposal { by, what })
}

const EXTRAS: &str = "tundra-named-extras";

/// Every check of Tundra's admission policies.
pub static POLICY_CHECKS: &[PolicyCheck] = &[
    check(
        EXTRAS,
        0,
        "privileged containers are refused",
        "a privileged container",
        by(
            Who::Decision,
            "name the capabilities it needs instead; full privilege is open to no pod, and a node-level daemon belongs in the node's image",
        ),
    ),
    check(
        EXTRAS,
        1,
        "the host's network, PID and IPC namespaces are refused",
        "the host's network, PID or IPC namespace",
        by(
            Who::Decision,
            "a node-level daemon belongs in the node's image; the host's namespaces are open to no pod",
        ),
    ),
    check(
        EXTRAS,
        2,
        "host ports are refused",
        "a host port",
        by(
            Who::Workload,
            "expose the port through a Service (NodePort or LoadBalancer)",
        ),
    ),
    check(
        EXTRAS,
        3,
        "capabilities past baseline are refused",
        "a capability not named for its service account",
        by(
            Who::Cluster,
            "name the capability for its namespace and service account in tundra-pod-security-extras, if it needs it",
        ),
    ),
    check(
        EXTRAS,
        4,
        "host paths are refused",
        "a host path not named for its service account",
        by(
            Who::Cluster,
            "name the path for its namespace and service account in tundra-pod-security-extras, if it needs it",
        ),
    ),
    check(
        EXTRAS,
        5,
        "a proc mount other than Default is refused",
        "a proc mount other than Default",
        by(Who::Workload, "leave procMount unset"),
    ),
    check(
        EXTRAS,
        6,
        "an Unconfined seccomp profile is refused",
        "an Unconfined seccomp profile",
        by(Who::Workload, "use RuntimeDefault, or a Localhost profile"),
    ),
    check(
        EXTRAS,
        7,
        "an Unconfined AppArmor profile is refused",
        "an Unconfined AppArmor profile",
        by(Who::Workload, "use RuntimeDefault, or a Localhost profile"),
    ),
    check(
        EXTRAS,
        8,
        "SELinux users, roles and types past the container types are refused",
        "an SELinux user, role or type past the container types",
        by(
            Who::Workload,
            "leave the SELinux user and role unset, and the type one of the container types",
        ),
    ),
    check(
        EXTRAS,
        9,
        "sysctls past the safe set are refused",
        "a sysctl past the safe set",
        by(
            Who::Decision,
            "a node's kernel settings belong in the node's image",
        ),
    ),
    check(
        EXTRAS,
        10,
        "Windows host processes are refused",
        "a Windows host process",
        None,
    ),
    check(
        "tundra-no-secrets-in-env",
        0,
        "tundra-no-secrets-in-env: a Secret through a container's environment is refused",
        "a Secret through a container's environment",
        by(
            Who::Workload,
            "mount the Secret as a file, and read it from there",
        ),
    ),
    check(
        "tundra-system-namespaces-empty",
        0,
        "",
        "an object in a namespace that must be empty",
        by(Who::Workload, "put it in a namespace of its own"),
    ),
    check(
        "tundra-system-namespace-components",
        0,
        "tundra-system-namespace-components: only the cluster's own components go into kube-system",
        "a workload in kube-system, put there by other than the cluster's own components",
        by(Who::Workload, "put it in a namespace of its own"),
    ),
];

/// The refusal an audit event records, if it records one: an event at ResponseComplete whose request was refused by
/// one of Tundra's policies, by Pod Security admission, or by authorization. Anything else (an allowed request, an
/// event at another stage, a line that is not an event) is none.
pub fn refusal(event: &Value) -> Option<Refusal> {
    if event["kind"] != "Event" || event["stage"] != "ResponseComplete" {
        return None;
    }
    let annotations = &event["annotations"];
    let annotation = |key: &str| annotations[key].as_str();
    let code = event["responseStatus"]["code"].as_i64().unwrap_or(0);
    let why = if let Some(failures) =
        annotation("validation.policy.admission.k8s.io/validation_failure").filter(|_| code >= 400)
    {
        let failures: Vec<Value> = serde_json::from_str(failures).ok()?;
        let first = failures.first()?;
        let policy = first["policy"].as_str()?.to_string();
        let index = first["expressionIndex"].as_u64()? as usize;
        let known = POLICY_CHECKS
            .iter()
            .find(|c| c.policy == policy && c.check == index);
        Why::Policy {
            policy,
            check: index,
            refused: known.map(|c| c.refused),
            message: first["message"].as_str().unwrap_or("").to_string(),
            proposal: known.and_then(|c| c.proposal),
        }
    } else if let (Some(level), true) = (
        annotation("pod-security.kubernetes.io/enforce-policy"),
        code == 403
            && event["responseStatus"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("violates PodSecurity")),
    ) {
        Why::PodSecurity {
            level: level.to_string(),
            violations: violations(event["responseStatus"]["message"].as_str().unwrap_or("")),
        }
    } else if annotation("authorization.k8s.io/decision") == Some("forbid") {
        Why::Forbidden {
            reason: annotation("authorization.k8s.io/reason")
                .unwrap_or("")
                .to_string(),
        }
    } else {
        return None;
    };
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    let user = text(&event["user"]["username"]);
    let owner = event["requestObject"]["metadata"]["ownerReferences"]
        .as_array()
        .and_then(|o| o.first())
        .map(|o| format!("{}/{}", text(&o["kind"]), text(&o["name"])));
    Some(Refusal {
        at: text(&event["requestReceivedTimestamp"]),
        by_component: component(&user),
        groups: event["user"]["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|g| g.as_str().map(str::to_string))
            .collect(),
        user,
        verb: text(&event["verb"]),
        resource: text(&event["objectRef"]["resource"]),
        namespace: text(&event["objectRef"]["namespace"]),
        name: text(&event["objectRef"]["name"]),
        owner,
        why,
    })
}

/// Each refusal in an audit log, one JSON event a line: lines that are not events, and events that record no refusal,
/// are passed over.
pub fn refusals(log: &str) -> Vec<Refusal> {
    log.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|event| refusal(&event))
        .collect()
}

/// Whether a user is one of the cluster's own components.
fn component(user: &str) -> bool {
    user.starts_with("system:node:")
        || user.starts_with("system:kube-")
        || user.starts_with("system:serviceaccount:kube-system:")
        || user == "system:apiserver"
}

/// The violations Pod Security names in its message (`violates PodSecurity "restricted:latest": a (…), b (…)`), each
/// with the field it says to set.
fn violations(message: &str) -> Vec<String> {
    let Some((_, list)) = message.split_once("\": ") else {
        return Vec::new();
    };
    // Split at the commas between violations, not those inside a violation's parentheses.
    let (mut out, mut depth, mut start) = (Vec::new(), 0usize, 0usize);
    for (i, c) in list.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(list[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(list[start..].trim().to_string());
    out.retain(|v| !v.is_empty());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(annotations: Value, code: i64, message: &str, user: &str) -> Value {
        serde_json::json!({
            "kind": "Event", "stage": "ResponseComplete", "verb": "create",
            "requestReceivedTimestamp": "2026-12-13T05:00:00.000000Z",
            "user": {"username": user, "groups": ["system:authenticated"]},
            "objectRef": {"resource": "pods", "namespace": "app", "name": "web-1"},
            "responseStatus": {"code": code, "message": message},
            "requestObject": {"metadata": {"ownerReferences": [{"kind": "Job", "name": "pi"}]},
                              "spec": {"containers": [{"name": "c", "env": [{"name": "PASSWORD", "value": "hunter2"}]}]}},
            "annotations": annotations,
        })
    }

    fn failure(policy: &str, index: usize, message: &str) -> Value {
        serde_json::json!({
            "validation.policy.admission.k8s.io/validation_failure":
                serde_json::to_string(&serde_json::json!([{
                    "message": message, "policy": policy, "binding": policy,
                    "expressionIndex": index, "validationActions": ["Deny", "Audit"]
                }])).unwrap(),
            "authorization.k8s.io/decision": "allow",
        })
    }

    #[test]
    fn a_policy_s_refusal_names_the_check_what_it_refuses_and_the_other_way() {
        let r = refusal(&event(
            failure(
                "tundra-no-secrets-in-env",
                0,
                "a Secret through a container's environment is refused",
            ),
            422,
            "forbidden",
            "system:serviceaccount:kube-system:job-controller",
        ))
        .unwrap();
        assert_eq!(
            r.owner.as_deref(),
            Some("Job/pi"),
            "the workload, not the pod"
        );
        assert!(r.by_component, "the Job's controller made the pod");
        let Why::Policy {
            check,
            refused,
            proposal,
            ..
        } = &r.why
        else {
            panic!("{:?}", r.why)
        };
        assert_eq!(*check, 0);
        assert_eq!(*refused, Some("a Secret through a container's environment"));
        assert_eq!(proposal.unwrap().by, Who::Workload);
        let json = serde_json::to_string(&r).unwrap();
        assert!(
            !json.contains("hunter2") && !json.contains("PASSWORD"),
            "a request's body is never kept: {json}"
        );
    }

    #[test]
    fn pod_security_s_refusal_lists_each_violation_whole() {
        let message = "pods \"probe\" is forbidden: violates PodSecurity \"restricted:latest\": privileged (container \"c\" must not set securityContext.privileged=true), unrestricted capabilities (container \"c\" must set securityContext.capabilities.drop=[\"ALL\"]; container \"c\" must not include \"IPC_LOCK\" in securityContext.capabilities.add)";
        let annotations = serde_json::json!({
            "pod-security.kubernetes.io/enforce-policy": "restricted:latest",
            "authorization.k8s.io/decision": "allow",
        });
        let r = refusal(&event(annotations, 403, message, "kubernetes-admin")).unwrap();
        assert!(!r.by_component);
        let Why::PodSecurity { level, violations } = &r.why else {
            panic!("{:?}", r.why)
        };
        assert_eq!(level, "restricted:latest");
        assert_eq!(violations.len(), 2, "{violations:?}");
        assert!(violations[1].contains("must not include \"IPC_LOCK\""));
    }

    #[test]
    fn authorization_s_refusal_is_who_tried_what_and_an_allowed_request_is_none() {
        let forbid = serde_json::json!({"authorization.k8s.io/decision": "forbid", "authorization.k8s.io/reason": ""});
        let r = refusal(&event(forbid, 403, "forbidden", "system:node:w1")).unwrap();
        assert!(r.by_component);
        assert_eq!(
            r.why,
            Why::Forbidden {
                reason: String::new()
            }
        );
        let allowed = serde_json::json!({"authorization.k8s.io/decision": "allow"});
        assert_eq!(refusal(&event(allowed, 201, "", "kubernetes-admin")), None);
        let mut early = event(
            serde_json::json!({"authorization.k8s.io/decision": "forbid"}),
            403,
            "",
            "x",
        );
        early["stage"] = "RequestReceived".into();
        assert_eq!(
            refusal(&early),
            None,
            "one event a request: the one at its end"
        );
        assert!(refusals("not json\n{}\n").is_empty());
    }

    /// The checks as written in policies/, in order: each policy's validations, by the start of its message. The map
    /// above is held to them, so a check added, removed or moved there fails here, not in a report.
    #[test]
    fn the_map_of_checks_is_the_policies_as_written() {
        use serde::Deserialize as _;
        let written = [
            include_str!("../../policies/pod-security-extras.yaml"),
            include_str!("../../policies/system-namespaces.yaml"),
        ];
        let mut policies: Vec<(String, Vec<String>)> = Vec::new();
        for text in written {
            for document in serde_yaml::Deserializer::from_str(text) {
                let doc = serde_yaml::Value::deserialize(document).unwrap();
                if doc["kind"].as_str() != Some("ValidatingAdmissionPolicy") {
                    continue;
                }
                let messages = doc["spec"]["validations"]
                    .as_sequence()
                    .unwrap()
                    .iter()
                    .map(|v| {
                        let m = v["message"]
                            .as_str()
                            .or(v["messageExpression"].as_str())
                            .unwrap_or("");
                        // A messageExpression is CEL: a quoted string, its apostrophes escaped (`cluster\'s`).
                        m.trim().trim_start_matches('\'').replace("\\'", "'")
                    })
                    .collect();
                policies.push((
                    doc["metadata"]["name"].as_str().unwrap().to_string(),
                    messages,
                ));
            }
        }
        for (policy, messages) in &policies {
            let ours: Vec<&PolicyCheck> = POLICY_CHECKS
                .iter()
                .filter(|c| c.policy == policy)
                .collect();
            assert_eq!(ours.len(), messages.len(), "{policy}: {messages:?}");
            for c in ours {
                assert!(
                    messages[c.check].starts_with(c.message),
                    "{policy} check {}: written {:?}, mapped {:?}",
                    c.check,
                    messages[c.check],
                    c.message
                );
            }
        }
        for c in POLICY_CHECKS {
            assert!(
                policies.iter().any(|(p, _)| p == c.policy),
                "{} is in no policy file",
                c.policy
            );
        }
    }
}
