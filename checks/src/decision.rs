//! Tundra's decisions to diverge from a rule's letter, as data: a finding of divergence names one by its id, so the
//! report, the checklist and an authorization package read the reason from here, never from a check's prose.

use serde::Serialize;

/// Who settled a decision, and when; or that it is proposed and awaits review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Settled {
    /// Decided by the maintainer, on the date given (ISO 8601).
    Decided { on: &'static str },
    /// Proposed, in force, and awaiting the maintainer's review.
    ForReview { since: &'static str },
}

/// A decision to diverge from a rule's letter.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub id: &'static str,
    /// The rules it diverges from.
    pub rules: &'static [&'static str],
    /// What is done instead, and why that serves the rule's intent.
    pub reason: &'static str,
    pub settled: Settled,
}

pub static DECISIONS: &[Decision] = &[
    Decision {
        id: "kubelet-authorization-own-ca",
        rules: &["V-242392"],
        reason: "The kubelet authorizes with AlwaysAllow and no webhook. Anonymous access is off, and it accepts only \
                 client certificates from a CA of its own, which issues exactly one certificate: the API server's. Who \
                 may reach a kubelet is decided by RBAC at the API server, and no one is granted nodes/proxy.",
        settled: Settled::Decided { on: "2026-12-11" },
    },
    Decision {
        id: "audit-secrets-at-metadata",
        rules: &["V-242403"],
        reason: "Every request is recorded with who, when, from where, which verb on which object and the result \
                 (Metadata); its bodies only for the kinds reasoned to carry no secret (BODIES_KEPT), never for \
                 Secrets, tokens or token reviews, and not for ConfigMaps, workloads, Events, custom resources or \
                 any kind not reasoned about. The maintainer: a record never carries a secret in clear text, nor \
                 anything that might contain one that has not been reasoned about; if a secret is ever useful to an \
                 audit, it is carried sealed, never in the clear.",
        settled: Settled::Decided { on: "2026-12-13" },
    },
    Decision {
        id: "etcd-owns-its-keys",
        rules: &["V-242451"],
        reason: "The STIG contradicts itself here: V-242445 asks for etcd's files to be etcd's, and V-242451 for every \
                 file of the PKI to be root's, which can hold together only where etcd runs as root, as kubeadm runs \
                 it. etcd runs as its own user, so it must read its own keys, as server and as peer: those two are \
                 etcd's, mode 600, and every other file of the PKI is root's.",
        settled: Settled::Decided { on: "2026-12-12" },
    },
    Decision {
        id: "ppsm-cal-not-applicable",
        rules: &["V-242410", "V-242411", "V-242412", "V-242413"],
        reason: "Each component's ports, protocols and services are documented in the register the image carries \
                 (/etc/tundra/ports.json, made from the one table every component's settings are built from), and each \
                 component listens on exactly what it names. They are not held to DoD's PPSM Category Assurance List: \
                 the system is SEI's own, under NIST SP 800-171, whose least-functionality requirements (3.4.6, 3.4.7) \
                 the register and its checks meet; DoD's registration does not apply to it.",
        settled: Settled::Decided { on: "2026-12-13" },
    },
    Decision {
        id: "kernel-tunables-the-hosts",
        rules: &["V-242434"],
        reason: "The kubelet's kernel protection is off only where the kernel holds other values than the kubelet's \
                 (vm.overcommit_memory, vm.panic_on_oom, kernel.panic, kernel.panic_on_oops, the root key quotas): a \
                 development host's own kernel, which a rootless node cannot set, and with protection on the kubelet \
                 would not start. It is judged from the values the kernel holds, never a declared marker: on Polar's \
                 base image, which sets the kubelet's values, protection off is not met.",
        settled: Settled::Decided { on: "2026-12-14" },
    },
];

/// The decision with `id`.
pub fn decision(id: &str) -> Option<&'static Decision> {
    DECISIONS.iter().find(|d| d.id == id)
}
