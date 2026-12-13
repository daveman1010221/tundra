//! Checks a tundra node against DISA's Kubernetes STIG.
//!
//! Every check reads the node's state natively, never by running a command: a component's flags from its process's
//! command line, the kubelet's configuration from the file its `--config` names (through `/proc/<pid>/root`), and later
//! Kubernetes objects and probes. A check judges the *effective* value: a flag left out means the component's default,
//! so `--anonymous-auth` absent is anonymous access on, though a `grep` for it finds nothing.
//!
//! The same checks run against an image being built and against a running node: [`Snapshot`] is what they read, and
//! [`host::snapshot`] is how one is taken from a running node.

pub mod certificate;
pub mod cluster;
pub mod decision;
pub mod duration;
pub mod flags;
pub mod gobuild;
pub mod host;
pub mod inventory;
pub mod kubernetes;
pub mod redact;
pub mod refusals;
pub mod report;
pub mod rule;
pub mod snapshot;
pub mod vulns;

pub use certificate::Certificate;
pub use rule::{Fault, Finding, Judgement, Remedy, Rule, Severity, Status, Subject};
pub use snapshot::{
    AuditPolicy, AuditRule, Encryption, FileRole, Listener, NodeFile, PkiFile, PodSecurityDefaults,
    Process, RegisteredPort, Snapshot,
};
