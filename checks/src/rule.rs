//! A STIG rule, as DISA identifies it, and a check's finding against it: in words for a reviewer, and in faults typed
//! for the node agent, which reports them and proposes their remedy.

use serde::{Deserialize, Serialize};

/// DISA's severity categories: CAT I is the most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    #[serde(rename = "CAT I")]
    CatI,
    #[serde(rename = "CAT II")]
    CatII,
    #[serde(rename = "CAT III")]
    CatIII,
}

/// One rule of a STIG: its vulnerability id (`V-…`), rule id (`SV-…_rule`), STIG id, severity, title and the CCIs it
/// serves, which map it to NIST SP 800-53 and so to 800-171.
#[derive(Debug, Serialize)]
pub struct Rule {
    pub vuln: &'static str,
    pub rule: &'static str,
    pub stig_id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub ccis: &'static [&'static str],
}

/// What a check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The rule is met.
    Met,
    /// The rule is not met.
    NotMet,
    /// The rule does not apply to this node, as the evidence says (a control plane runs no kubelet, for one).
    NotApplicable,
    /// The rule's letter is not met, by a decision written down with its reason: the evidence gives the reason, and
    /// what the check verified the divergence rests on.
    Divergence,
    /// The rule asks for a person's judgement (the STIG's own check is a manual review): the finding names what to
    /// look at, and fails nothing.
    Review,
}

/// A check's finding: the rule, what it found, and the evidence for it, in words a reviewer can follow back to state;
/// what is at fault, typed; and for a divergence, the decision it rests on.
#[derive(Debug, Serialize)]
pub struct Finding {
    #[serde(flatten)]
    pub rule: &'static Rule,
    pub status: Status,
    pub evidence: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub faults: Vec<Fault>,
    /// The decision a divergence rests on, by its id in [`crate::decision::DECISIONS`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided: Option<&'static str>,
}

/// What a check judged: the status, its evidence in words, and what is at fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    pub status: Status,
    pub evidence: String,
    pub faults: Vec<Fault>,
    pub decided: Option<&'static str>,
}

/// The rule is met.
pub fn met(evidence: String) -> Judgement {
    judgement(Status::Met, evidence, Vec::new(), None)
}

/// The rule does not apply here, as `evidence` says.
pub fn not_applicable(evidence: String) -> Judgement {
    judgement(Status::NotApplicable, evidence, Vec::new(), None)
}

/// The rule is not met, by what is `at_fault`: a check must say what, so the node agent can report it and propose a
/// remedy without reading the evidence's words.
pub fn not_met(evidence: String, at_fault: impl IntoIterator<Item = Subject>) -> Judgement {
    let faults = at_fault.into_iter().map(Fault::new).collect();
    judgement(Status::NotMet, evidence, faults, None)
}

/// The rule asks a person to judge what is `to_look_at`, named as faults are, so the agent can report them; with
/// nothing to look at, the rule is met.
pub fn for_review(evidence: String, to_look_at: impl IntoIterator<Item = Subject>) -> Judgement {
    let faults: Vec<Fault> = to_look_at.into_iter().map(Fault::new).collect();
    let status = if faults.is_empty() {
        Status::Met
    } else {
        Status::Review
    };
    judgement(status, evidence, faults, None)
}

/// The rule's letter is not met, by the decision `id` (in [`crate::decision::DECISIONS`]).
pub fn diverges(evidence: String, id: &'static str) -> Judgement {
    judgement(Status::Divergence, evidence, Vec::new(), Some(id))
}

fn judgement(
    status: Status,
    evidence: String,
    faults: Vec<Fault>,
    decided: Option<&'static str>,
) -> Judgement {
    Judgement {
        status,
        evidence,
        faults,
        decided,
    }
}

/// Something at fault, and who can remedy it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fault {
    #[serde(flatten)]
    pub subject: Subject,
    pub remedy: Remedy,
}

impl Fault {
    /// A fault in `subject`, with the remedy its kind allows: decided here, once, never by a check.
    pub fn new(subject: Subject) -> Self {
        let remedy = match &subject {
            Subject::FileMode { .. } | Subject::FileOwner { .. } | Subject::Certificate { .. } => {
                Remedy::Node
            }
            Subject::Flag { .. }
            | Subject::Setting { .. }
            | Subject::FileMissing { .. }
            | Subject::Program { .. }
            | Subject::Listener { .. }
            | Subject::Vulnerable { .. } => Remedy::Image,
            Subject::Object { .. } => Remedy::Cluster,
        };
        Fault { subject, remedy }
    }
}

/// What is at fault, as the node has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "subject", rename_all = "snake_case")]
pub enum Subject {
    /// A file looser than the rule allows. `wanted` is its mode tightened to the rule's, keeping every bit it already
    /// lacks: a remedy only ever tightens.
    FileMode {
        path: String,
        #[serde(serialize_with = "octal", deserialize_with = "from_octal")]
        found: u32,
        #[serde(serialize_with = "octal", deserialize_with = "from_octal")]
        wanted: u32,
    },
    /// A file owned by other than whom the rule asks (uid and gid as the node sees them).
    FileOwner {
        path: String,
        uid: u32,
        gid: u32,
        /// Whom the rule asks to own it.
        wanted: (u32, u32),
    },
    /// A file a component names that the node does not have.
    FileMissing { path: String },
    /// A component's command-line flag, as found (`None`: not given, its default).
    Flag {
        program: String,
        name: String,
        found: Option<String>,
    },
    /// A setting in a component's configuration file, at its dotted key, as found.
    Setting {
        program: String,
        file: String,
        key: String,
        found: Option<String>,
    },
    /// A certificate in the node's PKI, which tundra-pki issues again.
    Certificate { path: String },
    /// A program the node has or runs, as built into its image.
    Program { program: String, pid: Option<u32> },
    /// A component that links a package with a known vulnerability: only a new image, with the fixed version, remedies it.
    Vulnerable {
        program: String,
        package: String,
        version: String,
        advisory: String,
        fixed: Option<String>,
    },
    /// A port a component listens on that the register does not name, or one the register names that nothing listens
    /// on (`found` false). Only a new image changes what listens, and the register with it.
    Listener {
        program: String,
        protocol: String,
        address: String,
        port: u16,
        found: bool,
    },
    /// An object in the cluster.
    Object {
        kind: String,
        namespace: String,
        name: String,
    },
}

/// Who can remedy a fault. Nothing is remedied by the checks: the node agent proposes, and acts only on a signed change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Remedy {
    /// The node agent on the node, by a signed run-time change (a file's mode or owner, a certificate issued again), an
    /// open item until an image carries it.
    Node,
    /// The node agent in the cluster, by a signed change to a cluster object.
    Cluster,
    /// Only a new image: the node is read-only, and its components' flags and configuration are built into it.
    Image,
}

fn octal<S: serde::Serializer>(mode: &u32, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{mode:04o}"))
}

/// A mode as [`octal`] writes it, read back.
fn from_octal<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let text = String::deserialize(d)?;
    u32::from_str_radix(&text, 8).map_err(serde::de::Error::custom)
}
