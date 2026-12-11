//! A STIG rule, as DISA identifies it, and a check's finding against it.

use serde::Serialize;

/// DISA's severity categories: CAT I is the most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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
}

/// A check's finding: the rule, what it found, and the evidence for it, in words a reviewer can follow back to state.
#[derive(Debug, Serialize)]
pub struct Finding {
    #[serde(flatten)]
    pub rule: &'static Rule,
    pub status: Status,
    pub evidence: String,
}
