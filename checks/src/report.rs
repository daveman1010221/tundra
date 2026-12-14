//! Findings written for people (a table) and for tools (JSON). The STIG checklist an assessor reads (CKLB) comes later,
//! from the same findings.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::rule::{Fault, Finding, Severity, Status};

/// A finding as it travels and is read back: the JSON [`json`] writes for each, owned, so a reader on the other side
/// of a socket (the node agent in the cluster) holds the same finding the checks made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub vuln: String,
    pub rule: String,
    pub stig_id: String,
    pub severity: Severity,
    pub title: String,
    pub ccis: Vec<String>,
    pub status: Status,
    pub evidence: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub faults: Vec<Fault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided: Option<String>,
}

impl From<&Finding> for Record {
    fn from(f: &Finding) -> Self {
        Record {
            vuln: f.rule.vuln.to_string(),
            rule: f.rule.rule.to_string(),
            stig_id: f.rule.stig_id.to_string(),
            severity: f.rule.severity,
            title: f.rule.title.to_string(),
            ccis: f.rule.ccis.iter().map(|c| c.to_string()).collect(),
            status: f.status,
            evidence: f.evidence.clone(),
            faults: f.faults.clone(),
            decided: f.decided.map(str::to_string),
        }
    }
}

/// The findings as JSON, one object per rule.
pub fn json(findings: &[Finding]) -> serde_json::Result<String> {
    serde_json::to_string_pretty(findings)
}

/// The findings as a table, with a count by status at the end.
pub fn text(findings: &[Finding]) -> String {
    let mut out = String::new();
    for f in findings {
        let status = match f.status {
            Status::Met => "met",
            Status::NotMet => "NOT MET",
            Status::NotApplicable => "n/a",
            Status::Divergence => "divergence",
            Status::Review => "review",
        };
        let _ = writeln!(
            out,
            "{:<9} {:<7} {:<10} {}",
            f.rule.vuln,
            severity(f),
            status,
            f.evidence
        );
    }
    let count = |s: Status| findings.iter().filter(|f| f.status == s).count();
    let _ = writeln!(
        out,
        "\n{} met, {} not met, {} divergence, {} not applicable, {} for review",
        count(Status::Met),
        count(Status::NotMet),
        count(Status::Divergence),
        count(Status::NotApplicable),
        count(Status::Review)
    );
    out
}

fn severity(f: &Finding) -> &'static str {
    match f.rule.severity {
        crate::rule::Severity::CatI => "CAT I",
        crate::rule::Severity::CatII => "CAT II",
        crate::rule::Severity::CatIII => "CAT III",
    }
}
