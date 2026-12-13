//! Findings written for people (a table) and for tools (JSON). The STIG checklist an assessor reads (CKLB) comes later,
//! from the same findings.

use std::fmt::Write as _;

use crate::rule::{Finding, Status};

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
