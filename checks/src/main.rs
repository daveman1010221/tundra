//! `tundra-check`: a running tundra node, checked against DISA's Kubernetes STIG.
//!
//! Give it the host PID of any process in the node (`podman inspect -f '{{.State.Pid}}' u7s`); it reads the node's
//! state through `/proc` as the host user, runs nothing in the node, and changes nothing.
//!
//! Or give it the API server's audit log (`--audit-log`): it prints each request the cluster refused, one JSON line
//! each, typed (refusals.rs).

use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, ValueEnum};

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// The host PID of a process in the node to check.
    #[arg(long, required_unless_present = "audit_log")]
    pid: Option<u32>,
    /// Go's vulnerability database (its repository, or a directory of its OSV records), to judge the node's components
    /// against (TUNDRA-011); never fetched.
    #[arg(long)]
    vulnerabilities: Option<std::path::PathBuf>,
    /// Print the node's runtime inventory (each binary it runs, its version, its Go modules) as JSON, and nothing else.
    #[arg(long)]
    inventory: bool,
    /// An audit log of the API server's, read for the requests the cluster refused instead of checking a node.
    #[arg(long, conflicts_with_all = ["pid", "cluster"])]
    audit_log: Option<std::path::PathBuf>,
    /// How to write the findings.
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// The cluster's state, for the cluster's checks: a `kubectl get … -o json` List of pods, workloads, Services and
    /// admission policy bindings, read with a read-only identity (tundra-pki's tundra:check). Without it they are not
    /// applicable: tundra-check holds no credential and reads no API.
    #[arg(long)]
    cluster: Option<std::path::PathBuf>,
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();
    if let Some(path) = &args.audit_log {
        let log = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
        for refusal in tundra_check::refusals::refusals(&log) {
            println!("{}", serde_json::to_string(&refusal)?);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let Some(pid) = args.pid else {
        anyhow::bail!("--pid or --audit-log");
    };
    let mut snapshot = tundra_check::host::snapshot(pid)?;
    if let Some(path) = &args.cluster {
        let json = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
        snapshot.cluster = Some(tundra_check::cluster::parse(&json)?);
    }
    if let Some(dir) = &args.vulnerabilities {
        snapshot.advisories = Some(tundra_check::vulns::load(dir)?);
    }
    if args.inventory {
        println!(
            "{}",
            serde_json::to_string_pretty(&tundra_check::inventory::inventory(&snapshot))?
        );
        return Ok(ExitCode::SUCCESS);
    }
    let findings = tundra_check::kubernetes::run_all(&snapshot);
    match args.format {
        Format::Text => print!("{}", tundra_check::report::text(&findings)),
        Format::Json => println!("{}", tundra_check::report::json(&findings)?),
    }
    let unmet = findings
        .iter()
        .any(|f| f.status == tundra_check::Status::NotMet);
    Ok(if unmet {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
