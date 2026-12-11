//! `u7s-check`: a running nix-usernetes node, checked against DISA's Kubernetes STIG.
//!
//! Give it the host PID of any process in the node (`podman inspect -f '{{.State.Pid}}' u7s`); it reads the node's
//! state through `/proc` as the host user, runs nothing in the node, and changes nothing.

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
    #[arg(long)]
    pid: u32,
    /// How to write the findings.
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();
    let snapshot = u7s_check::host::snapshot(args.pid)?;
    let findings = u7s_check::kubernetes::run_all(&snapshot);
    match args.format {
        Format::Text => print!("{}", u7s_check::report::text(&findings)),
        Format::Json => println!("{}", u7s_check::report::json(&findings)?),
    }
    let unmet = findings
        .iter()
        .any(|f| f.status == u7s_check::Status::NotMet);
    Ok(if unmet {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
