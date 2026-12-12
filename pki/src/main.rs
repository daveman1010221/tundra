//! `u7s-pki`: a nix-usernetes cluster's PKI, made and kept inside its control plane (or single node), where its CAs are.
//!
//!   u7s-pki init --role single|control-plane --node <name> --ip <address>   CAs, certificates and kubeconfigs
//!   u7s-pki node --node <name> --ip <address>                               a worker's certificates, in pki/nodes/<name>/
//!   u7s-pki super-admin --server <url> --out <file>                         a one-hour system:masters kubeconfig
//!   u7s-pki kubeconfig --server <url>                                       the administrator's, self-contained
//!   u7s-pki renew [--force] [--rotate-now] [--restart] [--scope own|nodes]  CAs rotated, what is past half its life
//!                                                                           issued again
//!
//! What exists is kept: run again, each command makes only what is missing (`--reissue` makes certificates anew).

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use time::OffsetDateTime;
use u7s_pki::{
    ADMIN_GROUP, CLUSTER, LEAF_DAYS, Pki, Step, control_plane, kubeconfig, kubeconfig_embedded,
    node, services_for, write,
};

/// The node's services in the order they are restarted: what serves before what calls it.
const SERVICE_ORDER: [&str; 7] = [
    "etcd",
    "kube-apiserver",
    "kube-controller-manager",
    "kube-scheduler",
    "kubelet",
    "kube-proxy",
    "kube-nftpolicy",
];

/// `kubectl` as the administrator, on the node; its output.
fn kubectl(dir: &std::path::Path, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("kubectl")
        .arg("--kubeconfig")
        .arg(dir.join("admin.conf"))
        .args(args)
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "kubectl {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The cluster's own workloads (kube-system's), started again and waited for: they read the cluster's CA bundle anew,
/// which the new CA has been in for a day, before it signs. CoreDNS reads it once (its client-go is older than 1.36's
/// reloading); the components reload theirs, and Polar's agents restart hourly.
fn restart_cluster_workloads(dir: &std::path::Path) -> Result<()> {
    let names = kubectl(
        dir,
        &[
            "-n",
            "kube-system",
            "get",
            "deployments,daemonsets",
            "-o",
            "name",
        ],
    )?;
    let names: Vec<&str> = names.lines().filter(|l| !l.is_empty()).collect();
    for name in &names {
        kubectl(dir, &["-n", "kube-system", "rollout", "restart", name])?;
    }
    for name in &names {
        kubectl(
            dir,
            &[
                "-n",
                "kube-system",
                "rollout",
                "status",
                name,
                "--timeout=300s",
            ],
        )?;
        println!("restarted {name}");
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Role {
    /// The single node (u7s): the control plane, and a kubelet.
    Single,
    /// A cluster's control plane: no kubelet.
    ControlPlane,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Scope {
    Own,
    Nodes,
}

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// The Kubernetes configuration directory; the PKI is its pki/.
    #[arg(long, default_value = "/etc/kubernetes", global = true)]
    dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// The CAs, this node's certificates and its components' kubeconfigs.
    Init {
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long)]
        node: String,
        #[arg(long)]
        ip: String,
        /// Make the certificates anew, whether or not they exist (the CAs are kept).
        #[arg(long)]
        reissue: bool,
    },
    /// A worker's certificates (its kubelet's, as client and server, kube-proxy's and kube-nftpolicy's), in
    /// pki/nodes/<node>/, for the control plane to carry to it.
    Node {
        #[arg(long)]
        node: String,
        #[arg(long)]
        ip: String,
        #[arg(long)]
        reissue: bool,
    },
    /// A kubeconfig in system:masters for one hour, written to --out (not beside the PKI): for binding the
    /// administrators' group to cluster-admin, the one act that needs it.
    SuperAdmin {
        #[arg(long)]
        server: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 1)]
        hours: i64,
    },
    /// The administrator's kubeconfig, with its certificate in it, to stdout: for use away from the node.
    Kubeconfig {
        #[arg(long)]
        server: String,
    },
    /// Every recorded certificate that is missing, lapsed or past half its life, issued again with a new key; each is
    /// printed as `renewed <file>`, for a worker's to be carried to it.
    Renew {
        /// Every recorded certificate, whatever its age.
        #[arg(long)]
        force: bool,
        /// Restart the services on this node that hold a renewed certificate (through vigil).
        #[arg(long)]
        restart: bool,
        /// Whose certificates: this node's own (the node's renewal service), or the workers' in pki/nodes/
        /// (cluster.sh, which carries them). The CAs are rotated with the node's own.
        #[arg(long, value_enum, default_value = "own")]
        scope: Scope,
        /// Take each CA's next rotation step now, whatever its age (trust, then sign, then drop: three runs).
        #[arg(long)]
        rotate_now: bool,
    },
}

fn main() -> Result<()> {
    let args = Args::parse();
    let pki = Pki::new(args.dir.join("pki"));
    let now = OffsetDateTime::now_utc();
    match args.command {
        Command::Renew {
            force,
            restart,
            scope,
            rotate_now,
        } => {
            let _held = pki.lock()?;
            let workers = |file: &str| file.starts_with("nodes/");
            let own = |file: &str| (scope == Scope::Nodes) == workers(file);
            let mut steps = Vec::new();
            if scope == Scope::Own {
                let pending = pki.pending(now, rotate_now)?;
                if restart && pending.contains(&(CLUSTER, Step::Sign)) {
                    restart_cluster_workloads(&args.dir)?;
                }
                steps = pki.rotate(now, rotate_now)?;
                for (ca, step) in &steps {
                    println!("rotated {}: {step:?}", ca.file);
                }
            }
            let renewed = pki.renew_where(now, LEAF_DAYS, force, own)?;
            // A CA's step changes what every service on the node trusts or holds: all of them restart. Otherwise,
            // those that hold a renewed certificate.
            let held: Vec<String> = if steps.is_empty() {
                renewed.iter().map(|l| l.file.clone()).collect()
            } else {
                pki.issued()?
                    .into_iter()
                    .map(|l| l.file)
                    .filter(|f| own(f))
                    .collect()
            };
            for leaf in &renewed {
                println!("renewed {}", leaf.file);
            }
            let services: Vec<&str> = SERVICE_ORDER
                .into_iter()
                .filter(|s| held.iter().any(|f| services_for(f).contains(s)))
                .collect();
            if restart && !services.is_empty() {
                let status = std::process::Command::new("vigil")
                    .args(["services", "restart"])
                    .args(&services)
                    .status()?;
                anyhow::ensure!(
                    status.success(),
                    "vigil could not restart {}",
                    services.join(", ")
                );
                println!("restarted {}", services.join(", "));
            }
        }
        Command::Init {
            role,
            node: name,
            ip,
            reissue,
        } => {
            let _held = pki.lock()?;
            pki.ensure_cas(now)?;
            pki.ensure_service_account_key()?;
            let mut leaves = control_plane(&name, &ip);
            if role == Role::Single {
                leaves.extend(node(&name, &ip, ""));
            }
            for leaf in &leaves {
                if pki.issue(leaf, now, LEAF_DAYS, reissue)? {
                    println!(
                        "issued {} ({}, from {})",
                        leaf.file, leaf.common_name, leaf.ca.common_name
                    );
                }
            }
            let server = format!("https://{name}:6443");
            // Each component's kubeconfig: (its file, its user, its certificate).
            let mut configs: Vec<(&str, String, &str)> = vec![
                ("admin", "kubernetes-admin".into(), "admin"),
                (
                    "controller-manager",
                    "system:kube-controller-manager".into(),
                    "controller-manager-client",
                ),
                (
                    "scheduler",
                    "system:kube-scheduler".into(),
                    "scheduler-client",
                ),
            ];
            if role == Role::Single {
                configs.push(("kubelet", format!("system:node:{name}"), "kubelet-client"));
                configs.push(("kube-proxy", "system:kube-proxy".into(), "kube-proxy"));
                configs.push((
                    "kube-nftpolicy",
                    "system:kube-nftpolicy".into(),
                    "kube-nftpolicy",
                ));
            }
            for (conf, user, cert) in configs {
                let text = kubeconfig(
                    &server,
                    &pki.path(CLUSTER.file, "crt"),
                    &pki.path(cert, "crt"),
                    &pki.path(cert, "key"),
                    &user,
                );
                write(&args.dir.join(format!("{conf}.conf")), &text, 0o600)?;
            }
            println!("the administrator is in {ADMIN_GROUP}; no certificate is in system:masters");
        }
        Command::Node {
            node: name,
            ip,
            reissue,
        } => {
            let _held = pki.lock()?;
            pki.ensure_cas(now)?;
            for leaf in node(&name, &ip, &format!("nodes/{name}/")) {
                if pki.issue(&leaf, now, LEAF_DAYS, reissue)? {
                    println!(
                        "issued {} ({}, from {})",
                        leaf.file, leaf.common_name, leaf.ca.common_name
                    );
                }
            }
        }
        Command::SuperAdmin { server, out, hours } => {
            let (cert, key) = pki.super_admin(now, hours)?;
            let ca = std::fs::read_to_string(pki.path(CLUSTER.file, "crt"))?;
            write(
                &out,
                &kubeconfig_embedded(&server, &ca, &cert, &key, "u7s-super-admin"),
                0o600,
            )?;
            println!(
                "a system:masters kubeconfig valid for {hours} h in {}",
                out.display()
            );
        }
        Command::Kubeconfig { server } => {
            let read = |file: &str, ext: &str| std::fs::read_to_string(pki.path(file, ext));
            print!(
                "{}",
                kubeconfig_embedded(
                    &server,
                    &read(CLUSTER.file, "crt")?,
                    &read("admin", "crt")?,
                    &read("admin", "key")?,
                    "kubernetes-admin"
                )
            );
        }
    }
    Ok(())
}
