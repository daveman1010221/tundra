//! `tundra-pki`: a tundra cluster's PKI, made and kept inside its control plane (or single node), where its CAs are.
//!
//!   tundra-pki init --role single|control-plane --node <name> --ip <address>   CAs, certificates and kubeconfigs
//!   tundra-pki node --node <name> --ip <address>                               a worker's certificates, in pki/nodes/<name>/
//!   tundra-pki sign --node <name> --ip <address> --leaf <which> < request      a joining worker's request, signed
//!   tundra-pki super-admin --server <url> --out <file>                         a one-hour system:masters kubeconfig
//!   tundra-pki kubeconfig --server <url>                                       the administrator's, self-contained
//!   tundra-pki renew [--force] [--rotate-now] [--restart] [--scope own|nodes]  CAs rotated, what is past half its life
//!                                                                           issued again
//!
//! What exists is kept: run again, each command makes only what is missing (`--reissue` makes certificates anew).

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use time::OffsetDateTime;
use tundra_pki::{
    ADMIN_GROUP, CLUSTER, LEAF_DAYS, NodeLeaf, Pki, Step, control_plane, kubeconfig,
    kubeconfig_embedded, node, node_leaf, services_for, write,
};

/// The API server waited for until it is ready, two minutes at most: vigil answers a restart once the process has
/// started, and at a node's start the API server is still starting when this runs.
fn apiserver_ready(dir: &std::path::Path) -> Result<()> {
    for _ in 0..60 {
        if kubectl(dir, &["get", "--raw", "/readyz"]).is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    anyhow::bail!("kube-apiserver was not ready within two minutes")
}

/// Secrets at rest, the configuration's part: made if it is not there, and a new key put first once the one that
/// encrypts is a week old (or `now_regardless`). Whether it changed, so that the API server restarts to read it.
fn encryption_keys(pki: &Pki, now: OffsetDateTime, now_regardless: bool) -> Result<bool> {
    let mut changed = false;
    if pki.ensure_encryption(now)? {
        println!("encryption: a key made");
        changed = true;
    }
    if pki.encryption_due(now, now_regardless)? {
        pki.add_encryption_key(now)?;
        println!("encryption: a new key encrypts");
        changed = true;
    }
    Ok(changed)
}

/// Secrets at rest, the rewrite's part, once the API server reads the first key: every Secret rewritten under it,
/// recorded, and the old key dropped from the file. Dropping it needs no restart: nothing is stored under it any more,
/// and the API server forgets it at its next. A rewrite that fails is tried again at the next run, both keys kept
/// meanwhile, so every Secret stays readable.
fn rewrite_secrets(pki: &Pki, dir: &std::path::Path) -> Result<()> {
    if !pki.rewrite_pending()? {
        return Ok(());
    }
    apiserver_ready(dir)?;
    let secrets = kubectl(dir, &["get", "secrets", "--all-namespaces", "-o", "json"])?;
    let mut replace = std::process::Command::new("kubectl")
        .arg("--kubeconfig")
        .arg(dir.join("admin.conf"))
        .args(["replace", "-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    std::io::Write::write_all(replace.stdin.as_mut().unwrap(), secrets.as_bytes())?;
    drop(replace.stdin.take());
    anyhow::ensure!(
        replace.wait()?.success(),
        "the Secrets could not all be rewritten; tried again next run"
    );
    pki.mark_rewritten()?;
    println!("encryption: every Secret rewritten under the new key");
    if pki.encryption_keys()?.len() > 1 {
        pki.drop_old_encryption_keys()?;
        println!("encryption: the old key dropped");
    }
    Ok(())
}

/// `services` restarted through vigil, the servers first: etcd and the API server, and then, once the API server is
/// ready, its clients, which so connect at their first try. Restarted together, the clients would meet an API server
/// still starting and back off, catching up a minute late.
fn restart_services(dir: &std::path::Path, services: &[&str]) -> Result<()> {
    let (servers, clients): (Vec<&str>, Vec<&str>) = services
        .iter()
        .partition(|s| matches!(**s, "etcd" | "kube-apiserver"));
    for group in [&servers, &clients] {
        if group.is_empty() {
            continue;
        }
        let status = std::process::Command::new("vigil")
            .args(["services", "restart"])
            .args(group.iter())
            .status()?;
        anyhow::ensure!(
            status.success(),
            "vigil could not restart {}",
            group.join(", ")
        );
        if group.contains(&"kube-apiserver") {
            apiserver_ready(dir)?;
        }
    }
    println!("restarted {}", services.join(", "));
    Ok(())
}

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
    kubectl_as(dir, "admin.conf", args)
}

/// `kubectl` with the kubeconfig `conf` in `dir`; its output.
fn kubectl_as(dir: &std::path::Path, conf: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("kubectl")
        .arg("--kubeconfig")
        .arg(dir.join(conf))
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

/// The cluster's own bootstrap's kubeconfig: kube-system's workloads are changed by it alone (the
/// tundra-system-namespace-components policy).
const BOOTSTRAP: &str = "cluster-bootstrap.conf";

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
        kubectl_as(
            dir,
            BOOTSTRAP,
            &["-n", "kube-system", "rollout", "restart", name],
        )?;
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

/// A worker's certificate, as `sign` is asked for it.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Which {
    KubeletClient,
    KubeletServing,
    KubeProxy,
    KubeNftpolicy,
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
    /// A joining worker's certificate request, read from standard input, signed as its certificate `leaf` for the worker
    /// `node` at `ip` (its subject, use and names this PKI's, never the request's), to standard output. The worker's
    /// node made the key and keeps it (Polar's docs/plans/node-base/joining.md).
    Sign {
        #[arg(long)]
        node: String,
        #[arg(long)]
        ip: String,
        #[arg(long, value_enum)]
        leaf: Which,
    },
    /// A person's certificate request, read from standard input, signed as an administrator's certificate in their own
    /// name (`person:<name>`), to standard output. They made the key and keep it; whether they may administer the cluster
    /// is decided before this is run.
    SignAdministrator {
        #[arg(long)]
        name: String,
        /// When the certificate ends, in seconds since 1970, at most twelve hours off.
        #[arg(long)]
        until: i64,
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
    /// Each key a user other than root reads given to it, where it is not already: etcd's own, written before etcd
    /// ran as its own user. Each is printed as `owned <file>`. Run at every start, before etcd.
    Own,
}

fn main() -> Result<()> {
    let args = Args::parse();
    // The users that read a key of their own (etcd), as the node names them.
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let pki = Pki::new(args.dir.join("pki")).with_passwd(&passwd);
    let now = OffsetDateTime::now_utc();
    match args.command {
        Command::Own => {
            let _held = pki.lock()?;
            for file in pki.own()? {
                println!("owned {file}");
            }
        }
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
            // Secrets at rest, where the API server runs (its certificate is this node's own): the key changed with
            // the rest, so that the API server restarts once.
            let serves_api =
                scope == Scope::Own && pki.issued()?.iter().any(|l| l.file == "apiserver");
            let keys_changed = serves_api && encryption_keys(&pki, now, rotate_now)?;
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
                .filter(|s| {
                    held.iter().any(|f| services_for(f).contains(s))
                        || (*s == "kube-apiserver" && keys_changed)
                })
                .collect();
            if restart && !services.is_empty() {
                restart_services(&args.dir, &services)?;
            }
            if serves_api && restart {
                rewrite_secrets(&pki, &args.dir)?;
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
            pki.ensure_encryption(now)?;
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
                    "cluster-bootstrap",
                    "tundra:cluster-bootstrap".into(),
                    "cluster-bootstrap",
                ),
                ("tundra-check", "tundra:check".into(), "tundra-check"),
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
        Command::Sign { node, ip, leaf } => {
            let which = match leaf {
                Which::KubeletClient => NodeLeaf::KubeletClient,
                Which::KubeletServing => NodeLeaf::KubeletServing,
                Which::KubeProxy => NodeLeaf::KubeProxy,
                Which::KubeNftpolicy => NodeLeaf::KubeNftPolicy,
            };
            let mut request = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut request)?;
            let _held = pki.lock()?;
            let certificate = pki.sign_request(
                &node_leaf(&node, &ip, which),
                &request,
                now,
                time::Duration::days(LEAF_DAYS),
            )?;
            print!("{certificate}");
        }
        Command::SignAdministrator { name, until } => {
            let mut request = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut request)?;
            let _held = pki.lock()?;
            print!("{}", pki.sign_administrator(&name, &request, now, until)?);
        }
        Command::SuperAdmin { server, out, hours } => {
            let (cert, key) = pki.super_admin(now, hours)?;
            let ca = std::fs::read_to_string(pki.path(CLUSTER.file, "crt"))?;
            write(
                &out,
                &kubeconfig_embedded(&server, &ca, &cert, &key, "tundra-super-admin"),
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
