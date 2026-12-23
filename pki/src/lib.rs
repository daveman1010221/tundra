//! A tundra cluster's PKI: its certificate authorities, one per trust domain, each component's certificate, and
//! the kubeconfigs that use them.
//!
//! What is issued is a table ([`control_plane`], [`node`]), so that what a cluster holds can be held against one source.
//! Every key is ECDSA P-384. No certificate is in `system:masters`, which no RBAC can limit or revoke: the administrator
//! is in [`ADMIN_GROUP`], bound to `cluster-admin`, and the one act that needs `system:masters` (making that binding) is
//! done with a certificate [`Pki::super_admin`] issues for an hour, which is never written beside the PKI.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// The group the cluster's administrator is in, bound to `cluster-admin` by the cluster's bootstrap.
pub const ADMIN_GROUP: &str = "tundra:cluster-admins";

/// The group that may read the cluster's state for its checks (tundra-check), bound to `tundra:auditor` by the cluster's
/// bootstrap: pods, workloads, Services and admission policy bindings, never a Secret.
pub const AUDITOR_GROUP: &str = "tundra:auditors";

/// How long a CA's certificate lives: two years, its rotation begun once half of it has gone ([`Pki::rotate`]), the rule
/// component certificates renew by.
pub const CA_DAYS: i64 = 730;

/// How long each step of a CA's rotation waits on the one before: the new CA is trusted a day before it signs, and the
/// old one is trusted a day after the last certificate it signed was issued again. A day is long enough for every node
/// to be carried what changed (hourly) and every client that reads its CA once to start again (Polar's agents restart
/// hourly; the cluster's own workloads are restarted by the rotation).
pub const ROTATION_DWELL: Duration = Duration::days(1);

/// The API server's encryption configuration for Secrets at rest, beside the PKI (it holds keys: owner-only). JSON,
/// which the API server reads as it reads YAML.
pub const ENCRYPTION: &str = "encryption.yaml";

/// The name of the key every Secret was last rewritten under, beside it: a name, never a key.
pub const ENCRYPTION_REWRITTEN: &str = "encryption.rewritten";

/// How long an encryption key encrypts before a new one does: a week. Kubernetes's AES-GCM provider draws a random
/// nonce for every write, so a key must be rotated before it has encrypted too many.
pub const ENCRYPTION_KEY_DAYS: i64 = 7;

/// An AES-GCM key of the API server's: its name (`key-<unix seconds made>`) and the key, base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionKey {
    pub name: String,
    pub secret: String,
}

/// A step of a CA's rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A new CA made, and trusted beside the old in the bundle (`<ca>.crt`); the old one still signs.
    Trust,
    /// The new CA signs, and everything the CA covers is issued again by it.
    Sign,
    /// The old CA leaves the bundle.
    Drop,
}

/// How long a component's certificate lives: seven days, renewed once half of it has gone ([`Pki::renew`]). A short
/// life is the revocation Kubernetes's client certificates otherwise lack.
pub const LEAF_DAYS: i64 = 7;

/// The longest an administrator's certificate lives ([`Pki::sign_administrator`]): twelve hours, a day's work. Nothing
/// revokes one, so its end is what does.
pub const ADMINISTRATOR_HOURS: i64 = 12;

/// The record of what has been issued, beside the PKI: each certificate's specification as it was issued, which
/// [`Pki::renew`] issues again from.
pub const ISSUED: &str = "issued.json";
/// The record of every certificate signed for another's request (`sign_request`), a line of JSON each, appended before
/// the certificate is handed out: what was signed, for which key, and until when.
pub const SIGNED: &str = "signed.jsonl";

/// A certificate authority: its files under the PKI directory (`<file>.crt`, `<file>.key`) and its common name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Ca {
    pub file: &'static str,
    pub common_name: &'static str,
}

/// The cluster's CA: the API server's clients and its own serving certificate.
pub const CLUSTER: Ca = Ca {
    file: "ca",
    common_name: "kubernetes",
};
/// etcd's CA: etcd's peers, its server, and its one client, the API server.
pub const ETCD: Ca = Ca {
    file: "etcd/ca",
    common_name: "etcd-ca",
};
/// The front proxy's CA: the API server's client to the APIs it aggregates.
pub const FRONT_PROXY: Ca = Ca {
    file: "front-proxy-ca",
    common_name: "front-proxy-ca",
};
/// The kubelets' CA for their callers: it issues one certificate, the API server's, so the API server is the only
/// caller a kubelet can authenticate.
pub const KUBELET_CLIENT: Ca = Ca {
    file: "kubelet-client-ca",
    common_name: "kubelet-client-ca",
};
/// The kubelets' serving CA: it issues the certificate each kubelet serves with, which the API server verifies.
pub const KUBELET_SERVING: Ca = Ca {
    file: "kubelet-serving-ca",
    common_name: "kubelet-serving-ca",
};

/// Every CA, each issuing within its own domain only.
pub const CAS: [Ca; 5] = [CLUSTER, ETCD, FRONT_PROXY, KUBELET_CLIENT, KUBELET_SERVING];

/// What a certificate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Usage {
    Server,
    Client,
    ServerAndClient,
}

/// A component's certificate: its files under the PKI directory, its CA, its subject (common name, and the groups it is
/// in as organizations), what it is for, and the names it serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaf {
    pub file: String,
    #[serde(serialize_with = "ca_file", deserialize_with = "ca_named")]
    pub ca: Ca,
    pub common_name: String,
    pub groups: Vec<String>,
    pub usage: Usage,
    pub names: Vec<String>,
}

fn ca_file<S: serde::Serializer>(ca: &Ca, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(ca.file)
}

fn ca_named<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Ca, D::Error> {
    let file = String::deserialize(d)?;
    CAS.into_iter()
        .find(|ca| ca.file == file)
        .ok_or_else(|| serde::de::Error::custom(format!("no CA {file}")))
}

/// The services on the node that holds `file` which must be restarted to take a renewed certificate: none for a
/// worker's (pki/nodes/...), which the cluster carries to it and restarts there, and none for the administrator's,
/// which kubectl reads at each use.
pub fn services_for(file: &str) -> &'static [&'static str] {
    match file {
        "apiserver"
        | "apiserver-kubelet-client"
        | "apiserver-etcd-client"
        | "front-proxy-client" => &["kube-apiserver"],
        "etcd/server" | "etcd/peer" => &["etcd", "kube-apiserver"],
        "controller-manager-client" => &["kube-controller-manager"],
        "scheduler-client" => &["kube-scheduler"],
        "kubelet-client" | "kubelet-serving" => &["kubelet"],
        "kube-proxy" => &["kube-proxy"],
        "kube-nftpolicy" => &["kube-nftpolicy"],
        _ => &[],
    }
}

/// The service user that reads a leaf's key, where it is not root: etcd runs as a user of its own (DISA's Kubernetes
/// STIG, V-242445) and reads its own keys. Every other key is root's.
pub fn reader_of(file: &str) -> Option<&'static str> {
    match file {
        "etcd/server" | "etcd/peer" => Some("etcd"),
        _ => None,
    }
}

/// The uid and gid of the user `name`, from the text of `/etc/passwd`.
pub fn user_ids(passwd: &str, name: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        let _password = fields.next()?;
        Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
    })
}

fn leaf(
    file: &str,
    ca: Ca,
    common_name: &str,
    groups: &[&str],
    usage: Usage,
    names: &[String],
) -> Leaf {
    Leaf {
        file: file.to_string(),
        ca,
        common_name: common_name.to_string(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        usage,
        names: names.to_vec(),
    }
}

/// A control plane's certificates, for the node `name` at address `ip`.
pub fn control_plane(name: &str, ip: &str) -> Vec<Leaf> {
    let apiserver_names: Vec<String> = [
        "localhost",
        name,
        "kubernetes",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "127.0.0.1",
        "10.96.0.1",
        ip,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let etcd_names: Vec<String> = ["localhost", name, "127.0.0.1"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    vec![
        leaf(
            "apiserver",
            CLUSTER,
            "kube-apiserver",
            &[],
            Usage::Server,
            &apiserver_names,
        ),
        leaf(
            "apiserver-kubelet-client",
            KUBELET_CLIENT,
            "kube-apiserver-kubelet-client",
            &[],
            Usage::Client,
            &[],
        ),
        leaf(
            "apiserver-etcd-client",
            ETCD,
            "kube-apiserver-etcd-client",
            &[],
            Usage::Client,
            &[],
        ),
        leaf(
            "front-proxy-client",
            FRONT_PROXY,
            "front-proxy-client",
            &[],
            Usage::Client,
            &[],
        ),
        leaf(
            "etcd/server",
            ETCD,
            "etcd-server",
            &[],
            Usage::ServerAndClient,
            &etcd_names,
        ),
        leaf(
            "etcd/peer",
            ETCD,
            "etcd-peer",
            &[],
            Usage::ServerAndClient,
            &etcd_names,
        ),
        leaf(
            "admin",
            CLUSTER,
            "kubernetes-admin",
            &[ADMIN_GROUP],
            Usage::Client,
            &[],
        ),
        // What tundra-check's cluster checks are given is read with this, and nothing more (AUDITOR_GROUP).
        leaf(
            "tundra-check",
            CLUSTER,
            "tundra:check",
            &[AUDITOR_GROUP],
            Usage::Client,
            &[],
        ),
        // The cluster's own bootstrap (cluster-bootstrap), an administrator by group but a name of its own: the one
        // that may put the cluster's components into kube-system (the tundra-system-namespace-components policy).
        leaf(
            "cluster-bootstrap",
            CLUSTER,
            "tundra:cluster-bootstrap",
            &[ADMIN_GROUP],
            Usage::Client,
            &[],
        ),
        leaf(
            "controller-manager-client",
            CLUSTER,
            "system:kube-controller-manager",
            &[],
            Usage::Client,
            &[],
        ),
        leaf(
            "scheduler-client",
            CLUSTER,
            "system:kube-scheduler",
            &[],
            Usage::Client,
            &[],
        ),
    ]
}

/// A node's own certificates (the node `name` at `ip`), in `dir` under the PKI directory: `""` for the single node's,
/// which are its PKI's own, `nodes/<name>/` for a cluster's worker, made on the control plane and carried to it.
pub fn node(name: &str, ip: &str, dir: &str) -> Vec<Leaf> {
    let serving_names = vec![name.to_string(), ip.to_string()];
    vec![
        leaf(
            &format!("{dir}kubelet-client"),
            CLUSTER,
            &format!("system:node:{name}"),
            &["system:nodes"],
            Usage::Client,
            &[],
        ),
        leaf(
            &format!("{dir}kubelet-serving"),
            KUBELET_SERVING,
            &format!("system:node:{name}"),
            &[],
            Usage::Server,
            &serving_names,
        ),
        leaf(
            &format!("{dir}kube-proxy"),
            CLUSTER,
            "system:kube-proxy",
            &[],
            Usage::Client,
            &[],
        ),
        leaf(
            &format!("{dir}kube-nftpolicy"),
            CLUSTER,
            "system:kube-nftpolicy",
            &[],
            Usage::Client,
            &[],
        ),
    ]
}

/// One of a worker's four certificates, as `node` defines them: what a joining worker asks the control plane to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeLeaf {
    KubeletClient,
    KubeletServing,
    KubeProxy,
    KubeNftPolicy,
}

impl NodeLeaf {
    pub const ALL: [NodeLeaf; 4] = [
        NodeLeaf::KubeletClient,
        NodeLeaf::KubeletServing,
        NodeLeaf::KubeProxy,
        NodeLeaf::KubeNftPolicy,
    ];

    fn file(self) -> &'static str {
        match self {
            NodeLeaf::KubeletClient => "kubelet-client",
            NodeLeaf::KubeletServing => "kubelet-serving",
            NodeLeaf::KubeProxy => "kube-proxy",
            NodeLeaf::KubeNftPolicy => "kube-nftpolicy",
        }
    }
}

/// The worker `name` at `ip`'s certificate `which`, exactly as `node` defines it for a cluster's worker.
pub fn node_leaf(name: &str, ip: &str, which: NodeLeaf) -> Leaf {
    let dir = format!("nodes/{name}/");
    let file = format!("{dir}{}", which.file());
    node(name, ip, &dir)
        .into_iter()
        .find(|leaf| leaf.file == file)
        .unwrap_or_else(|| unreachable!("node() defines every NodeLeaf"))
}

/// The person `name`'s certificate as an administrator: in [`ADMIN_GROUP`], under a name of their own that no component's
/// can be (`person:<name>`), which is what the API server's audit log says did each thing.
fn administrator_leaf(name: &str) -> Result<Leaf> {
    let within = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    if name.len() > 63
        || !name.starts_with(within)
        || !name.ends_with(within)
        || !name.chars().all(|c| within(c) || c == '.' || c == '-')
    {
        return Err(anyhow!(
            "no person's name: {name:?} (lower-case letters, digits, dots and dashes, at most 63)"
        ));
    }
    Ok(leaf(
        &format!("administrators/{name}"),
        CLUSTER,
        &format!("person:{name}"),
        &[ADMIN_GROUP],
        Usage::Client,
        &[],
    ))
}

/// A PKI directory (`/etc/kubernetes/pki`).
pub struct Pki {
    root: PathBuf,
    /// The node's `/etc/passwd`, where the users that read a key are found ([`reader_of`]).
    passwd: String,
}

impl Pki {
    pub fn new(root: impl Into<PathBuf>) -> Pki {
        Pki {
            root: root.into(),
            passwd: String::new(),
        }
    }

    /// The PKI, its keys given to the users that read them as `passwd` (the node's `/etc/passwd`) names them. A user
    /// it does not name reads nothing: its keys stay root's.
    pub fn with_passwd(mut self, passwd: &str) -> Pki {
        self.passwd = passwd.to_string();
        self
    }

    /// Who should own `file`'s key, where not root.
    fn owner_of(&self, file: &str) -> Option<(u32, u32)> {
        reader_of(file).and_then(|user| user_ids(&self.passwd, user))
    }

    /// Each recorded key a user other than root reads, given to it where it is not already: keys written before the
    /// user existed (a node made before etcd ran as its own). The files given, by name.
    pub fn own(&self) -> Result<Vec<String>> {
        use std::os::unix::fs::MetadataExt as _;
        let mut owned = Vec::new();
        for leaf in self.issued()? {
            let Some((uid, gid)) = self.owner_of(&leaf.file) else {
                continue;
            };
            let key = self.path(&leaf.file, "key");
            let Ok(meta) = fs::metadata(&key) else {
                continue;
            };
            if (meta.uid(), meta.gid()) != (uid, gid) {
                std::os::unix::fs::chown(&key, Some(uid), Some(gid))
                    .with_context(|| format!("cannot give {} to {uid}:{gid}", key.display()))?;
                owned.push(leaf.file);
            }
        }
        Ok(owned)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The API server's encryption keys, newest (the one that encrypts) first.
    pub fn encryption_keys(&self) -> Result<Vec<EncryptionKey>> {
        let text = fs::read_to_string(self.root.join(ENCRYPTION))?;
        let config: serde_json::Value =
            serde_json::from_str(&text).context("the encryption configuration does not read")?;
        let keys = config["resources"][0]["providers"][0]["aesgcm"]["keys"].clone();
        serde_json::from_value(keys).context("the encryption configuration names no AES-GCM keys")
    }

    fn write_encryption(&self, keys: &[EncryptionKey]) -> Result<()> {
        let config = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                // AES-GCM encrypts what is written; identity reads what was stored before encryption, until rewritten.
                "providers": [{ "aesgcm": { "keys": keys } }, { "identity": {} }],
            }],
        });
        write(
            &self.root.join(ENCRYPTION),
            &serde_json::to_string_pretty(&config)?,
            0o600,
        )
    }

    /// A new AES-256 key, named for `now`, from the kernel's random source.
    fn new_encryption_key(now: OffsetDateTime) -> Result<EncryptionKey> {
        use std::io::Read;
        let mut bytes = [0u8; 32];
        fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(EncryptionKey {
            name: format!("key-{}", now.unix_timestamp()),
            secret: base64(&bytes),
        })
    }

    /// The encryption configuration, made with one key if it is not there; whether it was made.
    pub fn ensure_encryption(&self, now: OffsetDateTime) -> Result<bool> {
        if self.root.join(ENCRYPTION).exists() {
            return Ok(false);
        }
        self.write_encryption(&[Self::new_encryption_key(now)?])?;
        Ok(true)
    }

    /// Whether a new key is due at `now`: the one that encrypts is a week old (or `now_regardless`), and no rotation is
    /// under way (one is finished before another begins).
    pub fn encryption_due(&self, now: OffsetDateTime, now_regardless: bool) -> Result<bool> {
        if self.rewrite_pending()? {
            return Ok(false);
        }
        let keys = self.encryption_keys()?;
        let made = keys
            .first()
            .and_then(|k| k.name.strip_prefix("key-"))
            .and_then(|t| t.parse::<i64>().ok())
            .unwrap_or(i64::MIN);
        Ok(now_regardless
            || now.unix_timestamp() - made >= Duration::days(ENCRYPTION_KEY_DAYS).whole_seconds())
    }

    /// A new key put first, to encrypt what is written from now; the old one kept second, to read what it encrypted.
    pub fn add_encryption_key(&self, now: OffsetDateTime) -> Result<()> {
        let mut keys = self.encryption_keys()?;
        let mut key = Self::new_encryption_key(now)?;
        if keys.iter().any(|k| k.name == key.name) {
            key.name = format!("key-{}", now.unix_timestamp() + 1);
        }
        keys.insert(0, key);
        self.write_encryption(&keys)
    }

    /// The name of the key every Secret was last rewritten under, if they have been.
    pub fn rewritten_under(&self) -> Option<String> {
        fs::read_to_string(self.root.join(ENCRYPTION_REWRITTEN))
            .ok()
            .map(|s| s.trim().to_string())
    }

    /// Whether some Secret may still be stored under another key than the first, or unencrypted.
    pub fn rewrite_pending(&self) -> Result<bool> {
        let first = self.encryption_keys()?.into_iter().next().map(|k| k.name);
        Ok(first != self.rewritten_under())
    }

    /// Every Secret rewritten under the first key: recorded, by its name.
    pub fn mark_rewritten(&self) -> Result<()> {
        let first = self
            .encryption_keys()?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("no encryption key"))?;
        write(
            &self.root.join(ENCRYPTION_REWRITTEN),
            &format!("{}\n", first.name),
            0o644,
        )
    }

    /// Every key but the first dropped, once nothing is stored under them.
    pub fn drop_old_encryption_keys(&self) -> Result<()> {
        anyhow::ensure!(
            !self.rewrite_pending()?,
            "Secrets are not yet all rewritten under the first key"
        );
        let keys = self.encryption_keys()?;
        self.write_encryption(&keys[..1])
    }

    pub fn path(&self, file: &str, ext: &str) -> PathBuf {
        self.root.join(format!("{file}.{ext}"))
    }

    /// Every CA, made if it is not there; one that is there is kept.
    pub fn ensure_cas(&self, now: OffsetDateTime) -> Result<()> {
        for ca in CAS {
            if self.path(ca.file, "crt").exists() {
                continue;
            }
            let (cert, key) = make_ca(ca, now)?;
            self.write_pair(ca.file, &cert, &key)?;
        }
        Ok(())
    }

    /// The PKI held for the caller alone, until the guard is dropped: the node's renewal and the cluster's never
    /// interleave, so no certificate is ever written beside another's key.
    pub fn lock(&self) -> Result<fs::File> {
        fs::create_dir_all(&self.root)?;
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join(".lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// The step each CA's rotation is due to take at `now` (every one's next step, if `now_regardless`), not taken.
    pub fn pending(&self, now: OffsetDateTime, now_regardless: bool) -> Result<Vec<(Ca, Step)>> {
        let mut steps = Vec::new();
        for ca in CAS {
            if let Some(step) = self.due_step(ca, now, now_regardless)? {
                steps.push((ca, step));
            }
        }
        Ok(steps)
    }

    /// Each CA's rotation, its due step taken ([`Pki::pending`]); the steps taken. A CA's rotation begins once half its
    /// life has gone. Where a rotation stands is read from the files alone (a `<ca>.next.crt` is a CA trusted and not yet
    /// signing; a bundle of two without it, one signing with the old still trusted), and each step is written so that
    /// one cut short is taken again whole: a restart always resumes it.
    pub fn rotate(&self, now: OffsetDateTime, now_regardless: bool) -> Result<Vec<(Ca, Step)>> {
        let steps = self.pending(now, now_regardless)?;
        for (ca, step) in &steps {
            let bundle = pem_blocks(&fs::read_to_string(self.path(ca.file, "crt"))?);
            let next = format!("{}.next", ca.file);
            match step {
                Step::Trust => {
                    let (cert, key) = make_ca(*ca, now)?;
                    // The bundle first: cut short here, the new CA is dropped again, having signed nothing.
                    write(
                        &self.path(ca.file, "crt"),
                        &format!("{}{cert}", bundle[0]),
                        0o644,
                    )?;
                    self.write_pair(&next, &cert, &key)?;
                }
                Step::Sign => {
                    let cert = fs::read_to_string(self.path(&next, "crt"))?;
                    let old = bundle
                        .iter()
                        .find(|b| **b != cert)
                        .cloned()
                        .unwrap_or_default();
                    // The key first: cut short here, the step is taken again, the bundle put in order then.
                    write(
                        &self.path(ca.file, "key"),
                        &fs::read_to_string(self.path(&next, "key"))?,
                        0o600,
                    )?;
                    write(&self.path(ca.file, "crt"), &format!("{cert}{old}"), 0o644)?;
                    fs::remove_file(self.path(&next, "key"))?;
                    fs::remove_file(self.path(&next, "crt"))?;
                    for leaf in self.issued()?.into_iter().filter(|l| l.ca == *ca) {
                        let (cert, key) = self.sign(&leaf, now, Duration::days(LEAF_DAYS))?;
                        self.write_pair(&leaf.file, &cert, &key)?;
                    }
                }
                Step::Drop => write(&self.path(ca.file, "crt"), &bundle[0], 0o644)?,
            }
        }
        Ok(steps)
    }

    fn due_step(&self, ca: Ca, now: OffsetDateTime, now_regardless: bool) -> Result<Option<Step>> {
        let next = self.path(&format!("{}.next", ca.file), "crt");
        if next.exists() {
            let (start, _) = validity(&fs::read_to_string(&next)?)?;
            let ready = now.unix_timestamp() - start >= ROTATION_DWELL.whole_seconds();
            return Ok((now_regardless || ready).then_some(Step::Sign));
        }
        let bundle = pem_blocks(&fs::read_to_string(self.path(ca.file, "crt"))?);
        if bundle.len() == 1 {
            let (start, end) = validity(&bundle[0])?;
            let past_half = now.unix_timestamp() - start > (end - start) / 2;
            return Ok((now_regardless || past_half).then_some(Step::Trust));
        }
        // Signing with the new, the old still trusted: dropped once every certificate the CA covers is the new one's,
        // and the earliest of them a day old, so every node has been carried them.
        let signer = x509_parser::pem::parse_x509_pem(bundle[0].as_bytes())
            .map_err(|e| anyhow!("{}: {e}", ca.file))?
            .1;
        let signer = signer
            .parse_x509()
            .map_err(|e| anyhow!("{}: {e}", ca.file))?;
        let mut earliest = i64::MAX;
        for leaf in self.issued()?.into_iter().filter(|l| l.ca == ca) {
            let Ok(text) = fs::read_to_string(self.path(&leaf.file, "crt")) else {
                return Ok(None);
            };
            let (_, pem) = x509_parser::pem::parse_x509_pem(text.as_bytes())
                .map_err(|e| anyhow!("{}: {e}", leaf.file))?;
            let cert = pem
                .parse_x509()
                .map_err(|e| anyhow!("{}: {e}", leaf.file))?;
            if cert.verify_signature(Some(signer.public_key())).is_err() {
                return Ok(None);
            }
            earliest = earliest.min(cert.validity().not_before.timestamp());
        }
        let settled = earliest == i64::MAX
            || now.unix_timestamp() - earliest >= ROTATION_DWELL.whole_seconds();
        Ok((now_regardless || settled).then_some(Step::Drop))
    }

    /// The service-account signing key (`sa.key`, `sa.pub`), made if it is not there.
    pub fn ensure_service_account_key(&self) -> Result<()> {
        if self.path("sa", "key").exists() {
            return Ok(());
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        write(&self.path("sa", "key"), &key.serialize_pem(), 0o600)?;
        write(&self.path("sa", "pub"), &key.public_key_pem(), 0o644)
    }

    /// `leaf`, issued by its CA for `days`, if it is not there or `reissue`; whether it was issued.
    pub fn issue(
        &self,
        leaf: &Leaf,
        now: OffsetDateTime,
        days: i64,
        reissue: bool,
    ) -> Result<bool> {
        // Recorded either way, as what this file is to hold, so that renew issues it again.
        self.record(leaf)?;
        if !reissue && self.path(&leaf.file, "crt").exists() {
            return Ok(false);
        }
        let (cert, key) = self.sign(leaf, now, Duration::days(days))?;
        self.write_pair(&leaf.file, &cert, &key)?;
        Ok(true)
    }

    /// What has been issued, as recorded.
    pub fn issued(&self) -> Result<Vec<Leaf>> {
        match fs::read_to_string(self.root.join(ISSUED)) {
            Ok(text) => {
                serde_json::from_str(&text).context("the record of what was issued does not read")
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }

    fn record(&self, leaf: &Leaf) -> Result<()> {
        let mut issued = self.issued()?;
        match issued.iter_mut().find(|l| l.file == leaf.file) {
            Some(held) => *held = leaf.clone(),
            None => issued.push(leaf.clone()),
        }
        issued.sort_by(|a, b| a.file.cmp(&b.file));
        write(
            &self.root.join(ISSUED),
            &serde_json::to_string_pretty(&issued)?,
            0o644,
        )
    }

    /// Every recorded certificate that is missing, lapsed or past half its life (or every one, if `force`), issued
    /// again from its record with a new key, for `days`; the ones issued. Renewing at half the life leaves the other
    /// half for a renewal that fails to be tried again.
    pub fn renew(&self, now: OffsetDateTime, days: i64, force: bool) -> Result<Vec<Leaf>> {
        self.renew_where(now, days, force, |_| true)
    }

    /// As [`Pki::renew`], of the recorded certificates whose file `chosen` accepts.
    pub fn renew_where(
        &self,
        now: OffsetDateTime,
        days: i64,
        force: bool,
        chosen: impl Fn(&str) -> bool,
    ) -> Result<Vec<Leaf>> {
        let mut renewed = Vec::new();
        for leaf in self.issued()?.into_iter().filter(|l| chosen(&l.file)) {
            if force || self.due(&leaf.file, now)? {
                let (cert, key) = self.sign(&leaf, now, Duration::days(days))?;
                self.write_pair(&leaf.file, &cert, &key)?;
                renewed.push(leaf);
            }
        }
        Ok(renewed)
    }

    /// Whether `file`'s certificate is missing, lapsed or past half its life at `now`.
    pub fn due(&self, file: &str, now: OffsetDateTime) -> Result<bool> {
        let Ok(text) = fs::read_to_string(self.path(file, "crt")) else {
            return Ok(true);
        };
        let (_, pem) = x509_parser::pem::parse_x509_pem(text.as_bytes())
            .map_err(|e| anyhow!("{file}: {e}"))?;
        let cert = pem.parse_x509().map_err(|e| anyhow!("{file}: {e}"))?;
        let (start, end) = (
            cert.validity().not_before.timestamp(),
            cert.validity().not_after.timestamp(),
        );
        Ok(now.unix_timestamp() - start > (end - start) / 2)
    }

    /// A certificate in `system:masters` for `hours`, and its key, for the one act that needs it: binding
    /// [`ADMIN_GROUP`] to `cluster-admin`. Returned, never written beside the PKI.
    pub fn super_admin(&self, now: OffsetDateTime, hours: i64) -> Result<(String, String)> {
        let leaf = leaf(
            "super-admin",
            CLUSTER,
            "tundra-super-admin",
            &["system:masters"],
            Usage::Client,
            &[],
        );
        self.sign(&leaf, now, Duration::hours(hours))
    }

    fn sign(&self, leaf: &Leaf, now: OffsetDateTime, life: Duration) -> Result<(String, String)> {
        let issuer = self.issuer(leaf.ca)?;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let cert = leaf_params(leaf, now, life)?.signed_by(&key, &issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    /// `leaf`, issued by its CA for `life`, for the key of `request_pem` (a certificate request, signed by that key,
    /// which never comes here): the leaf's subject, use and names, never anything the request asks for. A joining
    /// worker's node makes its keys and requests, and the control plane signs them (Polar's
    /// docs/plans/node-base/joining.md). Only a P-384 key is signed, as every key of this PKI is. Not recorded for
    /// `renew`, which cannot make a key it does not hold: a worker's are renewed by its asking again.
    pub fn sign_request(
        &self,
        leaf: &Leaf,
        request_pem: &str,
        now: OffsetDateTime,
        life: Duration,
    ) -> Result<String> {
        // rcgen checks that the request is signed by the key it names.
        let request = rcgen::CertificateSigningRequestParams::from_pem(request_pem)
            .context("the request does not read, or is not signed by its own key")?;
        if request.public_key.algorithm() != &PKCS_ECDSA_P384_SHA384 {
            return Err(anyhow!(
                "the request is not an ECDSA P-384 key's, signed with SHA-384"
            ));
        }
        let issuer = self.issuer(leaf.ca)?;
        let cert = leaf_params(leaf, now, life)?.signed_by(&request.public_key, &issuer)?;
        self.record_signed(&leaf.file, cert.der(), now)?;
        Ok(cert.pem())
    }

    /// The person `name`'s certificate as an administrator, for the key of `request_pem`, which they made and keep
    /// ([`Pki::sign_request`]), ending exactly at `until` (seconds since 1970), at most [`ADMINISTRATOR_HOURS`] off: the
    /// moment, not a length, so a request signed twice never outlives the first. Whoever calls this has already decided that
    /// `name` may administer the cluster, and that the request is theirs.
    pub fn sign_administrator(
        &self,
        name: &str,
        request_pem: &str,
        now: OffsetDateTime,
        until: i64,
    ) -> Result<String> {
        let start = now.unix_timestamp();
        if until <= start || until > start + ADMINISTRATOR_HOURS * 3600 {
            return Err(anyhow!(
                "an administrator's certificate ends within {ADMINISTRATOR_HOURS} hours of now ({start}), not at {until}"
            ));
        }
        let end = OffsetDateTime::from_unix_timestamp(until)?;
        self.sign_request(&administrator_leaf(name)?, request_pem, now, end - now)
    }

    /// A line in [`SIGNED`] for the certificate `der`, signed for `file` at `now`, written and synced before it is handed
    /// out: its serial, its validity, and the public key it certifies (hex), which is the requester's.
    fn record_signed(&self, file: &str, der: &[u8], now: OffsetDateTime) -> Result<()> {
        use std::io::Write as _;
        use x509_parser::prelude::FromDer as _;
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der)
            .map_err(|e| anyhow!("the certificate just signed does not read: {e}"))?;
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let line = serde_json::json!({
            "file": file,
            "signed_at": now.unix_timestamp(),
            "serial": hex(cert.raw_serial()),
            "not_before": cert.validity().not_before.timestamp(),
            "not_after": cert.validity().not_after.timestamp(),
            "public_key": hex(cert.public_key().raw),
        });
        let mut out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join(SIGNED))
            .context("the record of what was signed")?;
        writeln!(out, "{line}")?;
        out.sync_all()?;
        Ok(())
    }

    /// `ca`'s signer: the bundle's first certificate, with its key; during a rotation the bundle holds the other CA too.
    fn issuer(&self, ca: Ca) -> Result<Issuer<'static, KeyPair>> {
        let ca_cert = pem_blocks(
            &fs::read_to_string(self.path(ca.file, "crt"))
                .with_context(|| format!("no CA {}: make the CAs first", ca.file))?,
        )
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("{}: no certificate", ca.file))?;
        let ca_key = KeyPair::from_pem(&fs::read_to_string(self.path(ca.file, "key"))?)?;
        Ok(Issuer::from_ca_cert_pem(&ca_cert, ca_key)?)
    }

    fn write_pair(&self, file: &str, cert: &str, key: &str) -> Result<()> {
        write_owned(&self.path(file, "key"), key, 0o600, self.owner_of(file))?;
        write(&self.path(file, "crt"), cert, 0o644)
    }
}

/// What `leaf`'s certificate says, valid from five minutes before `now` for `life`: its subject (its common name, and
/// its groups as organizations), its use, its names.
fn leaf_params(leaf: &Leaf, now: OffsetDateTime, life: Duration) -> Result<CertificateParams> {
    let mut params = CertificateParams::new(leaf.names.clone())?;
    params
        .distinguished_name
        .push(DnType::CommonName, leaf.common_name.as_str());
    for group in &leaf.groups {
        params
            .distinguished_name
            .push(DnType::OrganizationName, group.as_str());
    }
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = match leaf.usage {
        Usage::Server => vec![ExtendedKeyUsagePurpose::ServerAuth],
        Usage::Client => vec![ExtendedKeyUsagePurpose::ClientAuth],
        Usage::ServerAndClient => vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    };
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + life;
    Ok(params)
}

/// A new CA's certificate and key, as PEM: P-384, issuing leaves only, for [`CA_DAYS`] from `now`.
fn make_ca(ca: Ca, now: OffsetDateTime) -> Result<(String, String)> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params
        .distinguished_name
        .push(DnType::CommonName, ca.common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(CA_DAYS);
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Each certificate in a PEM bundle, as its own PEM text, in order.
fn pem_blocks(text: &str) -> Vec<String> {
    const END: &str = "-----END CERTIFICATE-----";
    text.split_inclusive(END)
        .filter(|b| b.contains(END))
        .map(|b| format!("{}\n", b.trim_start()))
        .collect()
}

/// When the first certificate in `pem` becomes valid and lapses, in seconds since the epoch.
fn validity(pem: &str) -> Result<(i64, i64)> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|e| anyhow!("{e}"))?;
    let cert = pem.parse_x509().map_err(|e| anyhow!("{e}"))?;
    Ok((
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    ))
}

/// `contents` written to `path` with `mode`, replacing what was there, its directory made if need be.
pub fn write(path: &Path, contents: &str, mode: u32) -> Result<()> {
    write_owned(path, contents, mode, None)
}

/// [`write`], the file given to `owner` (uid, gid) before it takes `path`'s place, so it is never another's there.
pub fn write_owned(
    path: &Path,
    contents: &str,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let partial = path.with_extension("partial");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&partial)?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
            .with_context(|| format!("cannot give {} to {uid}:{gid}", path.display()))?;
    }
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    fs::rename(&partial, path).with_context(|| format!("cannot write {}", path.display()))
}

/// A kubeconfig for `user` that names its CA, certificate and key by path, so that renewing them changes no kubeconfig.
pub fn kubeconfig(server: &str, ca: &Path, cert: &Path, key: &Path, user: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority: {ca}\n    server: {server}\n  name: kubernetes\n\
         contexts:\n- context:\n    cluster: kubernetes\n    user: {user}\n  name: {user}@kubernetes\n\
         current-context: {user}@kubernetes\nusers:\n- name: {user}\n  user:\n    client-certificate: {cert}\n    client-key: {key}\n",
        ca = ca.display(),
        cert = cert.display(),
        key = key.display(),
    )
}

/// A kubeconfig for `user` with its CA, certificate and key in it, for use away from the node.
pub fn kubeconfig_embedded(
    server: &str,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    user: &str,
) -> String {
    let b64 = |s: &str| base64(s.as_bytes());
    format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: {ca}\n    server: {server}\n  name: kubernetes\n\
         contexts:\n- context:\n    cluster: kubernetes\n    user: {user}\n  name: {user}@kubernetes\n\
         current-context: {user}@kubernetes\nusers:\n- name: {user}\n  user:\n    client-certificate-data: {cert}\n    client-key-data: {key}\n",
        ca = b64(ca_pem),
        cert = b64(cert_pem),
        key = b64(key_pem),
    )
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::base64;

    #[test]
    fn base64_matches_the_standard_alphabet_and_padding() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }
}
