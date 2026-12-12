//! A nix-usernetes cluster's PKI: its certificate authorities, one per trust domain, each component's certificate, and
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
pub const ADMIN_GROUP: &str = "u7s:cluster-admins";

/// How long a CA's certificate lives.
pub const CA_DAYS: i64 = 3650;

/// How long a component's certificate lives: seven days, renewed once half of it has gone ([`Pki::renew`]). A short
/// life is the revocation Kubernetes's client certificates otherwise lack.
pub const LEAF_DAYS: i64 = 7;

/// The record of what has been issued, beside the PKI: each certificate's specification as it was issued, which
/// [`Pki::renew`] issues again from.
pub const ISSUED: &str = "issued.json";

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

/// A PKI directory (`/etc/kubernetes/pki`).
pub struct Pki {
    root: PathBuf,
}

impl Pki {
    pub fn new(root: impl Into<PathBuf>) -> Pki {
        Pki { root: root.into() }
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
            self.write_pair(ca.file, &cert.pem(), &key.serialize_pem())?;
        }
        Ok(())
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
            "u7s-super-admin",
            &["system:masters"],
            Usage::Client,
            &[],
        );
        self.sign(&leaf, now, Duration::hours(hours))
    }

    fn sign(&self, leaf: &Leaf, now: OffsetDateTime, life: Duration) -> Result<(String, String)> {
        let ca_cert = fs::read_to_string(self.path(leaf.ca.file, "crt"))
            .with_context(|| format!("no CA {}: make the CAs first", leaf.ca.file))?;
        let ca_key = KeyPair::from_pem(&fs::read_to_string(self.path(leaf.ca.file, "key"))?)?;
        let issuer = Issuer::from_ca_cert_pem(&ca_cert, ca_key)?;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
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
        let cert = params.signed_by(&key, &issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    fn write_pair(&self, file: &str, cert: &str, key: &str) -> Result<()> {
        write(&self.path(file, "key"), key, 0o600)?;
        write(&self.path(file, "crt"), cert, 0o644)
    }
}

/// `contents` written to `path` with `mode`, replacing what was there, its directory made if need be.
pub fn write(path: &Path, contents: &str, mode: u32) -> Result<()> {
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
