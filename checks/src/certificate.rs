//! What the checks read of a certificate: who it names, in which groups, and who issued it.

use x509_parser::pem::Pem;

/// A certificate, as the checks need it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Certificate {
    /// Its subject's common name.
    pub common_name: String,
    /// Its subject's organizations: to Kubernetes, the groups its holder is in.
    pub organizations: Vec<String>,
    /// Its issuer's common name.
    pub issuer: String,
    /// Whether its issuer is its subject: a CA's own certificate, or a certificate no CA vouches for.
    pub self_signed: bool,
}

/// Every certificate in the PEM `text`, in order; what does not parse is left out.
pub fn parse_pem(text: &str) -> Vec<Certificate> {
    Pem::iter_from_buffer(text.as_bytes())
        .filter_map(Result::ok)
        .filter(|pem| pem.label == "CERTIFICATE")
        .filter_map(|pem| {
            let cert = pem.parse_x509().ok()?;
            let names = |name: &x509_parser::x509::X509Name| -> Vec<String> {
                name.iter_common_name()
                    .filter_map(|a| a.as_str().ok())
                    .map(str::to_string)
                    .collect()
            };
            let subject = cert.subject();
            Some(Certificate {
                common_name: names(subject).join(","),
                organizations: subject
                    .iter_organization()
                    .filter_map(|a| a.as_str().ok())
                    .map(str::to_string)
                    .collect(),
                issuer: names(cert.issuer()).join(","),
                self_signed: cert.subject() == cert.issuer(),
            })
        })
        .collect()
}
