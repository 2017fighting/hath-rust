use std::sync::Arc;

use arc_swap::ArcSwap;
use log::error;
use p12_keystore::Pkcs12Archive;
use rustls::{
    client::verify_server_name,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};

pub struct ParsedCert {
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl ParsedCert {
    pub fn from_p12(p12: &[u8], password: &str) -> Option<ParsedCert> {
        let archive = Pkcs12Archive::from_pkcs12(p12, password)
            .inspect_err(|err| error!("Read cert error: {err}"))
            .ok()?;
        let Some(key_der) = archive.keys.first().map(|bag| bag.key.as_der().to_vec()) else {
            error!("Cert missing private key");
            return None;
        };
        let key = PrivatePkcs8KeyDer::from(key_der).into();
        let certs = archive
            .certs
            .into_iter()
            .map(|bag| bag.cert.as_der().to_vec())
            .map(CertificateDer::from)
            .collect();

        Some(ParsedCert { certs, key })
    }
}

#[derive(Debug)]
pub(super) struct CertStore {
    provider: Arc<CryptoProvider>,
    cert: ArcSwap<CertifiedKey>,
    strict: bool,
}

impl CertStore {
    pub fn new(provider: Arc<CryptoProvider>, cert: ParsedCert, strict: bool) -> Self {
        let cert = ArcSwap::new(CertifiedKey::from_der(cert.certs, cert.key, &provider).unwrap().into());
        Self { provider, cert, strict }
    }

    pub fn update(&self, cert: ParsedCert) -> Result<(), rustls::Error> {
        let cert = CertifiedKey::from_der(cert.certs, cert.key, &self.provider)?;
        self.cert.store(cert.into());
        Ok(())
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let certs = self.cert.load();
        if self.strict {
            let server_name: ServerName = client_hello.server_name()?.try_into().ok()?;
            let cert = certs.end_entity_cert().and_then(ParsedCertificate::try_from).ok()?;
            if verify_server_name(&cert, &server_name).is_err() {
                return None; // SNI check fail
            }
        }

        Some(certs.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::ParsedCert;

    const OMITTED: &[u8] = include_bytes!("../../tests/data/mac-iterations-omitted.pfx");
    const PRESENT: &[u8] = include_bytes!("../../tests/data/mac-iterations-present.pfx");
    const PASSWORD: &str = "test-fixture";

    /// The tracker's `get_cert` response ends its MacData right after the salt: RFC 7292
    /// §4 makes `iterations` ASN.1 `DEFAULT 1`, so the producer omits it. `p12` 0.6.3
    /// required the field and rejected the whole PFX, which is what #495 was. The parse
    /// must accept both spellings, whichever crate does it. The two fixtures hold the
    /// same EC key and certificate, exported by openssl with `-iter 1` (field omitted)
    /// and `-iter 2048` (field written).
    #[test]
    fn reads_a_pfx_whose_mac_data_omits_iterations() {
        // Guard the fixture: the PFX must end at its 8-byte salt OCTET STRING, with no
        // INTEGER after it. A re-export that writes the field would make this test pass
        // vacuously, so assert the shape first.
        assert_eq!(&OMITTED[OMITTED.len() - 10..OMITTED.len() - 8], &[0x04, 0x08]);

        let omitted = ParsedCert::from_p12(OMITTED, PASSWORD).expect("PFX without MacData iterations must parse");
        let present = ParsedCert::from_p12(PRESENT, PASSWORD).expect("PFX with MacData iterations must parse");

        assert_eq!(omitted.key.secret_der(), present.key.secret_der());
        assert_eq!(omitted.certs.len(), 1);
        assert_eq!(omitted.certs[0].as_ref(), present.certs[0].as_ref());
    }

    #[test]
    fn rejects_a_pfx_under_the_wrong_password() {
        assert!(ParsedCert::from_p12(OMITTED, "not-the-password").is_none());
    }
}
