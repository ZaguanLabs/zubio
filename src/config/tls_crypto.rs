//! Explicit modern TLS policy; no OpenSSL expression or legacy algorithm support.

static TLS12_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
static TLS12_AND_13: [&rustls::SupportedProtocolVersion; 2] =
    [&rustls::version::TLS13, &rustls::version::TLS12];

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TlsCrypto {
    pub versions: TlsVersions,
    pub cipher_suites: Vec<TlsCipher>,
    pub prefer_server_ciphers: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsVersions {
    Tls12,
    Tls13,
    #[default]
    Tls12Tls13,
}

impl TlsVersions {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tls12 => "tls12",
            Self::Tls13 => "tls13",
            Self::Tls12Tls13 => "tls12_tls13",
        }
    }

    pub fn supported(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        match self {
            Self::Tls12 => &TLS12_ONLY,
            Self::Tls13 => &TLS13_ONLY,
            Self::Tls12Tls13 => &TLS12_AND_13,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsCipher {
    Tls13Aes256GcmSha384,
    Tls13Aes128GcmSha256,
    Tls13Chacha20Poly1305Sha256,
    EcdheEcdsaAes256GcmSha384,
    EcdheEcdsaAes128GcmSha256,
    EcdheEcdsaChacha20Poly1305Sha256,
    EcdheRsaAes256GcmSha384,
    EcdheRsaAes128GcmSha256,
    EcdheRsaChacha20Poly1305Sha256,
}

impl TlsCipher {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tls13Aes256GcmSha384 => "tls13_aes256_gcm_sha384",
            Self::Tls13Aes128GcmSha256 => "tls13_aes128_gcm_sha256",
            Self::Tls13Chacha20Poly1305Sha256 => "tls13_chacha20_poly1305_sha256",
            Self::EcdheEcdsaAes256GcmSha384 => "ecdhe_ecdsa_aes256_gcm_sha384",
            Self::EcdheEcdsaAes128GcmSha256 => "ecdhe_ecdsa_aes128_gcm_sha256",
            Self::EcdheEcdsaChacha20Poly1305Sha256 => "ecdhe_ecdsa_chacha20_poly1305_sha256",
            Self::EcdheRsaAes256GcmSha384 => "ecdhe_rsa_aes256_gcm_sha384",
            Self::EcdheRsaAes128GcmSha256 => "ecdhe_rsa_aes128_gcm_sha256",
            Self::EcdheRsaChacha20Poly1305Sha256 => "ecdhe_rsa_chacha20_poly1305_sha256",
        }
    }

    pub fn suite(self) -> rustls::SupportedCipherSuite {
        use rustls::crypto::ring::cipher_suite::*;
        match self {
            Self::Tls13Aes256GcmSha384 => TLS13_AES_256_GCM_SHA384,
            Self::Tls13Aes128GcmSha256 => TLS13_AES_128_GCM_SHA256,
            Self::Tls13Chacha20Poly1305Sha256 => TLS13_CHACHA20_POLY1305_SHA256,
            Self::EcdheEcdsaAes256GcmSha384 => TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            Self::EcdheEcdsaAes128GcmSha256 => TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            Self::EcdheEcdsaChacha20Poly1305Sha256 => TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            Self::EcdheRsaAes256GcmSha384 => TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            Self::EcdheRsaAes128GcmSha256 => TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            Self::EcdheRsaChacha20Poly1305Sha256 => TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        }
    }
}

impl TlsCrypto {
    pub fn valid(&self) -> bool {
        if self.cipher_suites.is_empty() {
            return true;
        }
        let versions = self.versions.supported();
        self.cipher_suites.len() <= 9
            && (0..self.cipher_suites.len())
                .all(|i| !self.cipher_suites[i + 1..].contains(&self.cipher_suites[i]))
            && self
                .cipher_suites
                .iter()
                .all(|c| versions.contains(&c.suite().version()))
            && versions
                .iter()
                .all(|v| self.cipher_suites.iter().any(|c| c.suite().version() == *v))
    }

    pub fn provider(&self) -> rustls::crypto::CryptoProvider {
        let mut provider = super::ring_provider();
        if !self.cipher_suites.is_empty() {
            provider.cipher_suites = self.cipher_suites.iter().map(|c| c.suite()).collect();
        }
        provider
    }
}
