//! SNI selects the protocol policy before ALPN; policy caches remain isolated.
use super::{failure, names, tls_sessions};
use crate::config::{HttpProtocols, TlsCrypto, ValidatedConfig};
use std::{io, sync::Arc};

pub(super) struct Frontend {
    resolver: Arc<names::Resolver>,
    configs: Vec<(usize, Arc<rustls::ServerConfig>)>,
}

#[derive(Clone, PartialEq, Eq)]
struct Policy(HttpProtocols, TlsCrypto);

impl Frontend {
    #[cold]
    #[inline(never)]
    pub fn prepare(
        config: &ValidatedConfig,
        cohort: &[usize],
        resolver: names::Resolver,
        sessions: &Arc<tls_sessions::Pool>,
    ) -> io::Result<Self> {
        let resolver = Arc::new(resolver);
        let mut policies: Vec<(Policy, Arc<rustls::ServerConfig>)> = Vec::new();
        let mut configs = Vec::with_capacity(cohort.len());
        for &index in cohort {
            let tls = config
                .sites()
                .nth(index)
                .and_then(|s| s.tls.as_ref())
                .ok_or_else(|| failure("TLS policy missing"))?;
            let policy = Policy(tls.http_protocols, tls.crypto.clone());
            let server_config =
                if let Some((_, existing)) = policies.iter().find(|(p, _)| *p == policy) {
                    existing.clone()
                } else {
                    let mut options =
                        rustls::ServerConfig::builder_with_provider(Arc::new(policy.1.provider()))
                            .with_protocol_versions(policy.1.versions.supported())
                            .map_err(|_| failure("TLS provider configuration rejected"))?
                            .with_no_client_auth()
                            .with_cert_resolver(resolver.clone());
                    options.ignore_client_order = policy.1.prefer_server_ciphers;
                    options.alpn_protocols = match policy.0 {
                        HttpProtocols::Http1 => vec![b"http/1.1".to_vec()],
                        HttpProtocols::Http2Http1 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                    };
                    // Every protocol policy in a listener cohort gets its own namespace.
                    // All namespaces/generations still share the global count/byte pool.
                    options.session_storage = sessions.store()?;
                    options.ticketer = Arc::new(tls_sessions::NoTickets);
                    options.send_tls13_tickets = if config.limits().tls_sessions.entries == 0 {
                        0
                    } else {
                        2
                    };
                    options.max_early_data_size = 0;
                    options.send_half_rtt_data = false;
                    let shared = Arc::new(options);
                    policies.push((policy, shared.clone()));
                    shared
                };
            configs.push((index, server_config));
        }
        configs.sort_unstable_by_key(|&(site, _)| site);
        Ok(Self { resolver, configs })
    }

    /// The caller holds admission and one handshake permit, and applies a single
    /// accept-time deadline/cancellation boundary around both handshake stages.
    pub async fn accept(
        &self,
        socket: tokio::net::TcpStream,
    ) -> io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket)
                .await?;
        let hello = start.client_hello();
        let site = self
            .resolver
            .names
            .find_tls(
                hello.server_name().ok_or_else(|| failure("SNI required"))?,
                0,
            )
            .ok_or_else(|| failure("SNI rejected"))?;
        let options = self
            .configs
            .binary_search_by_key(&site, |&(s, _)| s)
            .ok()
            .map(|idx| self.configs[idx].1.clone())
            .ok_or_else(|| failure("TLS policy missing"))?;
        start.into_stream(options).await
    }
}
