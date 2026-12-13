//! This machine's iroh endpoint, with an identity that survives restarts.

use std::path::Path;

use anyhow::Result;
use iroh::endpoint::{Builder, presets};
use iroh::{Endpoint, EndpointId};

use crate::keys::load_or_create;

/// An iroh endpoint whose identity comes from <data-dir>/secret.key.
pub async fn bind_endpoint(data_dir: &Path) -> Result<Endpoint> {
    let key = load_or_create(&data_dir.join("secret.key"))?;
    Ok(builder(presets::N0).secret_key(key).bind().await?)
}

/// Every fidroh endpoint starts here, so the key exchange policy is set in one place.
pub fn builder(preset: impl presets::Preset) -> Builder {
    let builder = Endpoint::builder(preset);
    #[cfg(feature = "pq")]
    let builder = builder.crypto_provider(pq::provider());
    builder
}

/// This machine's endpoint id, without starting anything.
pub fn id(data_dir: &Path) -> Result<EndpointId> {
    Ok(load_or_create(&data_dir.join("secret.key"))?.public())
}

/// Hybrid post-quantum key exchange. Only built with the `pq` feature.
#[cfg(feature = "pq")]
pub mod pq {
    use std::sync::Arc;

    use iroh::endpoint::Connection;
    use rustls::NamedGroup;
    use rustls::crypto::CryptoProvider;
    use rustls::crypto::aws_lc_rs::{self, kx_group};

    /// Offers X25519MLKEM768 first and keeps the classical groups as a fallback:
    /// peers built without `pq` still connect, and so do n0's relays and address lookup,
    /// which share this provider and don't speak ML-KEM yet.
    pub fn provider() -> Arc<CryptoProvider> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ];
        Arc::new(provider)
    }

    /// The key exchange group this connection ended up with.
    pub fn kex_group(conn: &Connection) -> Option<NamedGroup> {
        conn.handshake_data()?
            .downcast::<noq::crypto::rustls::HandshakeData>()
            .ok()?
            .negotiated_key_exchange_group
    }

    /// True if recorded traffic from this connection needs both X25519 and ML-KEM-768 broken.
    pub fn is_hybrid(conn: &Connection) -> bool {
        kex_group(conn) == Some(NamedGroup::X25519MLKEM768)
    }
}
