use serde::{Deserialize, Serialize};

/// Target network environment for SDK operations.
///
/// Determines which chain endpoints and signing policies apply. `Devnet` is
/// intended for local/CI testing only and must not be used with real funds.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

/// SDK release cadence the caller opts into.
///
/// `Lts` tracks the current long-term-support branch; `BleedingEdge` follows
/// the head of the development branch and may include pre-release protocol
/// modules. Production deployments should use `Lts`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReleaseTrack {
    Lts,
    BleedingEdge,
}

/// Top-level SDK configuration carried into every signing and gateway call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkConfig {
    /// Chain network the SDK is operating against.
    pub network: Network,
    /// Release cadence — `Lts` for production, `BleedingEdge` for development.
    pub track: ReleaseTrack,
    /// Base URL of the Conxian gateway service (e.g. `https://gateway.conxian.com`).
    pub gateway_url: String,
    /// Optional API key injected into gateway requests as a bearer credential.
    pub api_key: Option<String>,
}

impl SdkConfig {
    /// Creates a new configuration with no API key set.
    ///
    /// Call [`Self::with_api_key`] to attach a bearer credential before making
    /// authenticated gateway requests.
    pub fn new(network: Network, track: ReleaseTrack, gateway_url: String) -> Self {
        Self {
            network,
            track,
            gateway_url,
            api_key: None,
        }
    }

    /// Attaches an API key and returns the updated configuration.
    pub fn with_api_key(mut self, key: String) -> Self {
        self.api_key = Some(key);
        self
    }
}
