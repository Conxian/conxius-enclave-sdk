use crate::protocol::asset::{AssetIdentifier, Chain};
use crate::protocol::business::BusinessAttribution;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain separator for the versioned, complete swap-intent commitment.
pub const SWAP_INTENT_HASH_DOMAIN: &[u8] = b"CONXIUS-SWAP-INTENT";

/// Version of the legacy canonical swap-intent encoding.
pub const SWAP_INTENT_HASH_VERSION: u8 = 1;

/// Version of the canonical encoding for intents carrying an FDC3 3.0
/// `fdc3.payment` context. Version 1 remains the fallback for every other
/// context, including the legacy `conxian.settlement` extension.
pub const SWAP_INTENT_PAYMENT_HASH_VERSION: u8 = 2;

pub const FDC3_PAYMENT_CONTEXT_TYPE: &str = "fdc3.payment";
pub const LEGACY_SETTLEMENT_CONTEXT_TYPE: &str = "conxian.settlement";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GaslessCrossChainOrder {
    pub origin_settler: String,
    pub user: String,
    pub nonce: u64,
    pub origin_chain_id: u32,
    pub open_deadline: u32,
    pub fill_deadline: u32,
    pub order_data_type: [u8; 32],
    pub order_data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedCrossChainOrder {
    pub user: String,
    pub origin_chain_id: u32,
    pub open_deadline: u32,
    pub fill_deadline: u32,
    pub swapper: String,
    pub nonce: u64,
    pub input_assets: Vec<AssetAmount>,
    pub output_assets: Vec<AssetAmount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetAmount {
    pub asset: AssetIdentifier,
    pub amount: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossChainIntent {
    pub input_asset: AssetIdentifier,
    pub output_asset: AssetIdentifier,
    pub input_amount: u128,
    pub output_amount: u128,
    pub destination_chain: Chain,
    pub recipient: String,
}

impl CrossChainIntent {
    pub fn to_order_data(&self) -> Vec<u8> {
        // Serialization logic for ERC-7683 orderData
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// A request to perform a cross-chain swap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapRequest {
    pub from_asset: AssetIdentifier,
    pub to_asset: AssetIdentifier,
    pub amount: u64,
    pub recipient_address: String,
    pub attribution: Option<BusinessAttribution>,
}

impl SwapRequest {
    /// Returns the pre-versioned request-only JSON hash.
    ///
    /// Deprecated: request-only hashes omit the selected rail and dispatch
    /// context. They are retained only so callers can identify and migrate
    /// legacy data; all secure intent verification rejects them.
    pub fn get_hash_bytes(&self) -> Vec<u8> {
        let json = serde_json::to_string(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(json.as_bytes());
        hasher.finalize().to_vec()
    }

    fn append_canonical_bytes(&self, output: &mut Vec<u8>) {
        append_field(
            output,
            b"from_chain",
            self.from_asset.chain.as_str().as_bytes(),
        );
        append_field(output, b"from_symbol", self.from_asset.symbol.as_bytes());
        append_field(output, b"to_chain", self.to_asset.chain.as_str().as_bytes());
        append_field(output, b"to_symbol", self.to_asset.symbol.as_bytes());
        append_field(output, b"amount", &self.amount.to_be_bytes());
        append_field(
            output,
            b"recipient_address",
            self.recipient_address.as_bytes(),
        );

        match &self.attribution {
            None => append_field(output, b"attribution", &[0]),
            Some(attribution) => {
                append_field(output, b"attribution", &[1]);
                append_field(
                    output,
                    b"attribution_business_id",
                    attribution.business_id.as_bytes(),
                );
                append_field(
                    output,
                    b"attribution_user_id",
                    attribution.user_id.as_bytes(),
                );
                append_field(
                    output,
                    b"attribution_timestamp",
                    &attribution.timestamp.to_be_bytes(),
                );
                append_field(
                    output,
                    b"attribution_expiration",
                    &attribution.expiration.to_be_bytes(),
                );
                append_field(output, b"attribution_nonce", &attribution.nonce);
                append_field(
                    output,
                    b"attribution_signature",
                    attribution.signature.as_bytes(),
                );

                let mut metadata: Vec<_> = attribution.metadata.iter().collect();
                metadata.sort_by(|(left_key, left_value), (right_key, right_value)| {
                    left_key
                        .cmp(right_key)
                        .then_with(|| left_value.cmp(right_value))
                });
                append_field_count(output, b"attribution_metadata", metadata.len());
                for (key, value) in metadata {
                    let mut entry = Vec::new();
                    append_field(&mut entry, b"key", key.as_bytes());
                    append_field(&mut entry, b"value", value.as_bytes());
                    append_field(output, b"attribution_metadata_entry", &entry);
                }
            }
        }
    }
}

/// The result of a signable intent preparation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapIntent {
    pub request: SwapRequest,
    pub signable_hash: Vec<u8>,
    pub rail_type: String,
    pub chain_context: Option<String>,
    pub fdc3_context: Option<Fdc3Context>,
}

impl SwapIntent {
    /// Returns the deterministic, domain-separated bytes signed for this
    /// intent.
    ///
    /// Intents with an FDC3 3.0 `fdc3.payment` context use version 2, which
    /// commits to the structured payment fields. Every other intent keeps the
    /// original version 1 encoding so existing signatures remain verifiable.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.canonical_bytes_v2().unwrap_or_else(|| {
            self.canonical_bytes_v1()
                .expect("non-payment contexts always have a version 1 encoding")
        })
    }

    /// Returns the original version 1 canonical encoding.
    ///
    /// Returns `None` for an `fdc3.payment` context: version 1 does not commit
    /// to the payment fields, so it must not be used for a new payment intent.
    pub fn canonical_bytes_v1(&self) -> Option<Vec<u8>> {
        if self.is_fdc3_payment() {
            return None;
        }

        let mut output = Vec::new();
        append_len_prefixed(&mut output, SWAP_INTENT_HASH_DOMAIN);
        output.push(SWAP_INTENT_HASH_VERSION);
        self.append_common_canonical_bytes(&mut output);

        match &self.fdc3_context {
            None => append_field(&mut output, b"fdc3_context", &[0]),
            Some(context) => {
                append_field(&mut output, b"fdc3_context", &[1]);
                append_field(
                    &mut output,
                    b"fdc3_context_type",
                    context.context_type.as_bytes(),
                );
                append_optional_string(&mut output, b"fdc3_name", context.name.as_deref());
                context.append_id_map(&mut output);
            }
        }

        Some(output)
    }

    /// Returns the version 2 canonical encoding for an `fdc3.payment` intent.
    pub fn canonical_bytes_v2(&self) -> Option<Vec<u8>> {
        let context = self.fdc3_context.as_ref()?;
        if !context.is_payment() {
            return None;
        }

        let mut output = Vec::new();
        append_len_prefixed(&mut output, SWAP_INTENT_HASH_DOMAIN);
        output.push(SWAP_INTENT_PAYMENT_HASH_VERSION);
        self.append_common_canonical_bytes(&mut output);
        append_field(&mut output, b"fdc3_payment", &[1]);
        context.append_payment_canonical_bytes(&mut output);
        Some(output)
    }

    fn append_common_canonical_bytes(&self, output: &mut Vec<u8>) {
        let mut request = Vec::new();
        self.request.append_canonical_bytes(&mut request);
        append_field(output, b"request", &request);
        append_field(output, b"rail_type", self.rail_type.as_bytes());
        append_optional_string(output, b"chain_context", self.chain_context.as_deref());
    }

    fn is_fdc3_payment(&self) -> bool {
        self.fdc3_context
            .as_ref()
            .is_some_and(Fdc3Context::is_payment)
    }

    /// Returns the SHA-256 commitment over the versioned canonical encoding.
    pub fn canonical_hash(&self) -> Vec<u8> {
        sha256(&self.canonical_bytes())
    }

    /// Returns the version 1 hash, for verifying pre-migration intents. Returns
    /// `None` for an `fdc3.payment` intent, which must use version 2.
    pub fn canonical_hash_v1(&self) -> Option<Vec<u8>> {
        self.canonical_bytes_v1().map(|bytes| sha256(&bytes))
    }

    /// Returns the version 2 hash for an `fdc3.payment` intent.
    pub fn canonical_hash_v2(&self) -> Option<Vec<u8>> {
        self.canonical_bytes_v2().map(|bytes| sha256(&bytes))
    }
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

fn append_len_prefixed(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_be_bytes());
    output.extend_from_slice(value);
}

fn append_field(output: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    append_len_prefixed(output, name);
    append_len_prefixed(output, value);
}

fn append_field_count(output: &mut Vec<u8>, name: &[u8], count: usize) {
    append_field(output, name, &(count as u64).to_be_bytes());
}

fn append_optional_string(output: &mut Vec<u8>, name: &[u8], value: Option<&str>) {
    match value {
        None => append_field(output, name, &[0]),
        Some(value) => {
            let mut encoded = Vec::new();
            encoded.push(1);
            append_len_prefixed(&mut encoded, value.as_bytes());
            append_field(output, name, &encoded);
        }
    }
}

fn append_optional_f64(output: &mut Vec<u8>, name: &[u8], value: Option<f64>) {
    match value {
        None => append_field(output, name, &[0]),
        Some(value) => {
            let mut encoded = Vec::new();
            encoded.push(1);
            encoded.extend_from_slice(&value.to_bits().to_be_bytes());
            append_field(output, name, &encoded);
        }
    }
}

fn append_optional_party(output: &mut Vec<u8>, name: &[u8], party: Option<&Fdc3Party>) {
    match party {
        None => append_field(output, name, &[0]),
        Some(party) => {
            let mut encoded = Vec::new();
            encoded.push(1);
            append_optional_string(&mut encoded, b"name", party.name.as_deref());
            append_field(&mut encoded, b"account", party.account.as_bytes());
            append_optional_string(&mut encoded, b"agent", party.agent.as_deref());
            append_field(output, name, &encoded);
        }
    }
}

/// The response from a swap execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapResponse {
    pub proof_envelope: Option<String>,
    pub transaction_id: String,
    pub status: String,
    pub estimated_arrival: u32,
    pub rail_used: String,
}

const MAX_FDC3_FIELD_BYTES: usize = 512;

/// A party in an FDC3 `fdc3.payment` context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Fdc3Party {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

impl Fdc3Party {
    pub fn account(account: &str) -> Self {
        Self {
            name: None,
            account: account.to_string(),
            agent: None,
        }
    }
}

/// FDC3 3.0 `fdc3.payment` context, aligned with ISO 20022 `pacs.008`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Fdc3Payment {
    #[serde(
        rename = "type",
        default = "default_payment_context_type",
        skip_serializing_if = "String::is_empty"
    )]
    pub context_type: String,
    #[serde(default)]
    pub id: std::collections::HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub amount: f64,
    pub currency: String,
    pub debtor: Fdc3Party,
    pub creditor: Fdc3Party,
    #[serde(
        default,
        rename = "networkRouting",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_routing: Option<std::collections::HashMap<String, String>>,
}

fn default_payment_context_type() -> String {
    FDC3_PAYMENT_CONTEXT_TYPE.to_string()
}

impl Fdc3Payment {
    pub fn new(
        amount: f64,
        currency: &str,
        debtor_account: &str,
        creditor_account: &str,
        uetr: &str,
    ) -> Self {
        let mut id = std::collections::HashMap::new();
        id.insert("UETR".to_string(), uetr.to_string());

        Self {
            context_type: FDC3_PAYMENT_CONTEXT_TYPE.to_string(),
            id,
            name: None,
            amount,
            currency: currency.to_string(),
            debtor: Fdc3Party::account(debtor_account),
            creditor: Fdc3Party::account(creditor_account),
            network_routing: None,
        }
    }

    /// Validates the standard `fdc3.payment` fields before signing.
    pub fn validate(&self) -> Result<(), String> {
        if self.context_type != FDC3_PAYMENT_CONTEXT_TYPE {
            return Err(format!("type must be {FDC3_PAYMENT_CONTEXT_TYPE}"));
        }
        if !self.amount.is_finite() || self.amount <= 0.0 {
            return Err("amount must be a finite positive number".to_string());
        }
        if self.currency.len() != 3 || !self.currency.bytes().all(|byte| byte.is_ascii_uppercase())
        {
            return Err("currency must be a three-letter uppercase ISO 4217 code".to_string());
        }
        if !self
            .id
            .iter()
            .any(|(key, value)| !key.trim().is_empty() && !value.trim().is_empty())
        {
            return Err("at least one payment identifier is required".to_string());
        }
        validate_fdc3_map("id", &self.id)?;
        if let Some(name) = &self.name {
            validate_fdc3_text("name", name)?;
        }
        validate_fdc3_party("debtor", &self.debtor)?;
        validate_fdc3_party("creditor", &self.creditor)?;
        if let Some(routing) = &self.network_routing {
            validate_fdc3_map("networkRouting", routing)?;
        }
        Ok(())
    }
}

/// FDC3 context exchange model.
///
/// The `id` map is retained for the legacy `conxian.settlement` extension and
/// FDC3 instrument identifiers. `fdc3.payment` contexts use the standard
/// top-level `amount`, `currency`, `debtor`, `creditor`, and `networkRouting`
/// fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Fdc3Context {
    #[serde(rename = "type")]
    pub context_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub id: std::collections::HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debtor: Option<Fdc3Party>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creditor: Option<Fdc3Party>,
    #[serde(
        default,
        rename = "networkRouting",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_routing: Option<std::collections::HashMap<String, String>>,
}

impl Fdc3Context {
    pub fn instrument(symbol: &str, chain: &str) -> Self {
        let mut id = std::collections::HashMap::new();
        id.insert("ticker".to_string(), symbol.to_string());
        id.insert("chain".to_string(), chain.to_string());

        Self {
            context_type: "fdc3.instrument".to_string(),
            name: Some(format!("{} on {}", symbol, chain)),
            id,
            amount: None,
            currency: None,
            debtor: None,
            creditor: None,
            network_routing: None,
        }
    }

    /// Creates a standard FDC3 3.0 `fdc3.payment` context.
    pub fn payment(payment: Fdc3Payment) -> Self {
        Self {
            context_type: FDC3_PAYMENT_CONTEXT_TYPE.to_string(),
            name: payment.name.clone(),
            id: payment.id.clone(),
            amount: Some(payment.amount),
            currency: Some(payment.currency.clone()),
            debtor: Some(payment.debtor.clone()),
            creditor: Some(payment.creditor.clone()),
            network_routing: payment.network_routing.clone(),
        }
    }

    /// Creates the legacy `conxian.settlement` extension. This remains only so
    /// pre-migration intents can be reconstructed and verified with version 1.
    pub fn legacy_settlement(amount: u128, asset: &str, recipient: &str) -> Self {
        let mut id = std::collections::HashMap::new();
        id.insert("amount".to_string(), amount.to_string());
        id.insert("asset".to_string(), asset.to_string());
        id.insert("recipient".to_string(), recipient.to_string());

        Self {
            context_type: LEGACY_SETTLEMENT_CONTEXT_TYPE.to_string(),
            name: Some("Settlement Intent".to_string()),
            id,
            amount: None,
            currency: None,
            debtor: None,
            creditor: None,
            network_routing: None,
        }
    }

    #[deprecated(note = "use Fdc3Context::payment with a standard fdc3.payment context")]
    pub fn settlement(amount: u128, asset: &str, recipient: &str) -> Self {
        Self::legacy_settlement(amount, asset, recipient)
    }

    pub fn is_payment(&self) -> bool {
        self.context_type == FDC3_PAYMENT_CONTEXT_TYPE
    }

    pub fn as_payment(&self) -> Option<Fdc3Payment> {
        if !self.is_payment() {
            return None;
        }

        Some(Fdc3Payment {
            context_type: self.context_type.clone(),
            id: self.id.clone(),
            name: self.name.clone(),
            amount: self.amount?,
            currency: self.currency.clone()?,
            debtor: self.debtor.clone()?,
            creditor: self.creditor.clone()?,
            network_routing: self.network_routing.clone(),
        })
    }

    /// Validates a payment context; non-payment contexts are left to their own
    /// semantics.
    pub fn validate(&self) -> Result<(), String> {
        if self.is_payment() {
            self.as_payment()
                .ok_or_else(|| "fdc3.payment context is missing required fields".to_string())?
                .validate()
        } else {
            Ok(())
        }
    }

    fn append_id_map(&self, output: &mut Vec<u8>) {
        let mut identifiers: Vec<_> = self.id.iter().collect();
        identifiers.sort_by(|(left_key, left_value), (right_key, right_value)| {
            left_key
                .cmp(right_key)
                .then_with(|| left_value.cmp(right_value))
        });
        append_field_count(output, b"fdc3_id", identifiers.len());
        for (key, value) in identifiers {
            let mut entry = Vec::new();
            append_field(&mut entry, b"key", key.as_bytes());
            append_field(&mut entry, b"value", value.as_bytes());
            append_field(output, b"fdc3_id_entry", &entry);
        }
    }

    fn append_payment_canonical_bytes(&self, output: &mut Vec<u8>) {
        append_field(output, b"fdc3_context_type", self.context_type.as_bytes());
        append_optional_string(output, b"fdc3_name", self.name.as_deref());
        self.append_id_map(output);
        append_optional_f64(output, b"fdc3_payment_amount", self.amount);
        append_optional_string(output, b"fdc3_payment_currency", self.currency.as_deref());
        append_optional_party(output, b"fdc3_payment_debtor", self.debtor.as_ref());
        append_optional_party(output, b"fdc3_payment_creditor", self.creditor.as_ref());

        match &self.network_routing {
            None => append_field(output, b"fdc3_payment_routing", &[0]),
            Some(routing) => {
                append_field(output, b"fdc3_payment_routing", &[1]);
                let mut entries: Vec<_> = routing.iter().collect();
                entries.sort_by(|(left_key, left_value), (right_key, right_value)| {
                    left_key
                        .cmp(right_key)
                        .then_with(|| left_value.cmp(right_value))
                });
                append_field_count(output, b"fdc3_payment_routing_entry_count", entries.len());
                for (key, value) in entries {
                    let mut entry = Vec::new();
                    append_field(&mut entry, b"key", key.as_bytes());
                    append_field(&mut entry, b"value", value.as_bytes());
                    append_field(output, b"fdc3_payment_routing_entry", &entry);
                }
            }
        }
    }
}

fn validate_fdc3_text(name: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    if value.len() > MAX_FDC3_FIELD_BYTES {
        return Err(format!(
            "{name} exceeds the {MAX_FDC3_FIELD_BYTES}-byte limit"
        ));
    }
    Ok(())
}

fn validate_fdc3_party(name: &str, party: &Fdc3Party) -> Result<(), String> {
    validate_fdc3_text(&format!("{name}.account"), &party.account)?;
    if let Some(value) = &party.name {
        validate_fdc3_text(&format!("{name}.name"), value)?;
    }
    if let Some(value) = &party.agent {
        validate_fdc3_text(&format!("{name}.agent"), value)?;
    }
    Ok(())
}

fn validate_fdc3_map(
    name: &str,
    map: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    for (key, value) in map {
        validate_fdc3_text(name, key)?;
        validate_fdc3_text(name, value)?;
    }
    Ok(())
}

/// FDC3 Intent Resolution result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fdc3IntentResult {
    pub intent: String,
    pub context: Fdc3Context,
    pub status: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn base_request(metadata: HashMap<String, String>) -> SwapRequest {
        SwapRequest {
            from_asset: AssetIdentifier {
                chain: Chain::BITCOIN,
                symbol: "BTC".to_string(),
            },
            to_asset: AssetIdentifier {
                chain: Chain::ETHEREUM,
                symbol: "ETH".to_string(),
            },
            amount: 100,
            recipient_address: "recipient".to_string(),
            attribution: Some(BusinessAttribution {
                business_id: "business".to_string(),
                user_id: "user".to_string(),
                timestamp: 10,
                expiration: 20,
                nonce: [7u8; 16],
                signature: "attribution-signature".to_string(),
                metadata,
            }),
        }
    }

    fn base_intent() -> SwapIntent {
        let mut metadata = HashMap::new();
        metadata.insert("zeta".to_string(), "last".to_string());
        metadata.insert("alpha".to_string(), "first".to_string());

        SwapIntent {
            request: base_request(metadata),
            signable_hash: Vec::new(),
            rail_type: "x402".to_string(),
            chain_context: Some("bitcoin-mainnet".to_string()),
            fdc3_context: Some(Fdc3Context::instrument("BTC", "BITCOIN")),
        }
    }

    fn payment_intent() -> SwapIntent {
        let mut intent = base_intent();
        intent.fdc3_context = Some(Fdc3Context::payment(Fdc3Payment::new(
            1000.0,
            "USD",
            "GB82WEST12345698765432",
            "US64SVBKUS6S3300958879",
            "97ed4827-7b6f-4491-a06f-b548d5a7512d",
        )));
        intent.signable_hash = intent.canonical_hash();
        intent
    }

    #[test]
    fn test_fdc3_context_creation() {
        let instrument = Fdc3Context::instrument("BTC", "BITCOIN");
        assert_eq!(instrument.context_type, "fdc3.instrument");
        assert_eq!(instrument.id.get("ticker").unwrap(), "BTC");

        let legacy = Fdc3Context::legacy_settlement(
            1000,
            "USDT",
            "0x52908400098527886E0F7030069857D2E4169EE7",
        );
        assert_eq!(legacy.context_type, "conxian.settlement");
        assert_eq!(legacy.id.get("amount").unwrap(), "1000");
        assert!(!legacy.is_payment());
    }

    #[test]
    fn payment_context_serializes_with_standard_top_level_fields() {
        let context = Fdc3Context::payment(Fdc3Payment::new(
            1000.0,
            "USD",
            "GB82WEST12345698765432",
            "US64SVBKUS6S3300958879",
            "97ed4827-7b6f-4491-a06f-b548d5a7512d",
        ));
        let value = serde_json::to_value(&context).unwrap();

        assert_eq!(value["type"], "fdc3.payment");
        assert_eq!(value["amount"], 1000.0);
        assert_eq!(value["currency"], "USD");
        assert_eq!(value["debtor"]["account"], "GB82WEST12345698765432");
        assert_eq!(value["creditor"]["account"], "US64SVBKUS6S3300958879");
        assert_eq!(value["id"]["UETR"], "97ed4827-7b6f-4491-a06f-b548d5a7512d");
        assert!(value.get("payment").is_none());
        assert!(context.validate().is_ok());
    }

    #[test]
    fn payment_context_deserializes_from_standard_json() {
        let json = r#"{
            "type": "fdc3.payment",
            "id": {"UETR": "97ed4827-7b6f-4491-a06f-b548d5a7512d"},
            "amount": 1000.0,
            "currency": "USD",
            "debtor": {"account": "GB82WEST12345698765432"},
            "creditor": {"account": "US64SVBKUS6S3300958879"}
        }"#;
        let context: Fdc3Context = serde_json::from_str(json).unwrap();

        assert!(context.is_payment());
        assert!(context.validate().is_ok());
        assert_eq!(context.as_payment().unwrap().amount, 1000.0);
        assert_eq!(context.creditor.unwrap().account, "US64SVBKUS6S3300958879");
    }

    #[test]
    fn payment_intent_uses_version_two_hash() {
        let intent = payment_intent();
        let v2 = intent.canonical_hash_v2().unwrap();

        assert_eq!(intent.canonical_hash(), v2);
        assert!(intent.canonical_hash_v1().is_none());
        assert!(intent.canonical_bytes_v1().is_none());
        let version_offset = 8 + SWAP_INTENT_HASH_DOMAIN.len();
        assert_eq!(
            intent.canonical_bytes_v2().unwrap()[version_offset],
            SWAP_INTENT_PAYMENT_HASH_VERSION
        );
    }

    #[test]
    fn payment_hash_commits_to_structured_payment_fields() {
        let base = payment_intent();
        let mut changed = base.clone();
        if let Some(context) = changed.fdc3_context.as_mut() {
            context.creditor.as_mut().unwrap().account = "GB33BUKB20201555555555".to_string();
        }

        assert_ne!(base.canonical_hash(), changed.canonical_hash());
    }

    #[test]
    fn legacy_settlement_hash_remains_version_one() {
        let mut intent = base_intent();
        intent.fdc3_context = Some(Fdc3Context::legacy_settlement(1000, "USDT", "recipient"));

        assert_eq!(intent.canonical_hash(), intent.canonical_hash_v1().unwrap());
        assert!(intent.canonical_hash_v2().is_none());
    }

    #[test]
    fn payment_validation_rejects_missing_or_invalid_fields() {
        let mut payment = Fdc3Payment::new(
            1000.0,
            "USD",
            "GB82WEST12345698765432",
            "US64SVBKUS6S3300958879",
            "uetr",
        );
        assert!(payment.validate().is_ok());

        payment.creditor.account.clear();
        assert!(payment.validate().is_err());

        let mut payment = Fdc3Payment::new(
            1000.0,
            "USD",
            "GB82WEST12345698765432",
            "US64SVBKUS6S3300958879",
            "uetr",
        );
        payment.currency = "USDT".to_string();
        assert!(payment.validate().is_err());

        let mut payment = Fdc3Payment::new(
            1000.0,
            "USD",
            "GB82WEST12345698765432",
            "US64SVBKUS6S3300958879",
            "uetr",
        );
        payment.amount = 0.0;
        assert!(payment.validate().is_err());
    }

    #[test]
    fn canonical_hash_is_independent_of_map_insertion_order() {
        let mut first_metadata = HashMap::new();
        first_metadata.insert("alpha".to_string(), "first".to_string());
        first_metadata.insert("zeta".to_string(), "last".to_string());

        let mut second_metadata = HashMap::new();
        second_metadata.insert("zeta".to_string(), "last".to_string());
        second_metadata.insert("alpha".to_string(), "first".to_string());

        let mut first = base_intent();
        first.request = base_request(first_metadata);

        let mut second = base_intent();
        second.request = base_request(second_metadata);
        if let Some(context) = second.fdc3_context.as_mut() {
            let mut reversed_id = HashMap::new();
            reversed_id.insert("ticker".to_string(), "BTC".to_string());
            reversed_id.insert("chain".to_string(), "BITCOIN".to_string());
            context.id = reversed_id;
        }

        assert_eq!(first.canonical_bytes(), second.canonical_bytes());
        assert_eq!(first.canonical_hash(), second.canonical_hash());
    }

    #[test]
    fn canonical_hash_changes_for_rail_and_dispatch_context_mutations() {
        let base = base_intent();
        let base_hash = base.canonical_hash();

        let mut rail_changed = base.clone();
        rail_changed.rail_type = "wormhole".to_string();
        assert_ne!(base_hash, rail_changed.canonical_hash());

        let mut chain_context_changed = base.clone();
        chain_context_changed.chain_context = Some("bitcoin-testnet".to_string());
        assert_ne!(base_hash, chain_context_changed.canonical_hash());

        let mut fdc3_changed = base;
        fdc3_changed.fdc3_context = Some(Fdc3Context::instrument("ETH", "ETHEREUM"));
        assert_ne!(base_hash, fdc3_changed.canonical_hash());
    }

    #[test]
    fn legacy_request_only_hash_is_not_the_complete_intent_hash() {
        let intent = base_intent();

        assert_ne!(
            intent.request.get_hash_bytes(),
            intent.canonical_hash(),
            "request-only hashes must not authenticate a complete SwapIntent"
        );
    }
}
