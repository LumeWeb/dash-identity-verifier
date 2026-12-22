//! Read-only, proof-enabled Platform fetches. Every function takes an `&Sdk` so the same code
//! paths are exercised by mock tests and by the live server. Nothing here is cached: each call
//! performs a fresh (proof-verified) fetch. Quorum keys are cached inside the SDK's context
//! provider, which is the only cacheable state.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_sdk::{
    dpp::{
        data_contract::accessors::v0::DataContractV0Getters,
        identity::{
            accessors::IdentityGettersV0, identity_public_key::contract_bounds::ContractBounds,
            IdentityPublicKey, KeyID,
        },
        platform_value::Value,
        prelude::{DataContract, Identifier, Identity},
    },
    drive::query::{WhereClause, WhereOperator},
    platform::{
        identity_keys_remaining_budgets::IdentityKeysRemainingBudgetsQuery, Document,
        DocumentQuery, Fetch, FetchMany,
    },
    Sdk,
};
use serde::Serialize;

use crate::error::VerifierError;

/// Hex-encode arbitrary bytes for the API contract (stable, lowercase).
pub fn bytes_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hex-encode a Platform identifier for the API contract (stable, lowercase).
pub fn identifier_hex(id: &Identifier) -> String {
    bytes_hex(id.as_slice())
}

pub fn parse_identifier(raw: &str) -> Result<Identifier, VerifierError> {
    Identifier::from_string_unknown_encoding(raw)
        .map_err(|e| VerifierError::InvalidIdentifier(format!("{raw:?}: {e}")))
}

#[derive(Debug, Serialize)]
pub struct IdentityDto {
    pub identity_id: String,
    pub revision: u64,
}

/// Fetch an identity (proof-enabled) and report its id + revision. 404 when absent.
pub async fn get_identity(sdk: &Sdk, raw_id: &str) -> Result<IdentityDto, VerifierError> {
    let id = parse_identifier(raw_id)?;
    let identity = Identity::fetch(sdk, id)
        .await?
        .ok_or(VerifierError::NotFound("identity"))?;
    Ok(IdentityDto {
        identity_id: identifier_hex(&id),
        revision: identity.revision(),
    })
}

#[derive(Debug, Serialize)]
pub struct KeyDto {
    pub key_id: KeyID,
    pub purpose: String,
    pub security_level: String,
    pub key_type: String,
    pub read_only: bool,
    pub disabled_at: Option<u64>,
    /// Only present on protocol-v1 keys.
    pub expires_at: Option<u64>,
    /// Total budget of a v1 key; remaining budget lives in Drive (see `get_budget`).
    pub total_budget: Option<u64>,
    /// Contract bound of the key: a single object or `null` when unbounded. Ids inside are
    /// lowercase hex (we normalize Platform's bs58 serde output). Shapes are pinned by
    /// `contract_bounds_json_shape_is_pinned` below.
    pub contract_bounds: Option<serde_json::Value>,
    /// Hex of the key's raw material (`data` field). For ECDSA_SECP256K1 this is the 33-byte
    /// compressed public key — compare against a recovered signer pubkey. For BLS12_381 it is the
    /// 48-byte G2 point; HASH160-type keys carry digests, not pubkeys.
    pub public_key: String,
}

/// Fetch an identity and extract one of its public keys. 404 when the identity or key is absent.
pub async fn get_key(sdk: &Sdk, raw_id: &str, key_id: KeyID) -> Result<KeyDto, VerifierError> {
    let id = parse_identifier(raw_id)?;
    let identity = Identity::fetch(sdk, id)
        .await?
        .ok_or(VerifierError::NotFound("identity"))?;
    let key = identity
        .get_public_key_by_id(key_id)
        .ok_or(VerifierError::NotFound("key"))?;
    Ok(key_dto(key_id, key))
}

/// Map one Platform public key to the API's JSON shape. Shared by get_key and list_keys so
/// both endpoints render keys identically.
pub fn key_dto(key_id: KeyID, key: &IdentityPublicKey) -> KeyDto {
    let (
        purpose,
        security_level,
        key_type,
        read_only,
        disabled_at,
        expires_at,
        total_budget,
        bounds,
        key_data,
    ) = match key {
        IdentityPublicKey::V0(k) => (
            k.purpose.to_string(),
            k.security_level.to_string(),
            k.key_type.to_string(),
            k.read_only,
            k.disabled_at,
            None,
            None,
            k.contract_bounds.clone(),
            k.data.0.as_slice(),
        ),
        IdentityPublicKey::V1(k) => (
            k.purpose.to_string(),
            k.security_level.to_string(),
            k.key_type.to_string(),
            k.read_only,
            k.disabled_at,
            k.expires_at,
            k.total_budget,
            k.contract_bounds.clone(),
            k.data.0.as_slice(),
        ),
    };

    KeyDto {
        key_id,
        purpose,
        security_level,
        key_type,
        read_only,
        disabled_at,
        expires_at,
        total_budget,
        contract_bounds: bounds.as_ref().map(bounds_json),
        public_key: bytes_hex(key_data),
    }
}

/// Every public key of an identity, in ascending key-id order, disabled keys included.
///
/// Completeness is structural: Platform returns the identity's full key set with the identity
/// state, so this listing never pages or truncates. Consumers that must classify keys by
/// material (e.g. App Connect session-key verification) match against `public_key` bytes —
/// or their hash160 for HASH160-type registrations — instead of guessing key ids, which the
/// platform allocates as highest-existing-id-plus-one and therefore cannot be derived from a
/// public key.
#[derive(Debug, Serialize)]
pub struct KeysDto {
    pub identity_id: String,
    pub keys: Vec<KeyDto>,
}

/// List all public keys of an identity. 404 when the identity is absent; an identity with no
/// keys is impossible on Platform, but the endpoint degrades to an empty list if ever seen.
pub async fn list_keys(sdk: &Sdk, raw_id: &str) -> Result<KeysDto, VerifierError> {
    let id = parse_identifier(raw_id)?;
    let identity = Identity::fetch(sdk, id)
        .await?
        .ok_or(VerifierError::NotFound("identity"))?;
    match identity {
        Identity::V0(inner) => Ok(KeysDto {
            identity_id: identifier_hex(&id),
            keys: inner
                .public_keys
                .iter()
                .map(|(key_id, key)| key_dto(*key_id, key))
                .collect(),
        }),
    }
}

/// Map a key's contract bound to the API's JSON shape. Platform serializes ids as bs58;
/// we normalize to lowercase hex so every id in our responses has one encoding.
fn bounds_json(b: &ContractBounds) -> serde_json::Value {
    match b {
        ContractBounds::SingleContract { id } => serde_json::json!({
            "$type": "singleContract",
            "id": identifier_hex(id),
        }),
        ContractBounds::SingleContractDocumentType {
            id,
            document_type_name,
        } => serde_json::json!({
            "$type": "documentType",
            "id": identifier_hex(id),
            "documentTypeName": document_type_name,
        }),
        ContractBounds::ContractGroup { id } => serde_json::json!({
            "$type": "contractGroup",
            "id": identifier_hex(id),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_bounds_json_shape_is_pinned() {
        let id = Identifier::from_bytes(&[1u8; 32]).expect("valid identifier");
        let hex = identifier_hex(&id);
        assert_eq!(
            bounds_json(&ContractBounds::SingleContract { id }),
            serde_json::json!({"$type": "singleContract", "id": hex})
        );
        assert_eq!(
            bounds_json(&ContractBounds::SingleContractDocumentType {
                id,
                document_type_name: "doc".to_string(),
            }),
            serde_json::json!({"$type": "documentType", "id": hex, "documentTypeName": "doc"})
        );
        assert_eq!(
            bounds_json(&ContractBounds::ContractGroup { id }),
            serde_json::json!({"$type": "contractGroup", "id": hex})
        );
    }
}

#[derive(Debug, Serialize)]
pub struct BudgetDto {
    pub identity_id: String,
    pub key_id: KeyID,
    /// `null` when Drive reports no remaining budget for this key: either the key is unbudgeted
    /// or Drive does not know it — the underlying query cannot distinguish the two. Pair with
    /// `KeyDto.total_budget` to decide: a budgeted key (total_budget present) with null remaining
    /// must be treated as unverifiable (fail closed).
    pub remaining_budget: Option<u64>,
}

/// Fetch the remaining signing budget for one key of an identity (a Drive proof query).
pub async fn get_budget(
    sdk: &Sdk,
    raw_id: &str,
    key_id: KeyID,
) -> Result<BudgetDto, VerifierError> {
    let id = parse_identifier(raw_id)?;
    let query = IdentityKeysRemainingBudgetsQuery {
        identity_id: id,
        key_ids: vec![key_id],
    };
    let budgets =
        dash_sdk::platform::identity_keys_remaining_budgets::IdentityKeysRemainingBudgets::fetch(
            sdk, query,
        )
        .await?
        .ok_or(VerifierError::NotFound("budgets"))?;

    // RetrievedObjects maps each requested key to Option<remaining credits>.
    let remaining = budgets.get(&key_id).copied();
    Ok(BudgetDto {
        identity_id: identifier_hex(&id),
        key_id,
        remaining_budget: remaining.flatten(),
    })
}

#[derive(Debug, Serialize)]
pub struct NameDto {
    pub name: String,
    pub owner_identity_id: String,
}

/// Resolve a DPNS name to its owner identity. 404 when the name is unregistered or contested
/// in a way that has no settled owner (fail closed).
pub async fn resolve_name(sdk: &Sdk, name: &str) -> Result<NameDto, VerifierError> {
    let owner = sdk
        .resolve_dpns_name_to_identity(name)
        .await?
        .ok_or(VerifierError::NotFound("name"))?;
    Ok(NameDto {
        name: name.to_string(),
        owner_identity_id: identifier_hex(&owner),
    })
}

// ---------------------------------------------------------------------------
// Generic document queries (proof-enabled, generic by design)
//
// No app-specific logic lives here: the caller supplies contract id, document
// type, equality filters and a limit. This exists so a plugin can poll Platform documents
// (e.g. wallet responses in a system contract) without this oracle ever growing an
// app-branded surface.
// ---------------------------------------------------------------------------

/// Default page size for document queries.
pub const DEFAULT_DOCUMENTS_LIMIT: u32 = 20;
/// Hard cap on `limit`, mirroring Drive's own default query limit (100).
pub const MAX_DOCUMENTS_LIMIT: u32 = 100;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 (RFC 4648, padded). Hand-rolled so the dependency surface stays as pinned.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | (chunk.get(2).copied().unwrap_or(0) as u32);
        out.push(char::from(B64_ALPHABET[((n >> 18) as usize) & 63]));
        out.push(char::from(B64_ALPHABET[((n >> 12) as usize) & 63]));
        match chunk.len() {
            1 => out.push_str("=="),
            2 => {
                out.push(char::from(B64_ALPHABET[((n >> 6) as usize) & 63]));
                out.push('=');
            }
            _ => {
                out.push(char::from(B64_ALPHABET[((n >> 6) as usize) & 63]));
                out.push(char::from(B64_ALPHABET[(n as usize) & 63]));
            }
        }
    }
    out
}

/// Strict standard-base64 decode. Rejects non-alphabet characters, misplaced or excess padding,
/// wrong length and non-canonical trailing bits (ambiguous encodings fail closed).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 || bytes[..bytes.len() - pad].contains(&b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for &ch in bytes.iter().take(bytes.len() - pad) {
        let v: u32 = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'a'..=b'z' => (ch - b'a' + 26) as u32,
            b'0'..=b'9' => (ch - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    if nbits != 0 && (acc & ((1u32 << nbits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

/// Map a Platform `Value` to our JSON contract: byte arrays → standard base64 (what wallets and
/// JS SDKs emit for byteArray fields), identifiers → lowercase hex (our one-encoding rule),
/// everything else keeps its natural JSON type. `Value` is `#[non_exhaustive]`: unmappable or
/// unknown variants fail closed instead of being silently mangled.
pub fn platform_value_to_json(value: &Value) -> Result<serde_json::Value, VerifierError> {
    match value {
        Value::Null => Ok(serde_json::Value::Null),
        Value::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        Value::Text(s) => Ok(serde_json::Value::String(s.clone())),
        Value::U64(n) => Ok(serde_json::Value::Number((*n).into())),
        Value::I64(n) => Ok(serde_json::Value::Number((*n).into())),
        Value::U32(n) => Ok(serde_json::Value::Number((*n as u64).into())),
        Value::I32(n) => Ok(serde_json::Value::Number((*n as i64).into())),
        Value::U16(n) => Ok(serde_json::Value::Number((*n as u64).into())),
        Value::I16(n) => Ok(serde_json::Value::Number((*n as i64).into())),
        Value::U8(n) => Ok(serde_json::Value::Number((*n as u64).into())),
        Value::I8(n) => Ok(serde_json::Value::Number((*n as i64).into())),
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .ok_or_else(|| VerifierError::Internal("non-finite float in document data".into())),
        Value::Bytes(b) => Ok(serde_json::Value::String(base64_encode(b))),
        Value::Bytes20(b) => Ok(serde_json::Value::String(base64_encode(b))),
        Value::Bytes32(b) => Ok(serde_json::Value::String(base64_encode(b))),
        Value::Bytes36(b) => Ok(serde_json::Value::String(base64_encode(b))),
        Value::Identifier(h) => Ok(serde_json::Value::String(bytes_hex(h))),
        Value::EnumU8(v) => Ok(serde_json::Value::Array(
            v.iter()
                .map(|b| serde_json::Value::Number((*b as u64).into()))
                .collect(),
        )),
        Value::EnumString(v) => Ok(serde_json::Value::Array(
            v.iter()
                .map(|s| serde_json::Value::String(s.clone()))
                .collect(),
        )),
        Value::Array(v) => {
            let mut items = Vec::with_capacity(v.len());
            for item in v {
                items.push(platform_value_to_json(item)?);
            }
            Ok(serde_json::Value::Array(items))
        }
        Value::Map(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (key, value) in entries {
                let key = match key {
                    Value::Text(k) => k.clone(),
                    other => {
                        return Err(VerifierError::Internal(format!(
                            "non-string map key in document data: {other:?}"
                        )));
                    }
                };
                map.insert(key, platform_value_to_json(value)?);
            }
            Ok(serde_json::Value::Object(map))
        }
        // 128-bit integers have no exact JSON number representation; fail closed.
        Value::U128(_) | Value::I128(_) => Err(VerifierError::Internal(
            "128-bit platform values are not representable in JSON".into(),
        )),
        other => Err(VerifierError::Internal(format!(
            "unmapped platform value variant in document data: {other:?}"
        ))),
    }
}

fn properties_to_json(
    properties: &BTreeMap<String, Value>,
) -> Result<serde_json::Value, VerifierError> {
    let mut map = serde_json::Map::with_capacity(properties.len());
    for (key, value) in properties {
        map.insert(key.clone(), platform_value_to_json(value)?);
    }
    Ok(serde_json::Value::Object(map))
}

#[derive(Debug, Serialize)]
pub struct DocumentDto {
    /// Document id, lowercase hex.
    pub id: String,
    /// Owning identity id, lowercase hex.
    pub owner_id: String,
    /// The document's properties under our encoding rules (byte arrays base64; see
    /// `platform_value_to_json`).
    pub data: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct DocumentsDto {
    pub contract_id: String,
    pub document_type: String,
    /// Sorted by owner id ascending (hex compares in byte order); deterministic across calls.
    pub documents: Vec<DocumentDto>,
    /// True when the result reached `limit`: more matches may exist. Never treat a truncated
    /// result as complete.
    pub truncated: bool,
}

fn document_owner_hex(doc: &Document) -> String {
    match doc {
        Document::V0(v0) => identifier_hex(&v0.owner_id),
    }
}

/// Pure shaping step (no SDK calls): sort proved rows by owner id and flag truncation.
fn shape_documents(
    mut rows: Vec<(Identifier, Document)>,
    limit: u32,
) -> Result<(Vec<DocumentDto>, bool), VerifierError> {
    rows.sort_by_key(|row| document_owner_hex(&row.1));
    let mut documents = Vec::with_capacity(rows.len());
    for (id, doc) in &rows {
        let data = match doc {
            Document::V0(v0) => properties_to_json(&v0.properties)?,
        };
        documents.push(DocumentDto {
            id: identifier_hex(id),
            owner_id: document_owner_hex(doc),
            data,
        });
    }
    let truncated = (documents.len() as u32) >= limit;
    Ok((documents, truncated))
}

/// Parse the `filter` query parameter: a flat JSON object of ANDed equality conditions.
/// Scalars map by JSON type (string → text, integer → i64/u64, float → f64, boolean → bool);
/// `{"$base64": "..."}` maps to raw bytes for byteArray schema fields (e.g. an App Connect
/// request hash). Anything else → 400 invalid_request (fail closed on ambiguous input).
pub fn parse_filter(raw: Option<&str>) -> Result<Vec<(String, Value)>, VerifierError> {
    let raw = match raw {
        None | Some("") => return Ok(Vec::new()),
        Some(s) => s,
    };
    let parsed: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| VerifierError::InvalidRequest(format!("filter is not valid JSON: {e}")))?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| VerifierError::InvalidRequest("filter must be a JSON object".into()))?;
    let mut clauses = Vec::with_capacity(obj.len());
    for (field, value) in obj {
        clauses.push((
            field.clone(),
            filter_value(value)
                .map_err(|e| VerifierError::InvalidRequest(format!("filter[{field:?}]: {e}")))?,
        ));
    }
    Ok(clauses)
}

fn filter_value(v: &serde_json::Value) -> Result<Value, String> {
    if let Some(s) = v.as_str() {
        return Ok(Value::Text(s.to_string()));
    }
    if let Some(b) = v.as_bool() {
        return Ok(Value::Bool(b));
    }
    if let Some(n) = v.as_i64() {
        return Ok(Value::I64(n));
    }
    if let Some(n) = v.as_u64() {
        return Ok(Value::U64(n));
    }
    if let Some(f) = v.as_f64() {
        return Ok(Value::Float(f));
    }
    if let Some(obj) = v.as_object() {
        if obj.len() == 1 {
            if let Some(enc) = obj.get("$base64").and_then(|x| x.as_str()) {
                let bytes = base64_decode(enc).ok_or("invalid base64 in $base64 wrapper")?;
                return Ok(Value::Bytes(bytes));
            }
        }
    }
    Err(
        "unsupported filter value: use a string, number, boolean, or {\"$base64\": \"...\"}"
            .to_string(),
    )
}

/// Proof-enabled document query against any data contract (generic; no app-specific surface).
/// Empty result is 200 with an empty list (proved absence), never 404; only a missing contract
/// or unknown document type is 404. No cursor pagination in v1: `truncated` tells the caller
/// more may exist.
pub async fn list_documents(
    sdk: &Sdk,
    raw_contract_id: &str,
    document_type: &str,
    filter: Vec<(String, Value)>,
    limit: u32,
) -> Result<DocumentsDto, VerifierError> {
    let contract_id = parse_identifier(raw_contract_id)?;
    let contract = DataContract::fetch(sdk, contract_id)
        .await?
        .ok_or(VerifierError::NotFound("data contract"))?;
    if !contract.has_document_type_for_name(document_type) {
        return Err(VerifierError::NotFound("document type"));
    }
    let mut query = DocumentQuery::new(Arc::new(contract), document_type)
        .map_err(|e| VerifierError::Internal(format!("document query build: {e}")))?;
    for (field, value) in filter {
        query.where_clauses.push(WhereClause {
            field,
            operator: WhereOperator::Equal,
            value,
        });
    }
    query.limit = limit;
    let rows = Document::fetch_many(sdk, query).await?;
    // Truncation reflects what Platform returned for `limit`, not what survived proof
    // shaping — rows dropped during shaping must not hide that more matches exist.
    let truncated = (rows.len() as u32) >= limit;
    let proved: Vec<(Identifier, Document)> = rows
        .into_iter()
        .filter_map(|(id, doc)| doc.map(|doc| (id, doc)))
        .collect();
    let (documents, _) = shape_documents(proved, limit)?;
    Ok(DocumentsDto {
        contract_id: identifier_hex(&contract_id),
        document_type: document_type.to_string(),
        documents,
        truncated,
    })
}

#[cfg(test)]
mod documents_tests {
    use super::*;
    use dash_sdk::dpp::document::DocumentV0;
    use serde_json::json;

    #[test]
    fn base64_codec_is_pinned() {
        // RFC 4648 vectors.
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode(""), Some(Vec::new()));
        assert_eq!(base64_decode("Zg=="), Some(vec![0x66]));
        assert_eq!(base64_decode("Zm8="), Some(vec![b'f', b'o']));
        assert_eq!(base64_decode("Zm9v"), Some(vec![b'f', b'o', b'o']));
        // Round-trip on a 20-byte hash-shaped value (App Connect request-hash case).
        let h = [7u8; 20];
        assert_eq!(base64_decode(&base64_encode(&h)), Some(h.to_vec()));
        // Rejections: bad length, misplaced padding, non-alphabet, excess padding, non-canonical bits.
        assert_eq!(base64_decode("Zg="), None);
        assert_eq!(base64_decode("Z=9v"), None);
        assert_eq!(base64_decode("Z!9v"), None);
        assert_eq!(base64_decode("===="), None);
        assert_eq!(base64_decode("+7=="), None);
    }

    #[test]
    fn platform_value_json_encoding_is_pinned() {
        assert_eq!(
            platform_value_to_json(&Value::Text("dash".into())).unwrap(),
            json!("dash")
        );
        assert_eq!(
            platform_value_to_json(&Value::Bool(true)).unwrap(),
            json!(true)
        );
        assert_eq!(
            platform_value_to_json(&Value::Null).unwrap(),
            serde_json::Value::Null
        );
        assert_eq!(platform_value_to_json(&Value::I64(-5)).unwrap(), json!(-5));
        assert_eq!(platform_value_to_json(&Value::U64(7)).unwrap(), json!(7));
        assert_eq!(
            platform_value_to_json(&Value::Float(1.5)).unwrap(),
            json!(1.5)
        );
        // Byte arrays → base64 (our wire rule for byteArray fields).
        assert_eq!(
            platform_value_to_json(&Value::Bytes20([9u8; 20])).unwrap(),
            json!(base64_encode(&[9u8; 20]))
        );
        // Identifiers → lowercase hex.
        let hash = [3u8; 32];
        assert_eq!(
            platform_value_to_json(&Value::Identifier(hash)).unwrap(),
            json!(bytes_hex(&hash))
        );
        // Arrays and maps recurse.
        assert_eq!(
            platform_value_to_json(&Value::Array(vec![Value::U8(3)])).unwrap(),
            json!([3])
        );
        assert_eq!(
            platform_value_to_json(&Value::Map(vec![(Value::Text("k".into()), Value::U8(1))]))
                .unwrap(),
            json!({"k": 1})
        );
        // Fail closed on non-finite floats and 128-bit ints.
        assert!(platform_value_to_json(&Value::Float(f64::NAN)).is_err());
        assert!(platform_value_to_json(&Value::U128(1)).is_err());
    }

    #[test]
    fn filter_parsing_pins_values_and_rejections() {
        assert!(parse_filter(None).unwrap().is_empty());
        assert!(parse_filter(Some("")).unwrap().is_empty());
        let clauses =
            parse_filter(Some(r#"{"appEphemeralPubKeyHash": {"$base64": "AQID"}}"#)).unwrap();
        assert_eq!(clauses.len(), 1);
        assert_eq!(clauses[0].0, "appEphemeralPubKeyHash");
        assert_eq!(clauses[0].1, Value::Bytes(vec![1, 2, 3]));
        let mixed = parse_filter(Some(r#"{"a": "x", "b": 42, "c": true}"#)).unwrap();
        assert_eq!(mixed.len(), 3);
        // Rejections fail closed with invalid_request (400).
        for bad in [
            "not json",
            "[1,2]",
            r#"{"a": null}"#,
            r#"{"a": {"$hex": "00"}}"#,
        ] {
            let err = parse_filter(Some(bad)).unwrap_err();
            assert!(
                matches!(err, VerifierError::InvalidRequest(_)),
                "accepted {bad:?}"
            );
            assert_eq!(err.code(), "invalid_request");
            assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn document_shaping_sorts_by_owner_and_flags_truncation() {
        let id_a = Identifier::from_bytes(&[1u8; 32]).expect("valid identifier");
        let id_b = Identifier::from_bytes(&([2u8; 32])).expect("valid identifier");
        let owner_hi = Identifier::from_bytes(&[9u8; 32]).expect("valid identifier");
        let owner_lo = Identifier::from_bytes(&[3u8; 32]).expect("valid identifier");
        let doc_hi = Document::V0(DocumentV0 {
            id: id_a,
            owner_id: owner_hi,
            ..Default::default()
        });
        let doc_lo = Document::V0(DocumentV0 {
            id: id_b,
            owner_id: owner_lo,
            ..Default::default()
        });
        // Rows arrive in document-id order (BTreeMap); owners descend — output must sort by owner.
        let rows = vec![(id_a, doc_hi.clone()), (id_b, doc_lo)];
        let (docs, truncated) = shape_documents(rows, 3).unwrap();
        assert_eq!(docs[0].owner_id, identifier_hex(&owner_lo));
        assert_eq!(docs[1].owner_id, identifier_hex(&owner_hi));
        assert_eq!(docs[0].id, identifier_hex(&id_b));
        // Fewer results than the limit → complete.
        assert!(!truncated);
        // Reaching the limit flags truncation (more may exist — conservative by design).
        let (_, truncated) = shape_documents(vec![(id_a, doc_hi)], 1).unwrap();
        assert!(truncated);
    }
}
