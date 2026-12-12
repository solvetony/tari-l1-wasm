// Copyright 2026 The Tari Project
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
// disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
// following disclaimer in the documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
// products derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
// INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
// USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! WASM-facing multi-party vault sweep surface.
//!
//! Private member keys, per-round nonce scalars, output masks and sender-offset shares stay inside
//! these opaque types. JS only ever sees public transcript messages.

use std::str::FromStr;

use blake2::{Blake2b, Digest, digest::consts::U32};
use serde_json::{Value, json};
use tari_common::configuration::Network;
use tari_common_types::{
    tari_address::TariAddress,
    types::{
        CompressedCommitment, CompressedPublicKey, CompressedSignature, FixedHash, PrivateKey,
        UncompressedPublicKey, WalletMessageSchnorrSignature,
    },
};
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_script::CompressedCheckSigSchnorrSignature;
use tari_transaction_components::transaction_components::{Transaction, TransactionOutput};
use tari_utilities::{ByteArray, hex::Hex};
use wasm_bindgen::prelude::*;

use super::{
    RecipientDhProof, VaultPolicy,
    round::{
        VaultCommitment, VaultReveal, VaultRound,
        sweep::{MaskCommitments, MaskNonces, VaultPartial},
    },
};
use crate::{hashing::blake2b_256_hex, wallet::vault_recipient_output_hash};

fn js_err<E: std::fmt::Display>(context: &str, err: E) -> String {
    format!("{context}: {err}")
}

fn fail(msg: &str) -> String {
    msg.to_string()
}


fn parse_network(network: &str) -> Result<Network, String> {
    Network::from_str(network).map_err(|e| js_err("invalid network", e))
}

fn parse_fixed_hex(field: &str, hex: &str) -> Result<FixedHash, String> {
    if hex.len() != 64 {
        return Err(fail("invalid hash length"));
    }
    FixedHash::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_key_hex(field: &str, hex: &str) -> Result<PrivateKey, String> {
    if hex.len() != 64 {
        return Err(fail("invalid key length"));
    }
    PrivateKey::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_pub_hex(field: &str, hex: &str) -> Result<UncompressedPublicKey, String> {
    if hex.len() != 64 {
        return Err(fail("invalid public key length"));
    }
    UncompressedPublicKey::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_compressed_pub_hex(field: &str, hex: &str) -> Result<CompressedPublicKey, String> {
    if hex.len() != 64 {
        return Err(fail("invalid public key length"));
    }
    CompressedPublicKey::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_commitment_hex(field: &str, hex: &str) -> Result<CompressedCommitment, String> {
    if hex.len() != 64 {
        return Err(fail("invalid commitment length"));
    }
    CompressedCommitment::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_u64(field: &str, value: &Value) -> Result<u64, String> {
    match value {
        Value::String(s) => s.parse::<u64>().map_err(|e| js_err(field, e)),
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| fail("amount must be an unsigned integer")),
        _ => Err(fail("amount must be a string or number")),
    }
}

fn request_hash(bytes: &[u8]) -> [u8; 32] {
    Blake2b::<U32>::digest(bytes).into()
}

pub(crate) fn fingerprint(public: &CompressedPublicKey) -> String {
    blake2b_256_hex(public.as_bytes())[..8].to_string()
}

fn wallet_sig_to_json(sig: &WalletMessageSchnorrSignature) -> Value {
    json!({
        "nonceHex": sig.get_public_nonce().to_hex(),
        "signatureHex": sig.get_signature().to_hex(),
    })
}

fn wallet_sig_from_json(value: &Value) -> Result<WalletMessageSchnorrSignature, String> {
    let nonce = parse_pub_hex(
        "signature nonce",
        value
            .get("nonceHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing signature nonce"))?,
    )?;
    let scalar = parse_key_hex(
        "signature scalar",
        value
            .get("signatureHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing signature scalar"))?,
    )?;
    Ok(WalletMessageSchnorrSignature::new(nonce, scalar))
}

fn check_sig_to_json(sig: &CompressedCheckSigSchnorrSignature) -> Value {
    json!({
        "nonceHex": sig.get_compressed_public_nonce().to_hex(),
        "signatureHex": sig.get_signature().to_hex(),
    })
}

fn check_sig_from_json(value: &Value) -> Result<CompressedCheckSigSchnorrSignature, String> {
    let nonce = parse_compressed_pub_hex(
        "gate nonce",
        value
            .get("nonceHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing gate nonce"))?,
    )?;
    let scalar = parse_key_hex(
        "gate scalar",
        value
            .get("signatureHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing gate scalar"))?,
    )?;
    Ok(CompressedCheckSigSchnorrSignature::new(nonce, scalar))
}

fn compressed_sig_to_json(sig: &CompressedSignature) -> Value {
    json!({
        "nonceHex": sig.get_compressed_public_nonce().to_hex(),
        "signatureHex": sig.get_signature().to_hex(),
    })
}

fn compressed_sig_from_json(value: &Value) -> Result<CompressedSignature, String> {
    let nonce = parse_compressed_pub_hex(
        "partial nonce",
        value
            .get("nonceHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing partial nonce"))?,
    )?;
    let scalar = parse_key_hex(
        "partial scalar",
        value
            .get("signatureHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing partial scalar"))?,
    )?;
    Ok(CompressedSignature::new(nonce, scalar))
}

fn commitment_to_json(commitment: &VaultCommitment) -> Value {
    json!({
        "contextHex": commitment.context.to_hex(),
        "hashHex": commitment.hash.to_hex(),
        "signature": wallet_sig_to_json(&commitment.signature),
    })
}

fn commitment_from_json(value: &Value) -> Result<VaultCommitment, String> {
    Ok(VaultCommitment {
        context: parse_fixed_hex(
            "commitment context",
            value
                .get("contextHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing commitment context"))?,
        )?,
        hash: parse_fixed_hex(
            "commitment hash",
            value
                .get("hashHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing commitment hash"))?,
        )?,
        signature: wallet_sig_from_json(
            value
                .get("signature")
                .ok_or_else(|| fail("missing commitment signature"))?,
        )?,
    })
}

fn reveal_to_json(reveal: &VaultReveal) -> Value {
    json!({
        "senderOffsetHex": reveal.sender_offset.to_hex(),
        "scriptNonceHex": reveal.script_nonce.to_hex(),
        "metadataNonceHex": reveal.metadata_nonce.to_hex(),
        "dhShareHex": reveal.dh_share.to_hex(),
        "dhProof": {
            "generatorNonceHex": reveal.dh_proof.generator_nonce.to_hex(),
            "viewNonceHex": reveal.dh_proof.view_nonce.to_hex(),
            "responseHex": reveal.dh_proof.response.to_hex(),
        },
    })
}

fn reveal_from_json(value: &Value) -> Result<VaultReveal, String> {
    let proof = value.get("dhProof").ok_or_else(|| fail("missing DH proof"))?;
    Ok(VaultReveal {
        sender_offset: parse_pub_hex(
            "sender offset",
            value
                .get("senderOffsetHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing sender offset"))?,
        )?,
        script_nonce: parse_pub_hex(
            "script nonce",
            value
                .get("scriptNonceHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing script nonce"))?,
        )?,
        metadata_nonce: parse_pub_hex(
            "metadata nonce",
            value
                .get("metadataNonceHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing metadata nonce"))?,
        )?,
        dh_share: parse_pub_hex(
            "DH share",
            value
                .get("dhShareHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing DH share"))?,
        )?,
        dh_proof: RecipientDhProof {
            generator_nonce: parse_pub_hex(
                "DH generator nonce",
                proof
                    .get("generatorNonceHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("missing DH generator nonce"))?,
            )?,
            view_nonce: parse_pub_hex(
                "DH view nonce",
                proof
                    .get("viewNonceHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("missing DH view nonce"))?,
            )?,
            response: parse_key_hex(
                "DH response",
                proof
                    .get("responseHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("missing DH response"))?,
            )?,
        },
    })
}

fn partial_to_json(partial: &VaultPartial) -> Value {
    json!({
        "approval": wallet_sig_to_json(&partial.approval),
        "script": compressed_sig_to_json(&partial.script),
        "metadata": compressed_sig_to_json(&partial.metadata),
        "pairedOffsetHex": partial.paired_offset.to_hex(),
    })
}

fn partial_from_json(value: &Value) -> Result<VaultPartial, String> {
    Ok(VaultPartial {
        approval: wallet_sig_from_json(
            value
                .get("approval")
                .ok_or_else(|| fail("missing approval"))?,
        )?,
        script: compressed_sig_from_json(
            value.get("script").ok_or_else(|| fail("missing script share"))?,
        )?,
        metadata: compressed_sig_from_json(
            value
                .get("metadata")
                .ok_or_else(|| fail("missing metadata share"))?,
        )?,
        paired_offset: parse_key_hex(
            "paired offset",
            value
                .get("pairedOffsetHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing paired offset"))?,
        )?,
    })
}

fn parse_members(members_value: &[Value]) -> Result<[CompressedPublicKey; 3], String> {
    if members_value.len() != 3 {
        return Err(fail("policy requires exactly three members"));
    }
    let mut members: [CompressedPublicKey; 3] = std::array::from_fn(|_| CompressedPublicKey::default());
    for (index, member) in members_value.iter().enumerate() {
        let hex = match member {
            Value::String(hex) => hex.as_str(),
            Value::Object(_) => member
                .get("publicKeyHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing member public key"))?,
            _ => return Err(fail("invalid member entry")),
        };
        members[index] = parse_compressed_pub_hex("member public key", hex)?;
    }
    Ok(members)
}

pub(crate) fn parse_policy_record(record: &str) -> Result<VaultPolicy, String> {
    if record.len() > 64 * 1024 {
        return Err(fail("policy record too large"));
    }
    let value: Value = serde_json::from_str(record).map_err(|e| js_err("invalid policy record", e))?;
    let network = parse_network(
        value
            .get("network")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing policy network"))?,
    )?;
    let members = parse_members(
        value
            .get("members")
            .and_then(Value::as_array)
            .ok_or_else(|| fail("missing policy members"))?,
    )?;
    let proofs_value = value
        .get("proofs")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("missing policy proofs"))?;
    if proofs_value.len() != 3 {
        return Err(fail("policy requires exactly three proofs"));
    }
    let mut proofs: [WalletMessageSchnorrSignature; 3] =
        std::array::from_fn(|_| WalletMessageSchnorrSignature::default());
    for (index, proof) in proofs_value.iter().enumerate() {
        proofs[index] = wallet_sig_from_json(proof)?;
    }
    VaultPolicy::enroll(network, members, &proofs).ok_or_else(|| fail("policy enrollment rejected"))
}

struct SessionFields {
    network: Option<String>,
    policy_id: FixedHash,
    quorum: [usize; 2],
    attempt: FixedHash,
    input: TransactionOutput,
    recipient: TariAddress,
    amount: u64,
    fee: u64,
    masks: MaskCommitments,
}

fn session_fields(value: &Value) -> Result<SessionFields, String> {
    let network = value
        .get("network")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    let policy_id = parse_fixed_hex(
        "session policy",
        value
            .get("policyIdHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing session policy id"))?,
    )?;
    let quorum_value = value
        .get("quorum")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("missing session quorum"))?;
    if quorum_value.len() != 2 {
        return Err(fail("session quorum must be two indices"));
    }
    let quorum = [
        quorum_value[0]
            .as_u64()
            .ok_or_else(|| fail("invalid quorum index"))? as usize,
        quorum_value[1]
            .as_u64()
            .ok_or_else(|| fail("invalid quorum index"))? as usize,
    ];
    let attempt = parse_fixed_hex(
        "session attempt",
        value
            .get("attemptHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing session attempt"))?,
    )?;
    let input: TransactionOutput = serde_json::from_value(
        value
            .get("input")
            .cloned()
            .ok_or_else(|| fail("missing session input"))?,
    )
    .map_err(|e| js_err("invalid session input", e))?;
    let recipient = TariAddress::from_base58(
        value
            .get("recipient")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing session recipient"))?,
    )
    .map_err(|e| js_err("invalid session recipient", e))?;
    let amount = parse_u64(
        "session amount",
        value
            .get("amountMicro")
            .ok_or_else(|| fail("missing session amount"))?,
    )?;
    let fee = parse_u64(
        "session fee",
        value.get("feeMicro").ok_or_else(|| fail("missing session fee"))?,
    )?;
    let masks = MaskCommitments {
        input: parse_commitment_hex(
            "input mask commitment",
            value
                .get("maskInputHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing input mask commitment"))?,
        )?,
        output: parse_commitment_hex(
            "output mask commitment",
            value
                .get("maskOutputHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing output mask commitment"))?,
        )?,
    };
    Ok(SessionFields {
        network,
        policy_id,
        quorum,
        attempt,
        input,
        recipient,
        amount,
        fee,
        masks,
    })
}

fn build_round(policy: &VaultPolicy, fields: &SessionFields) -> Result<VaultRound, String> {
    if fields.policy_id != *policy.id() {
        return Err(fail("session does not match policy"));
    }
    if let Some(network) = &fields.network {
        if network != policy.network().as_key_str() {
            return Err(fail("session network mismatch"));
        }
    }
    if fields.recipient.network() != policy.network() {
        return Err(fail("recipient network mismatch"));
    }
    if policy.quorum(fields.quorum).is_none() {
        return Err(fail("invalid session quorum"));
    }
    VaultRound::new(
        policy.clone(),
        fields.quorum,
        fields.attempt,
        fields.input.clone(),
        fields.recipient.clone(),
        fields.amount,
        fields.fee,
        fields.masks.clone(),
    )
    .ok_or_else(|| fail("invalid session terms"))
}

fn receipt_from_json(value: &Value) -> Result<WalletMessageSchnorrSignature, String> {
    wallet_sig_from_json(value)
}

type ReplayCache = std::collections::HashMap<[u8; 32], String>;

enum SignerState {
    Idle,
    Committed(super::round::CommittedSigner),
    Revealed(super::round::RevealedSigner),
    Approved(super::round::ApprovedSigner),
    Signed,
}

/// Per-signer round state. Nonces stay internal; member secrets can be explicitly exported for backup.
#[wasm_bindgen]
pub struct WasmVaultSigner {
    network: Network,
    key: PrivateKey,
    public: CompressedPublicKey,
    policy: Option<VaultPolicy>,
    member: usize,
    state: SignerState,
    cache: ReplayCache,
    input_mask: Option<PrivateKey>,
}

impl WasmVaultSigner {
    fn replay(
        &mut self,
        operation: &str,
        request: &str,
        produce: impl FnOnce(&mut Self) -> Result<String, String>,
    ) -> Result<String, String> {
        let hash = request_hash(&[operation.as_bytes(), request.as_bytes()].concat());
        if let Some(response) = self.cache.get(&hash) {
            return Ok(response.clone());
        }
        let response = produce(self)?;
        self.cache.insert(hash, response.clone());
        Ok(response)
    }

    fn require_policy(&self) -> Result<&VaultPolicy, String> {
        self.policy.as_ref().ok_or_else(|| fail("signer not bound"))
    }

    fn parse_session(&self, session_json: &str) -> Result<(SessionFields, VaultRound), String> {
        if session_json.len() > 256 * 1024 {
            return Err(fail("session too large"));
        }
        let value: Value =
            serde_json::from_str(session_json).map_err(|e| js_err("invalid session", e))?;
        let fields = session_fields(&value)?;
        let policy = self.require_policy()?;
        let round = build_round(policy, &fields)?;
        Ok((fields, round))
    }
}

#[wasm_bindgen]
impl WasmVaultSigner {
    /// Generates an independent member key. The secret stays inside this object.
    #[wasm_bindgen(constructor)]
    pub fn new(network: &str) -> Result<WasmVaultSigner, String> {
        let network = parse_network(network)?;
        let key = PrivateKey::random(&mut rand::rng());
        let public = CompressedPublicKey::from_secret_key(&key);
        Ok(WasmVaultSigner {
            network,
            key,
            public,
            policy: None,
            member: 0,
            state: SignerState::Idle,
            cache: ReplayCache::new(),
            input_mask: None,
        })
    }

    /// Restores a member key previously exported for sealed backup only.
    #[wasm_bindgen(js_name = fromSecretKeyHex)]
    pub fn from_secret_key_hex(network: &str, secret: &str) -> Result<WasmVaultSigner, String> {
        let network = parse_network(network)?;
        let key = parse_key_hex("member secret", secret)?;
        if key == PrivateKey::default() {
            return Err(fail("secret key must not be zero"));
        }
        let public = CompressedPublicKey::from_secret_key(&key);
        Ok(WasmVaultSigner {
            network,
            key,
            public,
            policy: None,
            member: 0,
            state: SignerState::Idle,
            cache: ReplayCache::new(),
            input_mask: None,
        })
    }

    /// Exports the member secret for sealed backup. Do not leave this value in JS state.
    #[wasm_bindgen(js_name = exportSecretKeyHex)]
    pub fn export_secret_key_hex(&self) -> String {
        self.key.to_hex()
    }

    /// Member public key encoded as compressed Ristretto hex.
    #[wasm_bindgen(getter, js_name = publicKeyHex)]
    pub fn public_key_hex(&self) -> String {
        self.public.to_hex()
    }

    /// Eight-character key fingerprint for display, not proof of identity.
    #[wasm_bindgen(getter, js_name = fingerprint)]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public)
    }

    /// Network this signer is bound to.
    #[wasm_bindgen(getter, js_name = network)]
    pub fn network(&self) -> String {
        self.network.as_key_str().to_string()
    }

    /// Signs a proof of possession over the policy enrollment id.
    #[wasm_bindgen(js_name = enrollmentProof)]
    pub fn enrollment_proof(&self, members_json: &str) -> Result<String, String> {
        let value: Value =
            serde_json::from_str(members_json).map_err(|e| js_err("invalid members", e))?;
        let members = parse_members(
            value
                .as_array()
                .ok_or_else(|| fail("members must be an array"))?,
        )?;
        let id = VaultPolicy::enrollment_id(self.network, &members);
        let signature = WalletMessageSchnorrSignature::sign(&self.key, id.as_bytes(), &mut rand::rng())
            .map_err(|e| js_err("enrollment proof failed", e))?;
        Ok(wallet_sig_to_json(&signature).to_string())
    }

    /// Binds this signer to a verified policy record and member slot.
    #[wasm_bindgen]
    pub fn bind(&mut self, policy_record: &str, member_index: u32) -> Result<String, String> {
        let policy = parse_policy_record(policy_record)?;
        if policy.network() != self.network {
            return Err(fail("policy network mismatch"));
        }
        if member_index >= 3 {
            return Err(fail("member index out of range"));
        }
        let expected = policy.members()[member_index as usize]
            .to_public_key()
            .map_err(|e| js_err("member key", e))?;
        if expected != UncompressedPublicKey::from_secret_key(&self.key) {
            return Err(fail("member key does not match policy slot"));
        }
        let id = policy.id().to_hex();
        self.policy = Some(policy);
        self.member = member_index as usize;
        self.state = SignerState::Idle;
        self.cache.clear();
        Ok(id)
    }

    /// Round 1: produce the signing commitment. Idempotent for identical request bytes.
    #[wasm_bindgen(js_name = beginRound)]
    pub fn begin_round(&mut self, session_json: &str) -> Result<String, String> {
        self.replay("begin_round", session_json, |this| {
            if !matches!(this.state, SignerState::Idle) {
                return Err(fail("round already started"));
            }
            let (_, round) = this.parse_session(session_json)?;
            let member_key = round.policy().members()[this.member]
                .to_public_key()
                .map_err(|e| js_err("member", e))?;
            if member_key != UncompressedPublicKey::from_secret_key(&this.key) {
                return Err(fail("member key mismatch"));
            }
            let committed = round
                .commit(this.member, this.key.clone())
                .ok_or_else(|| fail("commit rejected"))?;
            let response = commitment_to_json(&committed.commitment()).to_string();
            this.state = SignerState::Committed(committed);
            Ok(response)
        })
    }

    /// Round 2: open the commitment after both commitments are collected.
    #[wasm_bindgen(js_name = reveal)]
    pub fn reveal(&mut self, commitments_json: &str) -> Result<String, String> {
        self.replay("reveal", commitments_json, |this| {
            let value: Value = serde_json::from_str(commitments_json)
                .map_err(|e| js_err("invalid commitments", e))?;
            let items = value
                .as_array()
                .ok_or_else(|| fail("commitments must be an array"))?;
            if items.len() != 2 {
                return Err(fail("expected two commitments"));
            }
            let commitments = [
                commitment_from_json(&items[0])?,
                commitment_from_json(&items[1])?,
            ];
            let state = std::mem::replace(&mut this.state, SignerState::Idle);
            let SignerState::Committed(committed) = state else {
                this.state = state;
                return Err(fail("signer has not committed"));
            };
            // `reveal` consumes the commitment; a rejected reveal burns the one-time nonces.
            let revealed = committed
                .reveal(commitments)
                .ok_or_else(|| fail("commitment reveal rejected"))?;
            let response = reveal_to_json(&revealed.public_shares()).to_string();
            this.state = SignerState::Revealed(revealed);
            Ok(response)
        })
    }

    /// Independently reviews the proposed sweep. Returns display data only.
    #[wasm_bindgen]
    pub fn review(&self, session_json: &str, proposal_json: &str) -> Result<String, String> {
        let (_, round) = self.parse_session(session_json)?;
        let proposal: Transaction = serde_json::from_str(proposal_json)
            .map_err(|e| js_err("invalid proposal", e))?;
        let input_mask = self.input_mask.as_ref().ok_or_else(|| fail("input mask not imported"))?;
        let review = round.review(&proposal, input_mask).ok_or_else(|| fail("review rejected"))?;
        let [output] = proposal.body.outputs().as_slice() else {
            return Err(fail("proposal must contain one output"));
        };
        let [input] = proposal.body.inputs().as_slice() else {
            return Err(fail("proposal must contain one input"));
        };
        let [kernel] = proposal.body.kernels().as_slice() else {
            return Err(fail("proposal must contain one kernel"));
        };
        Ok(json!({
            "network": self.network.as_key_str(),
            "policyIdHex": round.policy().id().to_hex(),
            "quorum": round.quorum_pair(),
            "recipient": round.recipient().to_base58(),
            "amountMicro": round.amount().to_string(),
            "feeMicro": round.fee().to_string(),
            "inputHashHex": round.input().hash().to_hex(),
            "sessionIdHex": review.session_id().to_hex(),
            "outputHashHex": vault_recipient_output_hash(output.clone()).to_hex(),
            "kernelHashHex": kernel.hash().to_hex(),
            "proposalInputHashHex": input.output_hash().to_hex(),
        })
        .to_string())
    }

    /// Imports the vault input commitment mask (deposit record). Stays inside this object.
    #[wasm_bindgen(js_name = importInputMask)]
    pub fn import_input_mask(&mut self, mask_hex: &str) -> Result<(), String> {
        let mask = parse_key_hex("input mask", mask_hex)?;
        if mask == PrivateKey::default() {
            return Err(fail("input mask must not be zero"));
        }
        self.input_mask = Some(mask);
        Ok(())
    }

    /// Approves the reviewed proposal and produces the TariScript gate signature.
    #[wasm_bindgen]
    pub fn approve(
        &mut self,
        proposal_json: &str,
        receipt_json: &str,
        reveals_json: &str,
    ) -> Result<String, String> {
        let request = json!([proposal_json, receipt_json, reveals_json]).to_string();
        self.replay("approve", &request, |this| {
            let proposal: Transaction = serde_json::from_str(proposal_json)
                .map_err(|e| js_err("invalid proposal", e))?;
            let receipt: Value =
                serde_json::from_str(receipt_json).map_err(|e| js_err("invalid receipt", e))?;
            let receipt = receipt_from_json(&receipt)?;
            let reveals_value: Value =
                serde_json::from_str(reveals_json).map_err(|e| js_err("invalid reveals", e))?;
            let reveals_items = reveals_value
                .as_array()
                .ok_or_else(|| fail("reveals must be an array"))?;
            if reveals_items.len() != 2 {
                return Err(fail("expected two reveals"));
            }
            let reveals = [
                reveal_from_json(&reveals_items[0])?,
                reveal_from_json(&reveals_items[1])?,
            ];
            let input_mask = this
                .input_mask
                .clone()
                .ok_or_else(|| fail("input mask not imported"))?;
            let state = std::mem::replace(&mut this.state, SignerState::Idle);
            let SignerState::Revealed(revealed) = state else {
                this.state = state;
                return Err(fail("signer has not revealed"));
            };
            // `approve` consumes the revealed state; rejection burns the one-time nonces.
            let approved = revealed
                .approve(&reveals, &proposal, &input_mask, &receipt)
                .ok_or_else(|| fail("approval rejected"))?;
            let response = check_sig_to_json(&approved.gate_signature()).to_string();
            this.state = SignerState::Approved(approved);
            Ok(response)
        })
    }

    /// Produces the script/metadata partial. Consumes the signer's one-time nonces.
    #[wasm_bindgen]
    pub fn sign(&mut self, gates_json: &str) -> Result<String, String> {
        self.replay("sign", gates_json, |this| {
            let value: Value =
                serde_json::from_str(gates_json).map_err(|e| js_err("invalid gates", e))?;
            let items = value
                .as_array()
                .ok_or_else(|| fail("gates must be an array"))?;
            if items.len() != 2 {
                return Err(fail("expected two gates"));
            }
            let gates = [check_sig_from_json(&items[0])?, check_sig_from_json(&items[1])?];
            let state = std::mem::replace(&mut this.state, SignerState::Idle);
            let SignerState::Approved(approved) = state else {
                this.state = state;
                return Err(fail("signer has not approved"));
            };
            // `sign` consumes the approved state and the one-time nonces.
            let partial = approved
                .sign(&gates)
                .ok_or_else(|| fail("partial signature rejected"))?;
            let response = partial_to_json(&partial).to_string();
            this.state = SignerState::Signed;
            Ok(response)
        })
    }
}

/// Coordinator-side state: holds one-time mask nonces and assembles the final transaction.
#[wasm_bindgen]
pub struct WasmVaultAssembler {
    policy: VaultPolicy,
    round: VaultRound,
    nonces: Option<MaskNonces>,
    input_mask: Option<PrivateKey>,
    cache: ReplayCache,
}

#[wasm_bindgen]
impl WasmVaultAssembler {
    /// Creates a sweep session and binds the one-time mask nonces inside this object.
    #[wasm_bindgen(constructor)]
    pub fn new(
        policy_record: &str,
        quorum_json: &str,
        attempt_hex: &str,
        input_json: &str,
        recipient: &str,
        amount_micro: u64,
        fee_micro: u64,
    ) -> Result<WasmVaultAssembler, String> {
        let policy = parse_policy_record(policy_record)?;
        let quorum_value: Value =
            serde_json::from_str(quorum_json).map_err(|e| js_err("invalid quorum", e))?;
        let quorum_items = quorum_value
            .as_array()
            .ok_or_else(|| fail("quorum must be an array"))?;
        if quorum_items.len() != 2 {
            return Err(fail("quorum must be two indices"));
        }
        let quorum = [
            quorum_items[0]
                .as_u64()
                .ok_or_else(|| fail("invalid quorum index"))? as usize,
            quorum_items[1]
                .as_u64()
                .ok_or_else(|| fail("invalid quorum index"))? as usize,
        ];
        let attempt = parse_fixed_hex("attempt", attempt_hex)?;
        let input: TransactionOutput =
            serde_json::from_str(input_json).map_err(|e| js_err("invalid input", e))?;
        let recipient = TariAddress::from_base58(recipient)
            .map_err(|e| js_err("invalid recipient", e))?;
        let nonces = MaskNonces::fresh();
        let masks = nonces.commitments();
        let round = VaultRound::new(
            policy.clone(),
            quorum,
            attempt,
            input,
            recipient,
            amount_micro,
            fee_micro,
            masks,
        )
        .ok_or_else(|| fail("invalid sweep session"))?;
        Ok(WasmVaultAssembler {
            policy,
            round,
            nonces: Some(nonces),
            input_mask: None,
            cache: ReplayCache::new(),
        })
    }

    /// Session JSON for the signers. Includes only public mask commitments.
    #[wasm_bindgen(js_name = sessionJson)]
    pub fn session_json(&self) -> Result<String, String> {
        Ok(json!({
            "kind": "outruna-tari-vault-session-v1",
            "network": self.policy.network().as_key_str(),
            "policyIdHex": self.policy.id().to_hex(),
            "quorum": self.round.quorum_pair(),
            "attemptHex": self.round.attempt().to_hex(),
            "input": serde_json::to_value(self.round.input()).map_err(|e| js_err("input", e))?,
            "recipient": self.round.recipient().to_base58(),
            "amountMicro": self.round.amount().to_string(),
            "feeMicro": self.round.fee().to_string(),
            "maskInputHex": self.round.masks().input.to_hex(),
            "maskOutputHex": self.round.masks().output.to_hex(),
        })
        .to_string())
    }

    /// Imports the vault input commitment mask. Stays inside this object.
    #[wasm_bindgen(js_name = importInputMask)]
    pub fn import_input_mask(&mut self, mask_hex: &str) -> Result<(), String> {
        let mask = parse_key_hex("input mask", mask_hex)?;
        if mask == PrivateKey::default() {
            return Err(fail("input mask must not be zero"));
        }
        self.input_mask = Some(mask);
        Ok(())
    }

    /// Builds the proposed sweep from both reveals.
    #[wasm_bindgen]
    pub fn propose(&self, reveals_json: &str, commitments_json: &str) -> Result<String, String> {
        let reveals_value: Value =
            serde_json::from_str(reveals_json).map_err(|e| js_err("invalid reveals", e))?;
        let reveals_items = reveals_value
            .as_array()
            .ok_or_else(|| fail("reveals must be an array"))?;
        if reveals_items.len() != 2 {
            return Err(fail("expected two reveals"));
        }
        let reveals = [reveal_from_json(&reveals_items[0])?, reveal_from_json(&reveals_items[1])?];
        let commitments_value: Value =
            serde_json::from_str(commitments_json).map_err(|e| js_err("invalid commitments", e))?;
        let commitment_items = commitments_value
            .as_array()
            .ok_or_else(|| fail("commitments must be an array"))?;
        if commitment_items.len() != 2 {
            return Err(fail("expected two commitments"));
        }
        let commitments = [
            commitment_from_json(&commitment_items[0])?,
            commitment_from_json(&commitment_items[1])?,
        ];
        let input_mask = self
            .input_mask
            .as_ref()
            .ok_or_else(|| fail("input mask not imported"))?;
        let proposal = self
            .round
            .propose(&commitments, &reveals, input_mask)
            .ok_or_else(|| fail("propose rejected"))?;
        Ok(serde_json::to_string(&proposal).map_err(|e| js_err("proposal", e))?)
    }

    /// Rotation: sweep the vault input to a new policy-script UTXO.
    /// Returns `{ proposalJson, newInputMaskHex, newPolicyIdHex }`.
    #[wasm_bindgen(js_name = proposeRotation)]
    pub fn propose_rotation(
        &self,
        reveals_json: &str,
        commitments_json: &str,
        new_policy_record: &str,
    ) -> Result<String, String> {
        let new_policy = parse_policy_record(new_policy_record)?;
        if new_policy.id() == self.policy.id() {
            return Err(fail("rotation requires a different policy"));
        }
        let reveals_value: Value =
            serde_json::from_str(reveals_json).map_err(|e| js_err("invalid reveals", e))?;
        let reveals_items = reveals_value
            .as_array()
            .ok_or_else(|| fail("reveals must be an array"))?;
        if reveals_items.len() != 2 {
            return Err(fail("expected two reveals"));
        }
        let reveals = [reveal_from_json(&reveals_items[0])?, reveal_from_json(&reveals_items[1])?];
        let commitments_value: Value =
            serde_json::from_str(commitments_json).map_err(|e| js_err("invalid commitments", e))?;
        let commitment_items = commitments_value
            .as_array()
            .ok_or_else(|| fail("commitments must be an array"))?;
        if commitment_items.len() != 2 {
            return Err(fail("expected two commitments"));
        }
        let commitments = [
            commitment_from_json(&commitment_items[0])?,
            commitment_from_json(&commitment_items[1])?,
        ];
        let input_mask = self
            .input_mask
            .as_ref()
            .ok_or_else(|| fail("input mask not imported"))?;
        let (proposal, new_mask) = self
            .round
            .propose_rotation(&commitments, &reveals, input_mask, &new_policy)
            .ok_or_else(|| fail("rotation propose rejected"))?;
        Ok(json!({
            "proposalJson": serde_json::to_string(&proposal).map_err(|e| js_err("proposal", e))?,
            "newInputMaskHex": new_mask.to_hex(),
            "newPolicyIdHex": new_policy.id().to_hex(),
        })
        .to_string())
    }

    /// Validates a single-input vault transaction against the policy and consensus rules at this height.
    #[wasm_bindgen(js_name = validateFinal)]
    pub fn validate_final(record: &str, transaction: &str, height: u64) -> Result<(), String> {
        let policy = parse_policy_record(record)?;
        let tx: Transaction = serde_json::from_str(transaction).map_err(|e| js_err("transaction", e))?;
        let [input] = tx.body.inputs().as_slice() else {
            return Err(fail("expected one vault input"));
        };
        if tx.body.outputs().len() != 1 || tx.body.kernels().len() != 1 ||
            input.script().ok() != policy.script().ok().as_ref()
        {
            return Err(fail("invalid vault sweep"));
        }
        VaultRound::validate(&policy, &tx, height).ok_or_else(|| fail("invalid final transaction"))
    }

    /// Verifies partials and assembles a validated transaction. Consumes the mask nonces.
    #[wasm_bindgen]
    pub fn finalize(
        &mut self,
        proposal_json: &str,
        receipt_json: &str,
        gates_json: &str,
        partials_json: &str,
        reveals_json: &str,
        commitments_json: &str,
        height: u64,
    ) -> Result<String, String> {
        let request = json!([
            proposal_json, receipt_json, gates_json, partials_json, reveals_json, commitments_json, height
        ])
        .to_string();
        let hash = request_hash(request.as_bytes());
        if let Some(response) = self.cache.get(&hash) {
            return Ok(response.clone());
        }
        let nonces = self.nonces.take().ok_or_else(|| fail("assembler already finalized"))?;
        let result = (|| -> Result<String, String> {
            let proposal: Transaction = serde_json::from_str(proposal_json)
                .map_err(|e| js_err("invalid proposal", e))?;
            let receipt = receipt_from_json(
                &serde_json::from_str::<Value>(receipt_json)
                    .map_err(|e| js_err("invalid receipt", e))?,
            )?;
            let gates_value: Value =
                serde_json::from_str(gates_json).map_err(|e| js_err("invalid gates", e))?;
            let gates_items = gates_value
                .as_array()
                .ok_or_else(|| fail("gates must be an array"))?;
            if gates_items.len() != 2 {
                return Err(fail("expected two gates"));
            }
            let gates = [check_sig_from_json(&gates_items[0])?, check_sig_from_json(&gates_items[1])?];
            let partials_value: Value =
                serde_json::from_str(partials_json).map_err(|e| js_err("invalid partials", e))?;
            let partials_items = partials_value
                .as_array()
                .ok_or_else(|| fail("partials must be an array"))?;
            if partials_items.len() != 2 {
                return Err(fail("expected two partials"));
            }
            let partials = [
                partial_from_json(&partials_items[0])?,
                partial_from_json(&partials_items[1])?,
            ];
            let reveals_value: Value =
                serde_json::from_str(reveals_json).map_err(|e| js_err("invalid reveals", e))?;
            let reveals_items = reveals_value
                .as_array()
                .ok_or_else(|| fail("reveals must be an array"))?;
            if reveals_items.len() != 2 {
                return Err(fail("expected two reveals"));
            }
            let reveals = [
                reveal_from_json(&reveals_items[0])?,
                reveal_from_json(&reveals_items[1])?,
            ];
            let commitments_value: Value = serde_json::from_str(commitments_json)
                .map_err(|e| js_err("invalid commitments", e))?;
            let commitment_items = commitments_value
                .as_array()
                .ok_or_else(|| fail("commitments must be an array"))?;
            if commitment_items.len() != 2 {
                return Err(fail("expected two commitments"));
            }
            let commitments = [
                commitment_from_json(&commitment_items[0])?,
                commitment_from_json(&commitment_items[1])?,
            ];
            let input_mask = self
                .input_mask
                .as_ref()
                .ok_or_else(|| fail("input mask not imported"))?;
            let tx = self
                .round
                .finalize(
                    &commitments,
                    &reveals,
                    proposal,
                    input_mask,
                    &receipt,
                    &gates,
                    &partials,
                    nonces,
                    height,
                )
                .ok_or_else(|| fail("finalize rejected"))?;
            Ok(serde_json::to_string(&tx).map_err(|e| js_err("transaction", e))?)
        })();
        match result {
            Ok(response) => {
                self.cache.insert(hash, response.clone());
                Ok(response)
            }
            Err(err) => Err(err),
        }
    }

    /// Independently recomputes the session id from reviewed proposal bytes.
    #[wasm_bindgen(js_name = reviewSessionId)]
    pub fn review_session_id(
        &self,
        proposal_json: &str,
        input_mask_hex: &str,
    ) -> Result<String, String> {
        let proposal: Transaction = serde_json::from_str(proposal_json)
            .map_err(|e| js_err("invalid proposal", e))?;
        let input_mask = parse_key_hex("input mask", input_mask_hex)?;
        let review = self
            .round
            .review(&proposal, &input_mask)
            .ok_or_else(|| fail("review rejected"))?;
        Ok(review.session_id().to_hex())
    }
}

#[cfg(test)]
#[path = "wasm/tests.rs"]
mod tests;
