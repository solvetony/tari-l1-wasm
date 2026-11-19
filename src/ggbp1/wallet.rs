// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

//! GGBP-1 v3 balance proofs from this wallet's own outputs.
//!
//! The vendored reference (`super::core`) proves over witnesses it is handed. This module is the
//! wallet side that the reference left out: it fills those witnesses from real `WalletOutput`s
//! without any secret crossing into JavaScript, following `docs/GGBP1_GHOST_GATE_HANDOFF.md` and
//! `docs/ggbp1/SCRIPT_KEY_DESIGN.md` in tari-l1-wallet-ui.
//!
//! JavaScript sees exactly three things: a per-origin subject *public* key, a public preview of
//! which outputs a proof would disclose, and the final canonical `GGBP1R` v3 response bytes. There
//! is no "sign these bytes" entry point: every signed byte string is built here from the parsed
//! challenge and the selected outputs.
//!
//! Encodings this module defines (the reference fixes only the response):
//! - challenge: `"GGBP1" ‖ 0x03 ‖ network ‖ genesis_hash ‖ origin_hash ‖ gate_id ‖
//!   le64(gate_configuration_version) ‖ subject_id ‖ subject_authentication_public_key ‖
//!   le64(threshold_micro_xtm) ‖ nonce ‖ le64(expires_at_unix_seconds) ‖
//!   commitment_generator_fingerprint`, exactly 223 bytes. It is the prefix of the signed
//!   `challenge_message`, before the output count.
//! - `origin_hash = SHA-256("GGBP1/origin" ‖ origin)`, where `origin` is the ASCII serialised origin
//!   (`https://host[:port]`, lowercase, no path or trailing slash).
//! - `network` is Tari's network byte and `genesis_hash` the height-0 block hash of that network.

use blake2::{digest::consts::U64, Blake2b};
use sha2::{Digest, Sha256};
use tari_common::configuration::Network;
use tari_common_types::types::PrivateKey;
use tari_crypto::{
    hash_domain,
    hashing::DomainSeparatedHasher,
    keys::{PublicKey, SecretKey},
    ristretto::{RistrettoPublicKey, RistrettoSecretKey},
};
use tari_script::Opcode;
use tari_transaction_components::{
    key_manager::{
        KeyManager, SecretTransactionKeyManagerInterface, TariKeyId, TransactionKeyManagerInterface,
    },
    transaction_components::{covenants::Covenant, OutputType, WalletOutput},
};
use tari_utilities::{hex::Hex, ByteArray};
use wasm_bindgen::prelude::*;

use super::core::{
    expected_commitment_generator_fingerprint, prove_synthetic, verify_synthetic, Ggbp1Challenge,
    Ggbp1Error, Ggbp1WireProof, SyntheticOutputWitness, SyntheticSubjectWitness,
    GGBP1_EXPERIMENTAL_VERSION, GGBP1_MAX_OUTPUTS,
};
use crate::wallet::{WasmWallet, WasmWalletOutput};

/// Length of the canonical challenge encoding described in the module docs.
pub const GGBP1_CHALLENGE_BYTES: usize = 5 + 1 + 1 + 32 + 32 + 16 + 8 + 16 + 32 + 8 + 32 + 8 + 32;
const CHALLENGE_MAGIC: &[u8; 5] = b"GGBP1";

pub const MAINNET_GENESIS_HASH: &str =
    "01f0cf665bd4cd31cbb2b2470236389c483522b350335e10a4a5dca34cb85990";
pub const ESMERALDA_GENESIS_HASH: &str =
    "3c3681ad318eb54ca3f3e8aed79d3d207d94a5291aec84ba1a0b628633db3621";

// The wallet's per-origin subject key. Separate from every Tari key domain and from the two
// GGBP-1 signature domains.
hash_domain!(
    Ggbp1WalletSubjectKeyDomain,
    "com.tari.l1-web-wallet.ggbp1.subject_key",
    1
);

/// One error string for every reason a proof cannot be made from this wallet's outputs, so a
/// relying party cannot tell "too little value" from "nothing eligible".
pub const NO_PROOF: &str = "This wallet cannot prove that balance";

fn err(message: impl std::fmt::Display) -> String {
    format!("GGBP-1: {message}")
}

fn core_err(e: Ggbp1Error) -> String {
    err(e)
}

fn js(e: String) -> JsValue {
    JsValue::from_str(&e)
}

/// The height-0 hash of the networks this wallet will prove on.
pub fn genesis_hash(network: Network) -> Option<[u8; 32]> {
    let hex = match network {
        Network::MainNet => MAINNET_GENESIS_HASH,
        Network::Esmeralda => ESMERALDA_GENESIS_HASH,
        _ => return None,
    };
    let bytes = Vec::<u8>::from_hex(hex).ok()?;
    bytes.try_into().ok()
}

/// Accepts only an already-serialised web origin: `https://host[:port]`, or `http://` for
/// `localhost` / `127.0.0.1` during development. Lowercase, no path, query, fragment or userinfo.
pub fn check_origin(origin: &str) -> Result<(), String> {
    const BAD: &str = "origin is not a serialised https origin";
    if origin.len() > 255 {
        return Err(BAD.into());
    }
    let rest = if let Some(r) = origin.strip_prefix("https://") {
        r
    } else if let Some(r) = origin.strip_prefix("http://") {
        let host = r.split(':').next().unwrap_or("");
        if host != "localhost" && host != "127.0.0.1" {
            return Err("origin must be https".into());
        }
        r
    } else {
        return Err("origin must be https".into());
    };
    if rest.is_empty() ||
        !rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b':')
    {
        return Err(BAD.into());
    }
    let mut parts = rest.split(':');
    let host = parts.next().unwrap_or("");
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(BAD.into());
    }
    if let Some(port) = parts.next() {
        if port.is_empty() || port.len() > 5 || port.starts_with('0') || port.parse::<u16>().is_err() {
            return Err(BAD.into());
        }
    }
    if parts.next().is_some() {
        return Err(BAD.into());
    }
    Ok(())
}

pub fn origin_hash(origin: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"GGBP1/origin");
    hasher.update(origin.as_bytes());
    hasher.finalize().into()
}

/// `k_sub = H(k_spend ‖ network ‖ genesis ‖ origin)`: linkable within one origin on one network,
/// unlinkable across origins and networks, and never a spend, view or script key.
fn subject_secret(key_manager: &KeyManager, network: Network, origin: &str) -> Result<RistrettoSecretKey, String> {
    check_origin(origin).map_err(err)?;
    let genesis = genesis_hash(network).ok_or_else(|| err("balance proofs are not available on this network"))?;
    let spend = key_manager
        .get_private_key(&TariKeyId::SpendKey)
        .map_err(|e| err(format!("no spend key: {e}")))?;
    let digest = DomainSeparatedHasher::<Blake2b<U64>, Ggbp1WalletSubjectKeyDomain>::new_with_label("subject")
        .chain(spend.as_bytes())
        .chain([network.as_byte()])
        .chain(genesis)
        .chain((origin.len() as u32).to_le_bytes())
        .chain(origin.as_bytes())
        .finalize();
    PrivateKey::from_uniform_bytes(digest.as_ref()).map_err(|e| err(format!("subject key: {e}")))
}

/// Parses the 223-byte challenge. Structural only; `WasmWallet::ggbp1_request` checks it against
/// this wallet, this origin and the clock.
pub fn parse_challenge(bytes: &[u8]) -> Result<Ggbp1Challenge, String> {
    if bytes.len() != GGBP1_CHALLENGE_BYTES {
        return Err("challenge is not the canonical 223-byte encoding".into());
    }
    if &bytes[..5] != CHALLENGE_MAGIC {
        return Err("not a GGBP-1 challenge".into());
    }
    if bytes[5] != GGBP1_EXPERIMENTAL_VERSION {
        return Err("only GGBP-1 version 3 is supported".into());
    }
    let mut at = 6usize;
    let mut take = |n: usize| {
        let s = &bytes[at..at + n];
        at += n;
        s
    };
    fn arr<const N: usize>(s: &[u8]) -> [u8; N] {
        s.try_into().expect("length checked above")
    }
    let le64 = |s: &[u8]| u64::from_le_bytes(arr::<8>(s));
    let network = take(1)[0];
    let genesis_hash = arr::<32>(take(32));
    let origin_hash = arr::<32>(take(32));
    let gate_id = arr::<16>(take(16));
    let gate_configuration_version = le64(take(8));
    let subject_id = arr::<16>(take(16));
    let subject_authentication_public_key = RistrettoPublicKey::from_canonical_bytes(take(32))
        .map_err(|_| "subject key is not a canonical Ristretto point".to_string())?;
    let threshold_micro_xtm = le64(take(8));
    let nonce = arr::<32>(take(32));
    let expires_at_unix_seconds = le64(take(8));
    let commitment_generator_fingerprint = arr::<32>(take(32));
    Ok(Ggbp1Challenge {
        network,
        genesis_hash,
        origin_hash,
        gate_id,
        gate_configuration_version,
        subject_id,
        subject_authentication_public_key,
        threshold_micro_xtm,
        nonce,
        expires_at_unix_seconds,
        commitment_generator_fingerprint,
    })
}

/// Encodes a challenge in the canonical form `parse_challenge` reads (for gates and tests).
pub fn encode_challenge(c: &Ggbp1Challenge) -> Vec<u8> {
    let mut out = Vec::with_capacity(GGBP1_CHALLENGE_BYTES);
    out.extend_from_slice(CHALLENGE_MAGIC);
    out.push(GGBP1_EXPERIMENTAL_VERSION);
    out.push(c.network);
    out.extend_from_slice(&c.genesis_hash);
    out.extend_from_slice(&c.origin_hash);
    out.extend_from_slice(&c.gate_id);
    out.extend_from_slice(&c.gate_configuration_version.to_le_bytes());
    out.extend_from_slice(&c.subject_id);
    out.extend_from_slice(c.subject_authentication_public_key.as_bytes());
    out.extend_from_slice(&c.threshold_micro_xtm.to_le_bytes());
    out.extend_from_slice(&c.nonce);
    out.extend_from_slice(&c.expires_at_unix_seconds.to_le_bytes());
    out.extend_from_slice(&c.commitment_generator_fingerprint);
    out
}

/// An output that passed every check that does not depend on the tip.
#[derive(Clone)]
struct Candidate {
    output: WalletOutput,
    output_hash: [u8; 32],
    mined_height: u64,
}

/// The output hash when `handle` may be disclosed, or why not (tip-independent checks only).
pub fn eligibility(key_manager: &KeyManager, handle: &WasmWalletOutput) -> Result<[u8; 32], &'static str> {
    let output = &handle.inner;
    // Standard or coinbase, never burn; an empty covenant.
    match output.features().output_type {
        OutputType::Standard | OutputType::Coinbase => {},
        _ => return Err("not a standard or coinbase output"),
    }
    if *output.covenant() != Covenant::default() {
        return Err("has a covenant");
    }
    // The script is exactly PushPubKey(K), K is not the raw spend key, and K re-derives from the held
    // mask as this wallet's stealth script key.
    let key = match output.script().as_slice() {
        [Opcode::PushPubKey(k)] => k.as_ref().clone(),
        _ => return Err("script is not a single PushPubKey"),
    };
    if key == key_manager.get_spend_key().pub_key {
        return Err("script key is the wallet's spend key");
    }
    match key_manager.find_script_key_id_from_commitment_mask_key_id(output.commitment_mask_key_id(), Some(&key)) {
        Ok(Some(_)) => {},
        _ => return Err("script key does not derive from this output's mask"),
    }
    // A chain hash is present and matches the hash recomputed from the held fields.
    let chain_hex = handle
        .chain_output_hash_hex
        .as_deref()
        .ok_or("not imported from the chain")?;
    let chain_hash: [u8; 32] = Vec::<u8>::from_hex(chain_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("bad chain hash")?;
    let recomputed = output
        .to_transaction_output()
        .map_err(|_| "cannot rebuild the transaction output")?
        .hash();
    if recomputed.as_slice() != chain_hash {
        return Err("chain hash does not match the output");
    }
    // The commitment opens to (mask, value).
    if key_manager
        .verify_mask(output.commitment(), output.commitment_mask_key_id(), output.value().as_u64())
        .is_err()
    {
        return Err("commitment does not open");
    }
    Ok(chain_hash)
}

/// A pending GGBP-1 proof request, bound to one wallet, one origin and one challenge.
///
/// Flow: `WasmWallet.ggbp1Request` → `addCandidate` for each spendable output → `prepare` (returns
/// the public preview the user approves) → `approve` (returns the response bytes; consumes this).
#[wasm_bindgen]
pub struct WasmGgbp1Request {
    key_manager: KeyManager,
    network: Network,
    origin: String,
    challenge: Ggbp1Challenge,
    challenge_fingerprint: [u8; 32],
    candidates: Vec<Candidate>,
    selected: Option<Vec<Candidate>>,
}

// The logic, with plain `String` errors so native tests can drive it; the bindings below only
// convert the error.
impl WasmWallet {
    /// This wallet's GGBP-1 subject public key for `origin` (hex). A gate puts it in its challenge
    /// as `subject_authentication_public_key`.
    pub fn subject_public_key_ggbp1(&self, origin: &str) -> Result<String, String> {
        if self.is_view_only() {
            return Err(err("a view-only wallet cannot make balance proofs"));
        }
        let secret = subject_secret(&self.key_manager, self.network, origin)?;
        Ok(RistrettoPublicKey::from_secret_key(&secret).to_hex())
    }

    /// Opens a proof request for `challenge` (the 223 canonical bytes) from `origin`.
    ///
    /// Rejects a challenge for another network or genesis, another origin, another subject key, a
    /// zero threshold, a different commitment-generator fingerprint, or one that has expired at
    /// `now_unix_seconds`.
    pub fn request_ggbp1(
        &self,
        origin: &str,
        challenge: &[u8],
        now_unix_seconds: u64,
    ) -> Result<WasmGgbp1Request, String> {
        if self.is_view_only() {
            return Err(err("a view-only wallet cannot make balance proofs"));
        }
        check_origin(origin).map_err(err)?;
        let parsed = parse_challenge(challenge).map_err(err)?;
        let genesis =
            genesis_hash(self.network).ok_or_else(|| err("balance proofs are not available on this network"))?;
        if parsed.network != self.network.as_byte() || parsed.genesis_hash != genesis {
            return Err(err("the challenge is for another network"));
        }
        if parsed.origin_hash != origin_hash(origin) {
            return Err(err("the challenge was issued for another site"));
        }
        if parsed.threshold_micro_xtm == 0 {
            return Err(core_err(Ggbp1Error::ZeroThreshold));
        }
        if parsed.commitment_generator_fingerprint != expected_commitment_generator_fingerprint() {
            return Err(core_err(Ggbp1Error::CommitmentGeneratorMismatch));
        }
        let subject = subject_secret(&self.key_manager, self.network, origin)?;
        if RistrettoPublicKey::from_secret_key(&subject) != parsed.subject_authentication_public_key {
            return Err(err("the challenge names a different subject key"));
        }
        if parsed.expires_at_unix_seconds <= now_unix_seconds {
            return Err(err("the challenge has expired"));
        }
        Ok(WasmGgbp1Request {
            key_manager: self.key_manager.clone(),
            network: self.network,
            origin: origin.to_string(),
            challenge: parsed,
            challenge_fingerprint: Sha256::digest(challenge).into(),
            candidates: Vec::new(),
            selected: None,
        })
    }
}

#[wasm_bindgen]
impl WasmWallet {
    /// This wallet's GGBP-1 subject public key for `origin` (hex). A gate puts it in its challenge
    /// as `subject_authentication_public_key`.
    #[wasm_bindgen(js_name = ggbp1SubjectPublicKey)]
    pub fn ggbp1_subject_public_key(&self, origin: &str) -> Result<String, JsValue> {
        self.subject_public_key_ggbp1(origin).map_err(js)
    }

    /// Opens a proof request for `challenge` (the 223 canonical bytes) from `origin`. See
    /// `request_ggbp1` for what it rejects.
    #[wasm_bindgen(js_name = ggbp1Request)]
    pub fn ggbp1_request(
        &self,
        origin: &str,
        challenge: &[u8],
        now_unix_seconds: u64,
    ) -> Result<WasmGgbp1Request, JsValue> {
        self.request_ggbp1(origin, challenge, now_unix_seconds).map_err(js)
    }
}

#[wasm_bindgen]
impl WasmGgbp1Request {
    /// Offers one of the wallet's outputs, with the height it was mined at. Returns whether it can
    /// be disclosed; an ineligible one is ignored. The handle is only read, never kept or freed.
    #[wasm_bindgen(js_name = addCandidate)]
    pub fn add_candidate(&mut self, output: &WasmWalletOutput, mined_height: u64) -> bool {
        if self.candidates.len() >= 4096 {
            return false;
        }
        match eligibility(&self.key_manager, output) {
            Ok(output_hash) => {
                if self.candidates.iter().any(|c| c.output_hash == output_hash) {
                    return false;
                }
                self.candidates.push(Candidate {
                    output: output.inner.clone(),
                    output_hash,
                    mined_height,
                });
                true
            },
            Err(_) => false,
        }
    }

    /// Why `output` cannot be disclosed, or `undefined` when it can. For the wallet's own UI only.
    #[wasm_bindgen(js_name = ineligibleReason)]
    pub fn ineligible_reason(&self, output: &WasmWalletOutput) -> Option<String> {
        eligibility(&self.key_manager, output).err().map(str::to_string)
    }

    /// Picks the fewest confirmed, mature candidates (at most 16) that reach the threshold and
    /// returns the public preview as JSON. Errors with one uniform message when that is impossible.
    pub fn prepare(&mut self, tip_height: u64, min_confirmations: u64) -> Result<String, JsValue> {
        self.prepare_ggbp1(tip_height, min_confirmations).map_err(js)
    }

    /// Builds the canonical `GGBP1R` v3 response for the outputs `prepare` chose. Consumes the
    /// request, so a preparation can be approved at most once.
    pub fn approve(self, now_unix_seconds: u64) -> Result<Vec<u8>, JsValue> {
        self.approve_ggbp1(now_unix_seconds).map_err(js)
    }
}

impl WasmGgbp1Request {
    /// See `prepare`.
    pub fn prepare_ggbp1(&mut self, tip_height: u64, min_confirmations: u64) -> Result<String, String> {
        self.selected = None;
        let mut usable: Vec<Candidate> = self
            .candidates
            .iter()
            .filter(|c| {
                c.mined_height > 0 &&
                    tip_height >= c.mined_height.saturating_add(min_confirmations) &&
                    c.output.features().maturity <= tip_height
            })
            .cloned()
            .collect();
        // Largest first reaches the threshold with the fewest outputs.
        usable.sort_by(|a, b| b.output.value().as_u64().cmp(&a.output.value().as_u64()));
        let mut chosen = Vec::new();
        let mut total = 0u64;
        for c in usable {
            if total >= self.challenge.threshold_micro_xtm || chosen.len() == GGBP1_MAX_OUTPUTS {
                break;
            }
            total = total.checked_add(c.output.value().as_u64()).ok_or_else(|| err(NO_PROOF))?;
            chosen.push(c);
        }
        if total < self.challenge.threshold_micro_xtm {
            return Err(err(NO_PROOF));
        }
        chosen.sort_by(|a, b| a.output_hash.cmp(&b.output_hash));

        let c = &self.challenge;
        let outputs: Vec<serde_json::Value> = chosen
            .iter()
            .map(|o| {
                serde_json::json!({
                    "commitment": o.output.commitment().to_hex(),
                    "outputHash": o.output_hash.to_hex(),
                    "valueMicro": o.output.value().as_u64().to_string(),
                    "minedHeight": o.mined_height,
                })
            })
            .collect();
        let preview = serde_json::json!({
            "origin": self.origin,
            "network": self.network.as_key_str(),
            "genesisHash": c.genesis_hash.to_hex(),
            "gateId": c.gate_id.to_hex(),
            "gateConfigurationVersion": c.gate_configuration_version.to_string(),
            "subjectId": c.subject_id.to_hex(),
            "thresholdMicro": c.threshold_micro_xtm.to_string(),
            "expiresAt": c.expires_at_unix_seconds,
            "challengeFingerprint": self.challenge_fingerprint[..8].to_vec().to_hex(),
            "totalMicro": total.to_string(),
            "outputs": outputs,
        });
        self.selected = Some(chosen);
        Ok(preview.to_string())
    }

    /// See `approve`.
    pub fn approve_ggbp1(self, now_unix_seconds: u64) -> Result<Vec<u8>, String> {
        let selected = self.selected.as_ref().ok_or_else(|| err("call prepare first"))?;
        if self.challenge.expires_at_unix_seconds <= now_unix_seconds {
            return Err(err("the challenge has expired"));
        }
        let mut witnesses = Vec::with_capacity(selected.len());
        for c in selected {
            let mask_id = c.output.commitment_mask_key_id();
            let script_key = match c.output.script().as_slice() {
                [Opcode::PushPubKey(k)] => k.as_ref().clone(),
                _ => return Err(err(NO_PROOF)),
            };
            let script_key_id = self
                .key_manager
                .find_script_key_id_from_commitment_mask_key_id(mask_id, Some(&script_key))
                .ok()
                .flatten()
                .ok_or_else(|| err(NO_PROOF))?;
            let mask = self.key_manager.get_private_key(mask_id).map_err(|_| err(NO_PROOF))?;
            let script_secret = self
                .key_manager
                .get_private_key(&script_key_id)
                .map_err(|_| err(NO_PROOF))?;
            let witness = SyntheticOutputWitness::new(c.output_hash, c.output.value().as_u64(), mask, script_secret);
            // The witness recomputes the commitment and script from the secrets; both must equal what
            // is on chain, or the proof would describe a different output.
            let on_chain_commitment = c.output.commitment().to_commitment().map_err(|_| err(NO_PROOF))?;
            let on_chain_key: RistrettoPublicKey = script_key.to_public_key().map_err(|_| err(NO_PROOF))?;
            if witness.public.commitment != on_chain_commitment ||
                witness.public.script_public_key != on_chain_key ||
                witness.public.script != *c.output.script()
            {
                return Err(err(NO_PROOF));
            }
            witnesses.push(witness);
        }
        let subject = SyntheticSubjectWitness::new(subject_secret(&self.key_manager, self.network, &self.origin)?);
        let proof = prove_synthetic(&self.challenge, &subject, &witnesses).map_err(core_err)?;
        // Never hand out something the reference verifier would reject.
        verify_synthetic(&self.challenge, &proof).map_err(core_err)?;
        Ggbp1WireProof {
            challenge: self.challenge.clone(),
            proof,
        }
        .to_bytes()
        .map_err(core_err)
    }
}

/// Checks a `GGBP1R` v3 response against the challenge it answers (both as canonical bytes).
/// Cryptography only: says nothing about whether the outputs exist or are unspent on chain.
#[wasm_bindgen(js_name = ggbp1VerifyResponse)]
pub fn ggbp1_verify_response(challenge: &[u8], response: &[u8]) -> Result<(), JsValue> {
    verify_response(challenge, response).map_err(js)
}

/// See `ggbp1VerifyResponse`.
pub fn verify_response(challenge: &[u8], response: &[u8]) -> Result<(), String> {
    let issued = parse_challenge(challenge).map_err(err)?;
    let wire = Ggbp1WireProof::from_bytes(response).map_err(core_err)?;
    if wire.challenge != issued {
        return Err(err("the response answers a different challenge"));
    }
    verify_synthetic(&issued, &wire.proof).map_err(core_err)
}

/// The commitment-generator fingerprint a challenge must carry (hex).
#[wasm_bindgen(js_name = ggbp1GeneratorFingerprint)]
pub fn ggbp1_generator_fingerprint() -> String {
    expected_commitment_generator_fingerprint().to_hex()
}

/// `origin_hash` for `origin` (hex), as a gate computes it.
#[wasm_bindgen(js_name = ggbp1OriginHash)]
pub fn ggbp1_origin_hash(origin: &str) -> Result<String, JsValue> {
    check_origin(origin).map_err(err).map_err(js)?;
    Ok(origin_hash(origin).to_hex())
}
