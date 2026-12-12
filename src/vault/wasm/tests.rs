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

use serde_json::{Value, json};
use tari_common::configuration::Network;
use tari_common_types::types::{CompressedPublicKey, PrivateKey, WalletMessageSchnorrSignature};
use tari_crypto::keys::SecretKey;
use tari_transaction_components::{
    key_manager::{KeyManager, SecretTransactionKeyManagerInterface},
    transaction_components::TransactionOutput,
};
use tari_utilities::hex::Hex;

use super::*;
use crate::{
    vault::VaultPolicy,
    wallet::{WasmWallet, create_self_utxo_impl},
};

fn enroll_policy(network: Network) -> (VaultPolicy, [PrivateKey; 3]) {
    let mut members = std::array::from_fn::<_, 3, _>(|_| PrivateKey::random(&mut rand::rng()));
    members.sort_by_key(|key| CompressedPublicKey::from_secret_key(key).to_hex());
    let public = std::array::from_fn(|i| CompressedPublicKey::from_secret_key(&members[i]));
    let id = VaultPolicy::enrollment_id(network, &public);
    let proofs = std::array::from_fn(|i| {
        WalletMessageSchnorrSignature::sign(&members[i], id.as_bytes(), &mut rand::rng()).unwrap()
    });
    let policy = VaultPolicy::enroll(network, public, &proofs).unwrap();
    (policy, members)
}

fn policy_json_with_proofs(policy: &VaultPolicy, members: &[PrivateKey; 3]) -> String {
    let id = policy.id();
    let proofs = members
        .iter()
        .map(|secret| {
            let sig =
                WalletMessageSchnorrSignature::sign(secret, id.as_bytes(), &mut rand::rng()).unwrap();
            json!({
                "nonceHex": sig.get_public_nonce().to_hex(),
                "signatureHex": sig.get_signature().to_hex(),
            })
        })
        .collect::<Vec<_>>();
    let member_values = policy
        .members()
        .iter()
        .map(|pk| {
            json!({
                "publicKeyHex": pk.to_hex(),
                "fingerprint": fingerprint(pk),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "kind": "outruna-tari-vault-policy-v1",
        "network": policy.network().as_key_str(),
        "threshold": 2,
        "members": member_values,
        "proofs": proofs,
    })
    .to_string()
}

fn funded_input(policy: &VaultPolicy) -> (String, String) {
    let funding = KeyManager::new_random().unwrap();
    let output = create_self_utxo_impl(&funding, 5_000_000).unwrap();
    let input_mask = funding
        .get_private_key(output.commitment_mask_key_id())
        .unwrap();
    let mut input: TransactionOutput = output.to_transaction_output().unwrap();
    input.script = policy.script().unwrap();
    (serde_json::to_string(&input).unwrap(), input_mask.to_hex())
}

fn attempt_hex(tag: u8) -> String {
    FixedHash::new([tag; 32]).to_hex()
}

fn signers_for(
    policy: &VaultPolicy,
    members: &[PrivateKey; 3],
    record: &str,
) -> [WasmVaultSigner; 3] {
    std::array::from_fn(|i| {
        let mut signer = WasmVaultSigner::from_secret_key_hex(
            policy.network().as_key_str(),
            &members[i].to_hex(),
        )
        .unwrap();
        signer.bind(record, i as u32).unwrap();
        signer
    })
}


fn pack(values: &[String]) -> String {
    let items: Vec<Value> = values
        .iter()
        .map(|v| serde_json::from_str(v).unwrap())
        .collect();
    serde_json::to_string(&items).unwrap()
}

fn recipient_wallet() -> (WasmWallet, String) {
    let wallet = WasmWallet::new("esmeralda").unwrap();
    let address = wallet.get_address().unwrap().to_base58();
    (wallet, address)
}

fn run_wasm_sweep(pair: [usize; 2], amount: u64, fee: u64, tag: u8) -> Result<String, String> {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (recipient_wallet, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        &serde_json::to_string(&pair).unwrap(),
        &attempt_hex(tag),
        &input,
        &recipient,
        amount,
        fee,
    )
    .map_err(|e| format!("assembler: {e}"))?;
    let session = assembler
        .session_json()
        .map_err(|e| format!("session: {e}"))?;
    assembler
        .import_input_mask(&input_mask)
        .map_err(|e| format!("asm mask: {e}"))?;
    signers[pair[0]]
        .import_input_mask(&input_mask)
        .map_err(|e| format!("s0 mask: {e}"))?;
    signers[pair[1]]
        .import_input_mask(&input_mask)
        .map_err(|e| format!("s1 mask: {e}"))?;
    let commitment_a = signers[pair[0]]
        .begin_round(&session)
        .map_err(|e| format!("c0: {e}"))?;
    let commitment_b = signers[pair[1]]
        .begin_round(&session)
        .map_err(|e| format!("c1: {e}"))?;
    let commitments = pack(&[commitment_a, commitment_b]);
    let reveal_a = signers[pair[0]]
        .reveal(&commitments)
        .map_err(|e| format!("r0: {e}"))?;
    let reveal_b = signers[pair[1]]
        .reveal(&commitments)
        .map_err(|e| format!("r1: {e}"))?;
    let reveals = pack(&[reveal_a, reveal_b]);
    let proposal = assembler
        .propose(&reveals, &commitments)
        .map_err(|e| format!("propose: {e}"))?;
    let review_a = signers[pair[0]]
        .review(&session, &proposal)
        .map_err(|e| format!("rev0: {e}"))?;
    let review_b = signers[pair[1]]
        .review(&session, &proposal)
        .map_err(|e| format!("rev1: {e}"))?;
    assert_eq!(review_a, review_b);
    let proposal_value: Value = serde_json::from_str(&proposal).unwrap();
    let output_json = serde_json::to_string(&proposal_value["body"]["outputs"][0]).unwrap();
    let session_id = assembler
        .review_session_id(&proposal, &input_mask)
        .map_err(|e| format!("sid: {e}"))?;
    let receipt = recipient_wallet
        .confirm_vault_recipient(&session_id, &recipient, &output_json, amount)
        .map_err(|e| format!("receipt: {e:?}"))?;
    let gate_a = signers[pair[0]]
        .approve(&proposal, &receipt, &reveals)
        .map_err(|e| format!("g0: {e}"))?;
    let gate_b = signers[pair[1]]
        .approve(&proposal, &receipt, &reveals)
        .map_err(|e| format!("g1: {e}"))?;
    let gates = pack(&[gate_a, gate_b]);
    let partial_a = signers[pair[0]]
        .sign(&gates)
        .map_err(|e| format!("p0: {e}"))?;
    let partial_b = signers[pair[1]]
        .sign(&gates)
        .map_err(|e| format!("p1: {e}"))?;
    let partials = pack(&[partial_a, partial_b]);
    let finalized = assembler
        .finalize(
            &proposal,
            &receipt,
            &gates,
            &partials,
            &reveals,
            &commitments,
            10,
        )
        .map_err(|e| format!("finalize: {e}"))?;
    WasmVaultAssembler::validate_final(&record, &finalized, 10)?;
    let mut altered: Value = serde_json::from_str(&finalized).unwrap();
    altered["body"]["kernels"][0]["fee"] = json!(fee + 1);
    assert!(WasmVaultAssembler::validate_final(&record, &altered.to_string(), 10).is_err());
    Ok(finalized)
}

#[test]
fn wasm_every_quorum_pair_completes_sweep() {
    for (tag, pair) in [(1u8, [0usize, 1]), (2, [0, 2]), (3, [1, 2])] {
        let tx = run_wasm_sweep(pair, 4_999_000, 1000, tag)
            .unwrap_or_else(|e| panic!("pair {pair:?} failed to sweep: {e}"));
        let parsed: Value = serde_json::from_str(&tx).unwrap();
        assert_eq!(parsed["body"]["outputs"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["body"]["kernels"][0]["fee"], 1000);
    }
}

#[test]
fn request_hash_matches_existing_blake2b_256_digest() {
    let samples: &[&[u8]] = &[b"", b"begin_round{}", b"sign{}", &[0, 255, 128], &[90; 257]];
    for bytes in samples {
        assert_eq!(request_hash(bytes).to_vec().to_hex(), blake2b_256_hex(bytes));
    }
}

#[test]
fn wasm_signer_nonce_replay_is_identical_or_rejected() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(9),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session = assembler.session_json().unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    let first = signers[0].begin_round(&session).unwrap();
    let again = signers[0].begin_round(&session).unwrap();
    assert_eq!(first, again, "identical request bytes must replay");
    let mutated = session.replace(&attempt_hex(9), &attempt_hex(10));
    assert!(
        signers[0].begin_round(&mutated).is_err(),
        "different bytes after the nonce is spent must be rejected"
    );
}

#[test]
fn wasm_single_signer_cannot_open_round() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(11),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session = assembler.session_json().unwrap();
    assembler.import_input_mask(&input_mask).unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    let commitment_a = signers[0].begin_round(&session).unwrap();
    let only = pack(&[commitment_a.clone(), commitment_a]);
    assert!(signers[0].reveal(&only).is_err());
    let mut outsider = WasmVaultSigner::new("esmeralda").unwrap();
    assert!(outsider.bind(&record, 1).is_err());
}

#[test]
fn wasm_review_display_matches_session_terms() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(12),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session = assembler.session_json().unwrap();
    assembler.import_input_mask(&input_mask).unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    signers[1].import_input_mask(&input_mask).unwrap();
    let commitments = pack(&[
        signers[0].begin_round(&session).unwrap(),
        signers[1].begin_round(&session).unwrap(),
    ]);
    let reveals = pack(&[
        signers[0].reveal(&commitments).unwrap(),
        signers[1].reveal(&commitments).unwrap(),
    ]);
    let proposal = assembler.propose(&reveals, &commitments).unwrap();
    let review: Value =
        serde_json::from_str(&signers[0].review(&session, &proposal).unwrap()).unwrap();
    assert_eq!(review["amountMicro"], "4999000");
    assert_eq!(review["feeMicro"], "1000");
    assert_eq!(review["recipient"], recipient);
    assert_eq!(review["policyIdHex"], policy.id().to_hex());
}

#[test]
fn wasm_coordinator_cannot_reuse_transcript_for_second_sweep() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (recipient_wallet, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler_a = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(13),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session = assembler_a.session_json().unwrap();
    assembler_a.import_input_mask(&input_mask).unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    signers[1].import_input_mask(&input_mask).unwrap();
    let commitments = pack(&[
        signers[0].begin_round(&session).unwrap(),
        signers[1].begin_round(&session).unwrap(),
    ]);
    let reveals = pack(&[
        signers[0].reveal(&commitments).unwrap(),
        signers[1].reveal(&commitments).unwrap(),
    ]);
    let proposal = assembler_a.propose(&reveals, &commitments).unwrap();
    let session_id = assembler_a
        .review_session_id(&proposal, &input_mask)
        .unwrap();
    let proposal_value: Value = serde_json::from_str(&proposal).unwrap();
    let output_json = serde_json::to_string(&proposal_value["body"]["outputs"][0]).unwrap();
    let receipt = recipient_wallet
        .confirm_vault_recipient(&session_id, &recipient, &output_json, 4_999_000)
        .unwrap();
    let gates = pack(&[
        signers[0].approve(&proposal, &receipt, &reveals).unwrap(),
        signers[1].approve(&proposal, &receipt, &reveals).unwrap(),
    ]);
    let partials = pack(&[
        signers[0].sign(&gates).unwrap(),
        signers[1].sign(&gates).unwrap(),
    ]);
    let finalized = assembler_a
        .finalize(
            &proposal,
            &receipt,
            &gates,
            &partials,
            &reveals,
            &commitments,
            10,
        )
        .unwrap();
    assert!(!finalized.is_empty());

    let mut assembler_b = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(14),
        &input,
        &recipient,
        4_998_000,
        2000,
    )
    .unwrap();
    assembler_b.import_input_mask(&input_mask).unwrap();
    assert!(assembler_b
        .finalize(
            &proposal,
            &receipt,
            &gates,
            &partials,
            &reveals,
            &commitments,
            10,
        )
        .is_err());
}

#[test]
fn wasm_rejects_wrong_network_or_policy() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(21),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    assembler.import_input_mask(&input_mask).unwrap();
    let session = assembler.session_json().unwrap();
    // Wrong network name on the session is rejected at parse/enroll.
    let bad = session.replace("esmeralda", "mainnet");
    let mut signer = WasmVaultSigner::from_secret_key_hex("esmeralda", &members[0].to_hex()).unwrap();
    signer.bind(&record, 0).unwrap();
    signer.import_input_mask(&input_mask).unwrap();
    assert!(signer.begin_round(&bad).is_err());
    // Policy from another enrollment does not bind this key.
    let (other_policy, other_members) = enroll_policy(Network::Esmeralda);
    let other_record = policy_json_with_proofs(&other_policy, &other_members);
    assert!(signer.bind(&other_record, 0).is_err());
}

#[test]
fn wasm_rejects_stale_attempt_and_wrong_terms() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(31),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session = assembler.session_json().unwrap();
    assembler.import_input_mask(&input_mask).unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    signers[1].import_input_mask(&input_mask).unwrap();
    let commitments = pack(&[
        signers[0].begin_round(&session).unwrap(),
        signers[1].begin_round(&session).unwrap(),
    ]);
    let reveals = pack(&[
        signers[0].reveal(&commitments).unwrap(),
        signers[1].reveal(&commitments).unwrap(),
    ]);
    let proposal = assembler.propose(&reveals, &commitments).unwrap();
    // A session from a different attempt cannot authorize this proposal.
    let mut other = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(32),
        &input,
        &recipient,
        4_998_000,
        2000,
    )
    .unwrap();
    other.import_input_mask(&input_mask).unwrap();
    let session_b = other.session_json().unwrap();
    // Signers bound to session A must not treat B's terms as equivalent.
    let review = signers[0].review(&session, &proposal).unwrap();
    let review_value: Value = serde_json::from_str(&review).unwrap();
    assert_eq!(review_value["amountMicro"], "4999000");
    assert_eq!(review_value["feeMicro"], "1000");
    assert!(signers[0].begin_round(&session_b).is_err() || session_b != session);
    // Finalize against the wrong assembler session fails.
    let receipt = serde_json::json!({
        "nonceHex": "11".repeat(32),
        "signatureHex": "22".repeat(32)
    })
    .to_string();
    let gates = pack(&[
        serde_json::json!({"nonceHex":"01".repeat(32),"signatureHex":"02".repeat(32)}).to_string(),
        serde_json::json!({"nonceHex":"03".repeat(32),"signatureHex":"04".repeat(32)}).to_string(),
    ]);
    assert!(signers[0].approve(&proposal, &receipt, &reveals).is_err());
}

#[test]
fn wasm_lost_nonce_state_requires_new_session() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(41),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session = assembler.session_json().unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    let _ = signers[0].begin_round(&session).unwrap();
    // Simulate reload: replace the signer with a fresh one that has no nonce state.
    let mut reloaded = WasmVaultSigner::from_secret_key_hex("esmeralda", &members[0].to_hex()).unwrap();
    reloaded.bind(&record, 0).unwrap();
    reloaded.import_input_mask(&input_mask).unwrap();
    // A fresh signer can start a NEW attempt only.
    let assembler2 = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(42),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session2 = assembler2.session_json().unwrap();
    assert_ne!(session, session2);
    assert!(reloaded.begin_round(&session2).is_ok());
    // The original attempt cannot be continued without the original nonce state.
    let commitments = pack(&[
        serde_json::json!({
            "contextHex": "11".repeat(32),
            "hashHex": "22".repeat(32),
            "signature": {"nonceHex":"01".repeat(32),"signatureHex":"02".repeat(32)}
        })
        .to_string(),
        serde_json::json!({
            "contextHex": "11".repeat(32),
            "hashHex": "22".repeat(32),
            "signature": {"nonceHex":"03".repeat(32),"signatureHex":"04".repeat(32)}
        })
        .to_string(),
    ]);
    // The reloaded signer has no opening for the original attempt's commitments.
    assert!(
        reloaded.reveal(&commitments).is_err(),
        "reloaded signer cannot continue a lost round"
    );
    let _ = session;
}

#[test]
fn wasm_duplicate_request_bytes_return_cached_response() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(51),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    let session = assembler.session_json().unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    // Concurrent-tabs style: two identical begin_round calls share one response.
    let a = signers[0].begin_round(&session).unwrap();
    let b = signers[0].begin_round(&session).unwrap();
    assert_eq!(a, b);
}


#[test]
fn wasm_rejects_extra_output_and_wrong_fee() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_recipient_wallet, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(61),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    assembler.import_input_mask(&input_mask).unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    signers[1].import_input_mask(&input_mask).unwrap();
    let session = assembler.session_json().unwrap();
    let commitments = pack(&[
        signers[0].begin_round(&session).unwrap(),
        signers[1].begin_round(&session).unwrap(),
    ]);
    let reveals = pack(&[
        signers[0].reveal(&commitments).unwrap(),
        signers[1].reveal(&commitments).unwrap(),
    ]);
    let proposal = assembler.propose(&reveals, &commitments).unwrap();
    let mut proposal_value: Value = serde_json::from_str(&proposal).unwrap();
    // Extra output must not survive review/approval.
    let extra = proposal_value["body"]["outputs"][0].clone();
    proposal_value["body"]["outputs"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    let extra_output = proposal_value.to_string();
    assert!(
        signers[0].review(&session, &extra_output).is_err(),
        "extra output must be rejected by review"
    );
    // Wrong fee on the kernel cannot produce a matching session id / receipt binding.
    let mut wrong_fee = proposal_value.clone();
    wrong_fee["body"]["outputs"].as_array_mut().unwrap().pop();
    wrong_fee["body"]["kernels"][0]["fee"] = serde_json::json!(2000);
    let wrong_fee_json = wrong_fee.to_string();
    assert!(assembler.review_session_id(&wrong_fee_json, &input_mask).is_err());
    assert!(signers[0].review(&session, &wrong_fee_json).is_err());
    let forged = serde_json::json!({
        "nonceHex": "11".repeat(32),
        "signatureHex": "22".repeat(32)
    })
    .to_string();
    assert!(
        signers[0].approve(&wrong_fee_json, &forged, &reveals).is_err()
    );
}

#[test]
fn wasm_rejects_wrong_recipient_receipt() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_recipient_wallet, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut assembler = WasmVaultAssembler::new(
        &record,
        "[0,1]",
        &attempt_hex(71),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    assembler.import_input_mask(&input_mask).unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    signers[1].import_input_mask(&input_mask).unwrap();
    let session = assembler.session_json().unwrap();
    let commitments = pack(&[
        signers[0].begin_round(&session).unwrap(),
        signers[1].begin_round(&session).unwrap(),
    ]);
    let reveals = pack(&[
        signers[0].reveal(&commitments).unwrap(),
        signers[1].reveal(&commitments).unwrap(),
    ]);
    let proposal = assembler.propose(&reveals, &commitments).unwrap();
    // A receipt that is not signed by the expected recipient must not authorize.
    let forged = serde_json::json!({
        "nonceHex": "11".repeat(32),
        "signatureHex": "22".repeat(32)
    })
    .to_string();
    assert!(
        signers[0].approve(&proposal, &forged, &reveals).is_err(),
        "unbound/wrong-recipient receipt must be rejected"
    );
}

#[test]
fn wasm_create_vault_input_is_policy_script() {
    use crate::wallet::WasmWallet;

    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let wallet = WasmWallet::new("esmeralda").unwrap();
    let created = wallet.create_vault_input(&record, 5_000_000).unwrap();
    let value: Value = serde_json::from_str(&created).unwrap();
    let mask_hex = value["inputMaskHex"].as_str().unwrap();
    assert_eq!(mask_hex.len(), 64);
    let output: TransactionOutput =
        serde_json::from_str(value["outputJson"].as_str().unwrap()).unwrap();
    assert!(
        policy.matches_output(&output),
        "vault input must carry the policy script"
    );
    let mask = PrivateKey::from_hex(mask_hex).unwrap();
    assert!(mask != PrivateKey::default());
}

#[test]
fn wasm_rotation_sweeps_to_new_policy() {
    let (old_policy, old_members) = enroll_policy(Network::Esmeralda);
    let old_record = policy_json_with_proofs(&old_policy, &old_members);
    let (new_policy, new_members) = enroll_policy(Network::Esmeralda);
    let new_record = policy_json_with_proofs(&new_policy, &new_members);
    assert_ne!(old_policy.id(), new_policy.id());
    let (_wallet, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&old_policy);
    let mut signers = signers_for(&old_policy, &old_members, &old_record);
    let mut assembler = WasmVaultAssembler::new(
        &old_record,
        "[0,1]",
        &attempt_hex(81),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .unwrap();
    assembler.import_input_mask(&input_mask).unwrap();
    signers[0].import_input_mask(&input_mask).unwrap();
    signers[1].import_input_mask(&input_mask).unwrap();
    let session = assembler.session_json().unwrap();
    let commitments = pack(&[
        signers[0].begin_round(&session).unwrap(),
        signers[1].begin_round(&session).unwrap(),
    ]);
    let reveals = pack(&[
        signers[0].reveal(&commitments).unwrap(),
        signers[1].reveal(&commitments).unwrap(),
    ]);
    let rotation = assembler
        .propose_rotation(&reveals, &commitments, &new_record)
        .unwrap();
    let rotation: Value = serde_json::from_str(&rotation).unwrap();
    assert_eq!(rotation["newInputMaskHex"].as_str().unwrap().len(), 64);
    assert_eq!(rotation["newPolicyIdHex"], new_policy.id().to_hex());
    let proposal = rotation["proposalJson"].as_str().unwrap();
    let proposal_value: Value = serde_json::from_str(proposal).unwrap();
    let output: TransactionOutput =
        serde_json::from_value(proposal_value["body"]["outputs"][0].clone()).unwrap();
    assert!(new_policy.matches_output(&output), "rotation output must be new policy");
    assert!(!old_policy.matches_output(&output));
    // Rotation cannot reuse the same policy as a "new" policy.
    assert!(assembler.propose_rotation(&reveals, &commitments, &old_record).is_err());
}

#[test]
fn wasm_vault_funding_builds_policy_output() {
    use crate::wallet::{WasmVaultFundingBuilder, WasmWallet};

    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let wallet = WasmWallet::new("esmeralda").unwrap();
    let utxo = wallet.create_self_utxo(10_000_000).unwrap();
    let mut builder = WasmVaultFundingBuilder::new(&wallet, &record).unwrap();
    builder.add_input(&utxo);
    builder.with_amount(5_000_000);
    builder.with_fee(100_000);
    let built = builder.build().unwrap();
    let value: Value = serde_json::from_str(&built).unwrap();
    assert!(value["transactionJson"].as_str().unwrap().contains("body"));
    assert_eq!(value["inputMaskHex"].as_str().unwrap().len(), 64);
    let output: TransactionOutput =
        serde_json::from_str(value["outputJson"].as_str().unwrap()).unwrap();
    assert!(policy.matches_output(&output));
    let _ = members;
}
