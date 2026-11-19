// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

//! GGBP-1 v3 balance proofs from real wallet outputs, end to end: a payment is built to this
//! wallet, its outputs are imported back the way a chain scan would (with their real output
//! hashes), and the proof made from them must pass the reference verifier. The failure cases check
//! that the wallet refuses everything the handoff says it must.

use borsh::BorshSerialize;
use tari_common::configuration::Network;
use tari_common_types::tari_address::TariAddress;
use tari_crypto::{keys::PublicKey, ristretto::RistrettoPublicKey};
use tari_l1_wasm::{
    ggbp1::{
        core::{expected_commitment_generator_fingerprint, verify_synthetic, Ggbp1Challenge, Ggbp1Error, Ggbp1WireProof},
        wallet::{encode_challenge, origin_hash, parse_challenge, verify_response, ESMERALDA_GENESIS_HASH, NO_PROOF},
    },
    wallet::{build_stealth_payment, create_self_utxo_impl, WasmWallet, WasmWalletOutput},
};
use tari_transaction_components::{key_manager::KeyManager, transaction_components::TransactionOutput};
use tari_utilities::{hex::Hex, ByteArray};

const ORIGIN: &str = "https://gate.example";
const NOW: u64 = 1_900_000_000;

fn borsh_hex<T: BorshSerialize>(value: &T) -> String {
    borsh::to_vec(value).expect("borsh").to_hex()
}

fn import(wallet: &WasmWallet, output: &TransactionOutput, hash_hex: &str) -> Option<WasmWalletOutput> {
    wallet
        .import_scanned_output(
            &output.commitment.to_hex(),
            &output.encrypted_data.as_bytes().to_vec().to_hex(),
            &output.sender_offset_public_key.to_hex(),
            &output.script.to_bytes().to_hex(),
            &borsh_hex(&output.metadata_signature),
            output.minimum_value_promise.as_u64(),
            output.features.maturity,
            output.features.output_type.as_byte(),
            output.features.range_proof_type.as_byte(),
            &output.features.coinbase_extra.as_ref().to_vec().to_hex(),
            &borsh_hex(&output.covenant),
            &output.proof.as_ref().map(|p| p.to_vec().to_hex()).unwrap_or_default(),
            hash_hex,
        )
        .ok()
}

/// A wallet holding the outputs of one payment to itself (`amounts` to its own address, plus change),
/// imported with their real chain hashes.
fn funded_wallet(amounts: &[u64]) -> (WasmWallet, Vec<WasmWalletOutput>, Vec<TransactionOutput>) {
    let km = KeyManager::new_random().expect("km");
    let wallet = WasmWallet::from_key_manager_for_test(km.clone(), Network::Esmeralda);
    let address = TariAddress::from_base58(&wallet.get_address().expect("address").to_base58()).expect("parse");
    let input = create_self_utxo_impl(&km, 50_000_000).expect("utxo");
    let recipients = amounts.iter().map(|a| (address.clone(), *a)).collect();
    let (tx, _fee, _change, _commitment) =
        build_stealth_payment(&km, Network::Esmeralda, vec![input], vec![None], recipients, 2, 0, 0, false)
            .expect("tx build");
    let outputs: Vec<TransactionOutput> = tx.body.outputs().to_vec();
    let handles = outputs
        .iter()
        .filter_map(|o| import(&wallet, o, &o.hash().to_hex()))
        .collect::<Vec<_>>();
    assert!(handles.len() > amounts.len(), "payment and change must both be recovered");
    (wallet, handles, outputs)
}

fn challenge_for(wallet: &WasmWallet, origin: &str, threshold: u64) -> Ggbp1Challenge {
    let subject = wallet.subject_public_key_ggbp1(origin).expect("subject key");
    Ggbp1Challenge {
        network: Network::Esmeralda.as_byte(),
        genesis_hash: Vec::<u8>::from_hex(ESMERALDA_GENESIS_HASH).unwrap().try_into().unwrap(),
        origin_hash: origin_hash(origin),
        gate_id: [7; 16],
        gate_configuration_version: 1,
        subject_id: [9; 16],
        subject_authentication_public_key: RistrettoPublicKey::from_hex(&subject).unwrap(),
        threshold_micro_xtm: threshold,
        nonce: [3; 32],
        expires_at_unix_seconds: NOW + 600,
        commitment_generator_fingerprint: expected_commitment_generator_fingerprint(),
    }
}

/// Request → candidates → prepare → approve, returning the response or the first error.
fn prove(wallet: &WasmWallet, handles: &[WasmWalletOutput], challenge: &[u8], tip: u64) -> Result<Vec<u8>, String> {
    let mut request = wallet.request_ggbp1(ORIGIN, challenge, NOW)?;
    for h in handles {
        request.add_candidate(h, 100);
    }
    request.prepare_ggbp1(tip, 3)?;
    request.approve_ggbp1(NOW)
}

#[test]
fn proof_from_real_outputs_passes_the_reference_verifier() {
    let (wallet, handles, _) = funded_wallet(&[3_000_000, 2_000_000]);
    let challenge = encode_challenge(&challenge_for(&wallet, ORIGIN, 4_000_000));
    let response = prove(&wallet, &handles, &challenge, 200).expect("proof");
    verify_response(&challenge, &response).expect("verifies");

    let wire = Ggbp1WireProof::from_bytes(&response).expect("parses");
    // Change (~45 tXTM) alone reaches 4 tXTM: the fewest outputs are chosen.
    assert_eq!(wire.proof.outputs.len(), 1);
    // Every disclosed record is one of the wallet's real outputs, with its real chain hash.
    for record in &wire.proof.outputs {
        assert!(handles.iter().any(|h| h.chain_output_hash().unwrap() == record.output_hash.to_hex()));
    }
}

#[test]
fn several_outputs_are_aggregated_when_one_is_not_enough() {
    let (wallet, handles, _) = funded_wallet(&[3_000_000, 2_000_000]);
    // Keep only the two payments (drop change): neither alone reaches 4.5 tXTM.
    let small: Vec<WasmWalletOutput> = handles.into_iter().filter(|h| h.value_micro() < 10_000_000).collect();
    assert_eq!(small.len(), 2);
    let challenge = encode_challenge(&challenge_for(&wallet, ORIGIN, 4_500_000));
    let response = prove(&wallet, &small, &challenge, 200).expect("proof");
    verify_response(&challenge, &response).expect("verifies");
    let wire = Ggbp1WireProof::from_bytes(&response).unwrap();
    assert_eq!(wire.proof.outputs.len(), 2);
    assert!(wire.proof.outputs[0].output_hash < wire.proof.outputs[1].output_hash);
}

#[test]
fn too_little_value_and_unconfirmed_outputs_give_the_same_uniform_error() {
    let (wallet, handles, _) = funded_wallet(&[3_000_000]);
    let too_much = encode_challenge(&challenge_for(&wallet, ORIGIN, 1_000_000_000));
    let e1 = prove(&wallet, &handles, &too_much, 200).unwrap_err();
    // Mined at 100, tip 101, 3 confirmations required: nothing is confirmed yet.
    let fine = encode_challenge(&challenge_for(&wallet, ORIGIN, 1_000_000));
    let e2 = prove(&wallet, &handles, &fine, 101).unwrap_err();
    assert!(e1.contains(NO_PROOF) && e1 == e2, "{e1} / {e2}");
}

#[test]
fn outputs_not_from_the_chain_or_with_a_wrong_hash_are_ineligible() {
    let (wallet, _, outputs) = funded_wallet(&[3_000_000]);
    let challenge = encode_challenge(&challenge_for(&wallet, ORIGIN, 1_000_000));
    let mut request = wallet.request_ggbp1(ORIGIN, &challenge, NOW).unwrap();
    for o in &outputs {
        // No chain hash.
        if let Some(h) = import(&wallet, o, "") {
            assert!(!request.add_candidate(&h, 100));
            assert_eq!(request.ineligible_reason(&h).as_deref(), Some("not imported from the chain"));
        }
        // A chain hash that is not this output's.
        if let Some(h) = import(&wallet, o, &[0x11u8; 32].to_hex()) {
            assert!(!request.add_candidate(&h, 100));
            assert_eq!(request.ineligible_reason(&h).as_deref(), Some("chain hash does not match the output"));
        }
    }
    assert!(request.prepare_ggbp1(200, 3).unwrap_err().contains(NO_PROOF));
}

#[test]
fn the_wallet_refuses_challenges_that_are_not_for_it() {
    let (wallet, _, _) = funded_wallet(&[3_000_000]);
    let base = challenge_for(&wallet, ORIGIN, 1_000_000);
    let reject = |c: &Ggbp1Challenge, origin: &str| wallet.request_ggbp1(origin, &encode_challenge(c), NOW).err();

    // Issued for another site.
    assert!(reject(&base, "https://evil.example").is_some());
    // Another network, or the right network byte with a wrong genesis.
    let mut c = base.clone();
    c.network = Network::MainNet.as_byte();
    assert!(reject(&c, ORIGIN).unwrap().contains("another network"));
    let mut c = base.clone();
    c.genesis_hash = [0; 32];
    assert!(reject(&c, ORIGIN).unwrap().contains("another network"));
    // Expired.
    let mut c = base.clone();
    c.expires_at_unix_seconds = NOW;
    assert!(reject(&c, ORIGIN).unwrap().contains("expired"));
    // Zero threshold.
    let mut c = base.clone();
    c.threshold_micro_xtm = 0;
    assert!(reject(&c, ORIGIN).is_some());
    // Somebody else's subject key.
    let mut c = base.clone();
    c.subject_authentication_public_key = RistrettoPublicKey::from_secret_key(&5u64.into());
    assert!(reject(&c, ORIGIN).unwrap().contains("subject key"));
    // Another generator fingerprint.
    let mut c = base.clone();
    c.commitment_generator_fingerprint = [1; 32];
    assert!(reject(&c, ORIGIN).is_some());
    // Version 2 (or any other) and truncated or padded encodings.
    let mut bytes = encode_challenge(&base);
    bytes[5] = 2;
    assert!(wallet.request_ggbp1(ORIGIN, &bytes, NOW).err().unwrap().contains("version 3"));
    let bytes = encode_challenge(&base);
    assert!(wallet.request_ggbp1(ORIGIN, &bytes[..222], NOW).is_err());
    let mut padded = bytes.clone();
    padded.push(0);
    assert!(wallet.request_ggbp1(ORIGIN, &padded, NOW).is_err());
    // A response where a challenge is expected.
    assert!(parse_challenge(b"GGBP1R\x03").is_err());
}

#[test]
fn origins_must_be_serialised_https_origins() {
    let (wallet, _, _) = funded_wallet(&[3_000_000]);
    for bad in [
        "http://gate.example",
        "https://Gate.example",
        "https://gate.example/",
        "https://gate.example/path",
        "https://user@gate.example",
        "https://gate.example:0443",
        "https://gate.example:99999",
        "gate.example",
        "",
    ] {
        assert!(wallet.subject_public_key_ggbp1(bad).is_err(), "{bad} must be refused");
    }
    for good in ["https://gate.example", "https://gate.example:8443", "http://localhost:5173", "http://127.0.0.1:8080"] {
        assert!(wallet.subject_public_key_ggbp1(good).is_ok(), "{good} must be accepted");
    }
}

#[test]
fn subject_keys_are_per_origin_and_not_wallet_keys() {
    let (wallet, _, _) = funded_wallet(&[3_000_000]);
    let a = wallet.subject_public_key_ggbp1("https://a.example").unwrap();
    let b = wallet.subject_public_key_ggbp1("https://b.example").unwrap();
    assert_ne!(a, b);
    assert_eq!(a, wallet.subject_public_key_ggbp1("https://a.example").unwrap(), "stable for one origin");
    assert_ne!(a, wallet.public_spend_key_hex());
    assert_ne!(a, wallet.public_view_key_hex());
}

#[test]
fn a_proof_is_bound_to_its_challenge() {
    let (wallet, handles, _) = funded_wallet(&[3_000_000]);
    let challenge = challenge_for(&wallet, ORIGIN, 1_000_000);
    let bytes = encode_challenge(&challenge);
    let response = prove(&wallet, &handles, &bytes, 200).unwrap();
    // Same proof against a challenge with a higher threshold or another nonce: rejected.
    let mut other = challenge.clone();
    other.threshold_micro_xtm = 2_000_000;
    assert!(verify_response(&encode_challenge(&other), &response).is_err());
    let mut other = challenge.clone();
    other.nonce = [4; 32];
    assert!(verify_response(&encode_challenge(&other), &response).is_err());
    // A flipped byte anywhere in the proof part is rejected.
    let mut tampered = response.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(verify_response(&bytes, &tampered).is_err());
}

#[test]
fn reference_vectors_verify_and_the_bp_only_negative_fails_at_bulletproofs() {
    fn hex(s: &str) -> Vec<u8> {
        Vec::<u8>::from_hex(s.trim()).unwrap()
    }
    for v in [
        include_str!("../src/ggbp1/vectors/exact_threshold.hex"),
        include_str!("../src/ggbp1/vectors/above_threshold.hex"),
        include_str!("../src/ggbp1/vectors/multiple_outputs.hex"),
        include_str!("../src/ggbp1/vectors/valid_output_authority.hex"),
    ] {
        let wire = Ggbp1WireProof::from_bytes(&hex(v)).expect("vector parses");
        verify_synthetic(&wire.challenge, &wire.proof).expect("vector verifies");
    }
    let negative = Ggbp1WireProof::from_bytes(&hex(include_str!("../src/ggbp1/vectors/bp_only_negative.hex"))).unwrap();
    assert!(matches!(
        verify_synthetic(&negative.challenge, &negative.proof),
        Err(Ggbp1Error::InvalidMinimumProof(_))
    ));
}
