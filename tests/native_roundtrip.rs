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

//! Native validation of the WASM transaction building pipeline:
//! 1. builds a real transaction through the same code path the WASM bindings expose
//! 2. decodes our hand-rolled protobuf bytes with prost mirror types mirroring
//!    `base_layer/core/src/proto/{transaction,types}.proto` and verifies every field
//! 3. runs the node-side internal consistency validator (range proofs, kernel sigs, metadata sigs)

use prost::Message as _;
use tari_common::configuration::Network;
use tari_common_types::tari_address::{TariAddress, TariAddressFeatures};
use tari_l1_wasm::wire;
use tari_transaction_components::{
    crypto_factories::CryptoFactories,
    key_manager::{KeyManager, SecretTransactionKeyManagerInterface, TransactionKeyManagerInterface},
    test_helpers::create_consensus_manager,
    transaction_components::Transaction,
    validation::transaction::TransactionInternalConsistencyValidator,
};
use tari_utilities::ByteArray;

// ---------------------------------------------------------------------------
// Mirror proto definitions (field numbers/types match tari.rpc — the gRPC
// SubmitTransactionRequest schema, which differs from tari.types).
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorRangeProof {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub proof_bytes: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorSignature {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub public_nonce: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub signature: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorComAndPubSignature {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ephemeral_commitment: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub ephemeral_pubkey: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub u_a: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub u_x: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "5")]
    pub u_y: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorOutputFeatures {
    #[prost(uint32, optional, tag = "1")]
    pub version: Option<u32>,
    #[prost(uint32, optional, tag = "2")]
    pub output_type: Option<u32>,
    #[prost(uint64, optional, tag = "3")]
    pub maturity: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub coinbase_extra: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "6")]
    pub range_proof_type: Option<u32>,
}

/// tari.rpc.TransactionOutput: commitment is raw bytes at tag 2; script at 5.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorTransactionOutput {
    #[prost(message, optional, tag = "1")]
    pub features: Option<MirrorOutputFeatures>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub commitment: Option<Vec<u8>>,
    #[prost(message, optional, tag = "3")]
    pub range_proof: Option<MirrorRangeProof>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub hash: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "5")]
    pub script: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub sender_offset_public_key: Option<Vec<u8>>,
    #[prost(message, optional, tag = "7")]
    pub metadata_signature: Option<MirrorComAndPubSignature>,
    #[prost(bytes = "vec", optional, tag = "8")]
    pub covenant: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "9")]
    pub version: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "10")]
    pub encrypted_data: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "11")]
    pub minimum_value_promise: Option<u64>,
}

/// tari.rpc.TransactionInput: script_signature is tag 7 (tari.types uses 6).
#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorTransactionInput {
    #[prost(message, optional, tag = "1")]
    pub features: Option<MirrorOutputFeatures>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub commitment: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub hash: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub script: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "5")]
    pub input_data: Option<Vec<u8>>,
    #[prost(message, optional, tag = "7")]
    pub script_signature: Option<MirrorComAndPubSignature>,
    #[prost(bytes = "vec", optional, tag = "8")]
    pub sender_offset_public_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "9")]
    pub output_hash: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "10")]
    pub covenant: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "11")]
    pub version: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "12")]
    pub encrypted_data: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "13")]
    pub minimum_value_promise: Option<u64>,
    #[prost(message, optional, tag = "14")]
    pub metadata_signature: Option<MirrorComAndPubSignature>,
    #[prost(bytes = "vec", optional, tag = "15")]
    pub rangeproof_hash: Option<Vec<u8>>,
}

/// tari.rpc.TransactionKernel: excess is raw bytes at tag 6.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorTransactionKernel {
    #[prost(uint32, optional, tag = "1")]
    pub features: Option<u32>,
    #[prost(uint64, optional, tag = "2")]
    pub fee: Option<u64>,
    #[prost(uint64, optional, tag = "3")]
    pub lock_height: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub excess: Option<Vec<u8>>,
    #[prost(message, optional, tag = "7")]
    pub excess_sig: Option<MirrorSignature>,
    #[prost(uint32, optional, tag = "9")]
    pub version: Option<u32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorAggregateBody {
    #[prost(message, repeated, tag = "1")]
    pub inputs: Vec<MirrorTransactionInput>,
    #[prost(message, repeated, tag = "2")]
    pub outputs: Vec<MirrorTransactionOutput>,
    #[prost(message, repeated, tag = "3")]
    pub kernels: Vec<MirrorTransactionKernel>,
}

/// tari.rpc.Transaction: offset/script_offset are raw bytes.
#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorTransaction {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub offset: Option<Vec<u8>>,
    #[prost(message, optional, tag = "2")]
    pub body: Option<MirrorAggregateBody>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub script_offset: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MirrorSubmitTransactionRequest {
    #[prost(message, optional, tag = "1")]
    pub transaction: Option<MirrorTransaction>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn vault_receipt_is_bound_to_recipient_session_and_output() {
    use tari_common_types::types::{FixedHash, WalletMessageSchnorrSignature};
    use tari_l1_wasm::vault::VaultPolicy;
    use tari_l1_wasm::wallet::{
        WasmWallet, review_vault_sweep, vault_recipient_output_hash,
        verify_vault_recipient_confirmation,
    };
    use tari_script::{ExecutionStack, StackItem};
    use tari_transaction_components::TransactionBuilder;
    use tari_utilities::hex::Hex;

    let alice = KeyManager::new_random().unwrap();
    let bob = WasmWallet::new("esmeralda").unwrap();
    let address = bob.get_address().unwrap().to_base58();
    let input = tari_l1_wasm::wallet::create_self_utxo_impl(&alice, 5_000_000).unwrap();
    let network = Network::Esmeralda;
    let rules = create_consensus_manager();
    let recipient = TariAddress::from_base58(&address).unwrap();
    let mut members = [
        KeyManager::new_random().unwrap(),
        KeyManager::new_random().unwrap(),
        KeyManager::new_random().unwrap(),
    ];
    members.sort_by_key(|member| member.get_spend_key().pub_key.to_hex());
    let keys = std::array::from_fn(|i| members[i].get_spend_key().pub_key);
    let id = VaultPolicy::enrollment_id(network, &keys);
    let proofs: [WalletMessageSchnorrSignature; 3] = std::array::from_fn(|i| {
        members[i]
            .sign_message_with_spend_key(id.as_bytes(), None)
            .unwrap()
    });
    assert!(VaultPolicy::enroll(Network::LocalNet, keys.clone(), &proofs).is_none());
    let mut duplicates = keys.clone();
    duplicates[1] = duplicates[0].clone();
    assert!(VaultPolicy::enroll(network, duplicates, &proofs).is_none());
    let policy = VaultPolicy::enroll(network, keys, &proofs).unwrap();
    let input_mask = alice
        .get_private_key(input.commitment_mask_key_id())
        .unwrap();
    let mut resolved = input.to_transaction_output().unwrap();
    assert!(!policy.matches_output(&resolved));
    resolved.script = policy.script().unwrap();

    let gates: [_; 3] = std::array::from_fn(|i| {
        let spend = members[i].get_spend_key();
        let sig = members[i]
            .sign_script_message(&spend.key_id, id.as_bytes())
            .unwrap();
        StackItem::Signature(sig)
    });
    let stack = |indices: &[usize]| {
        let mut stack = ExecutionStack::default();
        for &i in indices {
            stack.push(gates[i].clone()).unwrap();
        }
        stack
    };
    for pair in [[0, 1], [0, 2], [1, 2]] {
        assert_eq!(
            resolved.script.execute(&stack(&pair)).unwrap(),
            StackItem::PublicKey(policy.quorum(pair).unwrap())
        );
    }
    assert!(resolved.script.execute(&stack(&[0])).is_err());
    assert!(resolved.script.execute(&stack(&[1, 0])).is_err());

    let fee = 1000;
    let build = || {
        let mut builder =
            TransactionBuilder::new(rules.consensus_constants(0).clone(), alice.clone(), network)
                .unwrap();
        builder
            .with_fee(fee.into())
            .with_input(input.clone())
            .unwrap();
        builder
            .add_stealth_recipient(
                recipient.clone(),
                4_999_000u64.into(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
        builder.reserve_sender_offset_keys(&[]).unwrap();
        let mut tx = builder.build().unwrap().transaction;
        tx.body.inputs_mut_with_outputs().0[0].add_output_data(resolved.clone());
        tx
    };
    let tx = build();
    let output = tx
        .body
        .outputs()
        .iter()
        .find(|o| {
            bob.is_output_mine(
                &o.commitment.to_hex(),
                &o.encrypted_data.to_hex(),
                &o.sender_offset_public_key.to_hex(),
            )
            .unwrap()
        })
        .unwrap();
    let derive = |candidate, fee, quorum, amount| {
        review_vault_sweep(
            &policy,
            quorum,
            &FixedHash::new([2; 32]),
            &resolved,
            &input_mask,
            &recipient,
            amount,
            fee,
            candidate,
        )
    };
    let review = derive(&tx, fee, [0, 1], 4_999_000).unwrap();
    let session = review.session_id().to_hex();
    assert_ne!(
        derive(&tx, fee, [0, 2], 4_999_000).unwrap().session_id(),
        review.session_id()
    );
    assert!(derive(&tx, fee, [0, 0], 4_999_000).is_none());
    assert!(derive(&tx, fee + 1, [0, 1], 4_999_000).is_none());
    assert!(derive(&tx, fee, [0, 1], 4_999_001).is_none());
    let mut extra = tx.clone();
    extra.body.add_output(output.clone());
    assert!(derive(&extra, fee, [0, 1], 4_999_000).is_none());
    let receipt: serde_json::Value = serde_json::from_str(
        &bob.confirm_vault_recipient(
            &session,
            &address,
            &serde_json::to_string(output).unwrap(),
            4_999_000,
        )
        .unwrap(),
    )
    .unwrap();
    let signature = WalletMessageSchnorrSignature::new(
        tari_common_types::types::UncompressedPublicKey::from_hex(
            receipt["nonceHex"].as_str().unwrap(),
        )
        .unwrap(),
        tari_common_types::types::PrivateKey::from_hex(receipt["signatureHex"].as_str().unwrap())
            .unwrap(),
    );
    assert!(review.verify_recipient(&signature));
    assert!(
        !derive(&build(), fee, [0, 1], 4_999_000)
            .unwrap()
            .verify_recipient(&signature)
    );
    let check = |session: &str, hash: &str, addr: &str, amount| {
        verify_vault_recipient_confirmation(
            "esmeralda",
            addr,
            session,
            hash,
            amount,
            receipt["nonceHex"].as_str().unwrap(),
            receipt["signatureHex"].as_str().unwrap(),
        )
        .unwrap()
    };
    let hash = vault_recipient_output_hash(output.clone()).to_hex();
    assert_eq!(
        receipt["reviewedOutputHashHex"].as_str(),
        Some(hash.as_str())
    );
    assert!(check(&session, &hash, &address, 4_999_000));
    assert!(!check(&"13".repeat(32), &hash, &address, 4_999_000));
    assert!(!check(&session, &"14".repeat(32), &address, 4_999_000));
    assert!(!check(&session, &hash, &address, 4_999_001));
    let other = WasmWallet::new("esmeralda")
        .unwrap()
        .get_address()
        .unwrap()
        .to_base58();
    assert!(!check(&session, &hash, &other, 4_999_000));
}

fn build_two_wallet_tx() -> (Transaction, u64) {
    let alice = KeyManager::new_random().expect("alice km");
    let bob = KeyManager::new_random().expect("bob km");
    let bob_view = bob.get_view_key().pub_key.clone();
    let bob_spend = bob.get_spend_key().pub_key.clone();
    let bob_address = TariAddress::new_dual_address(
        bob_view,
        bob_spend,
        Network::Esmeralda,
        TariAddressFeatures::create_one_sided_only(),
        None,
    )
    .expect("address");

    let input = tari_l1_wasm::wallet::create_self_utxo_impl(&alice, 5_000_000).expect("utxo");
    let (tx, fee, _change_val, _change_comm) = tari_l1_wasm::wallet::build_stealth_payment(
        &alice,
        Network::Esmeralda,
        vec![input],
        vec![None],
        vec![(bob_address, 1_000_000)],
        2,
        0,
        0,
        false,
    )
    .expect("tx build");
    (tx, fee)
}

#[test]
fn proto_bytes_decode_to_expected_fields() {
    let (tx, fee) = build_two_wallet_tx();

    // SubmitTransactionRequest wrapper
    let request_bytes = wire::submit_transaction_request_bytes(&tx).expect("encode submit request");
    let request = MirrorSubmitTransactionRequest::decode(request_bytes.as_slice()).expect("decode request");
    let decoded = request.transaction.expect("request must carry a transaction");

    // Direct transaction encoding must equal the wrapped one
    let tx_bytes = wire::transaction_proto_bytes(&tx).expect("encode tx");
    let direct = MirrorTransaction::decode(tx_bytes.as_slice()).expect("decode tx");
    assert_eq!(decoded, direct, "wrapped and raw encodings must agree");

    // offset / script_offset round-trip (raw bytes in tari.rpc)
    assert_eq!(
        decoded.offset.clone().unwrap(),
        tx.offset.as_bytes().to_vec()
    );
    assert_eq!(
        decoded.script_offset.clone().unwrap(),
        tx.script_offset.as_bytes().to_vec()
    );

    // Body structure
    let body = decoded.body.expect("body");
    assert_eq!(body.inputs.len(), tx.body.inputs().len());
    assert_eq!(body.outputs.len(), tx.body.outputs().len());
    assert_eq!(body.kernels.len(), tx.body.kernels().len());

    // Kernel fields (proto3 omits zero-valued scalars, so decode with defaults)
    let kernel = &body.kernels[0];
    let native_kernel = tx.body.kernels().first().unwrap();
    assert_eq!(kernel.fee.unwrap_or(0), fee);
    assert_eq!(kernel.lock_height.unwrap_or(0), native_kernel.lock_height);
    assert_eq!(kernel.version.unwrap_or(0), native_kernel.version as u32);
    assert_eq!(
        kernel.excess.clone().unwrap(),
        native_kernel.excess.as_bytes().to_vec()
    );
    assert_eq!(
        kernel.excess_sig.as_ref().and_then(|s| s.signature.clone()).unwrap(),
        native_kernel.excess_sig.get_signature().as_bytes().to_vec()
    );
    assert_eq!(
        kernel.excess_sig.as_ref().and_then(|s| s.public_nonce.clone()).unwrap(),
        native_kernel
            .excess_sig
            .get_compressed_public_nonce()
            .as_bytes()
            .to_vec()
    );

    // Output fields: commitment + range proof present and well-sized
    for (mirror, native) in body.outputs.iter().zip(tx.body.outputs()) {
        assert_eq!(
            mirror.commitment.clone().unwrap(),
            native.commitment.as_bytes().to_vec()
        );
        assert!(mirror.range_proof.is_some(), "range proof required");
        assert!(mirror.metadata_signature.is_some(), "metadata signature required");
        assert_eq!(
            mirror.minimum_value_promise.unwrap_or(0),
            native.minimum_value_promise.as_u64()
        );
        assert!(!mirror.script.as_ref().unwrap().is_empty());
    }

    // Input fields
    for (mirror, _native) in body.inputs.iter().zip(tx.body.inputs()) {
        assert!(mirror.commitment.is_some(), "input must be full (non-compact)");
        assert!(mirror.metadata_signature.is_some());
        assert!(mirror.features.is_some());
    }
}

#[test]
fn compact_inputs_validate_after_lookup_by_chain_hash() {
    use tari_transaction_components::transaction_components::SpentOutput;
    use tari_l1_wasm::wallet::{build_stealth_payment, create_self_utxo_impl};
    let km = KeyManager::new_random().unwrap();
    let address = TariAddress::new_dual_address(
        km.get_view_key().pub_key.clone(), km.get_spend_key().pub_key.clone(),
        Network::Esmeralda, TariAddressFeatures::create_one_sided_only(), None,
    ).unwrap();
    let mut utxos = std::collections::HashMap::new();
    let mut records = Vec::new();
    for value in [2_000_000, 3_000_000] {
        let mut input = create_self_utxo_impl(&km, value).unwrap();
        let output = input.to_transaction_output().unwrap();
        let hash = output.hash();
        utxos.insert(hash, output);
        input.set_range_proof(None);
        assert_ne!(input.output_hash(), hash);
        records.push((input, Some(hash)));
    }
    records.sort_by_key(|(input, _)| std::cmp::Reverse(input.output_hash()));
    let (inputs, hashes) = records.into_iter().unzip();
    let (tx, ..) = build_stealth_payment(&km, Network::Esmeralda, inputs, hashes,
        vec![(address, 4_000_000)], 2, 0, 0, false).unwrap();
    let mut received: Transaction = serde_json::from_slice(&serde_json::to_vec(&tx).unwrap()).unwrap();
    let (inputs, _) = received.body.inputs_mut_with_outputs();
    assert_eq!(inputs.len(), 2);
    assert!(inputs[0].output_hash() < inputs[1].output_hash());
    for input in inputs {
        assert!(input.is_compact());
        input.spent_output = SpentOutput::create_from_output(utxos.remove(&input.output_hash()).unwrap());
    }
    TransactionInternalConsistencyValidator::new(false, create_consensus_manager(), CryptoFactories::default())
        .validate(&received, None, None, u64::MAX).unwrap();
}

#[test]
fn built_tx_passes_internal_consistency_validation() {
    let (tx, fee) = build_two_wallet_tx();
    let rules = create_consensus_manager();
    let factories = CryptoFactories::default();
    let validator = TransactionInternalConsistencyValidator::new(false, rules, factories);
    validator
        .validate(&tx, None, None, u64::MAX)
        .unwrap_or_else(|e| panic!("internal consistency validation failed: {e}"));

    let kernel = tx.body.kernels().first().expect("kernel");
    assert_eq!(kernel.fee.as_u64(), fee);
    assert_eq!(tx.body.outputs().len(), 2, "recipient + change expected for this setup");
    assert_eq!(tx.body.inputs().len(), 1);
}

#[test]
fn json_serialization_matches_serde_schema() {
    let (tx, _fee) = build_two_wallet_tx();
    let json = serde_json::to_string(&tx).expect("json");
    let parsed: Transaction = serde_json::from_str(&json).expect("json roundtrip");
    assert_eq!(parsed, tx);
}
