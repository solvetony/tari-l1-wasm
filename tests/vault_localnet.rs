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

//! Diagnostic harness: run the node's own internal-consistency validator over a transaction JSON
//! (as produced by `WasmSignedTransaction::toJson()`) and print the exact consensus error, which
//! `SubmitTransaction` itself never reports — it only answers REJECTED.
//!
//!   TX_JSON=path/to/tx.json [TX_NETWORK=mainnet] [TX_HEIGHT=331681] \
//!     cargo test -p tari_l1_wasm --test validate_tx_json -- --nocapture
//!
//! A pass here means the transaction is internally sound, so a REJECTED verdict comes from the
//! chain-linked checks instead: the spent output is missing from the UTXO set (already spent, or
//! the wallet's view of it is stale) or the input is compact.

#![cfg(all(feature = "vault-localnet-test", not(target_arch = "wasm32")))]

use std::{env, process::Command};

use minotari_app_grpc::tari_rpc::{
    GetBlocksRequest, SubmitTransactionRequest, SubmitTransactionResult,
    base_node_client::BaseNodeClient,
};
use prost::Message;
use tari_common::configuration::Network;
use tari_common_types::{
    tari_address::{TariAddress, TariAddressFeatures},
    types::{
        CompressedPublicKey, FixedHash, PrivateKey, UncompressedPublicKey,
        WalletMessageSchnorrSignature,
    },
};
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_l1_wasm::{
    vault::{
        VaultPolicy,
        round::{VaultRound, sweep::MaskNonces},
    },
    wallet::{WasmWallet, constants_for_height},
    wire,
};
use tari_transaction_components::{
    TransactionBuilder,
    key_manager::{
        KeyManager, SecretTransactionKeyManagerInterface, TransactionKeyManagerInterface,
    },
    transaction_builder::RecipientSpec,
    transaction_components::{Transaction, TransactionOutput, WalletOutput},
};
use tari_utilities::{ByteArray, hex::Hex};

const VAULT_VALUE: u64 = 5_000_000;
const SWEEP_FEE: u64 = 20_000;

#[tokio::test]
#[ignore = "requires a fresh stock LocalNet node and the stock miner on loopback"]
async fn stock_localnet_accepts_each_vault_quorum_and_recipient_recovers() {
    let network = Network::LocalNet;
    let recipient = WasmWallet::new("localnet").unwrap();
    let destination =
        TariAddress::from_base58(&recipient.get_address().unwrap().to_base58()).unwrap();
    let miner = KeyManager::new_random().unwrap();
    let mining_address = TariAddress::new_dual_address(
        miner.get_view_key().pub_key,
        miner.get_spend_key().pub_key,
        network,
        TariAddressFeatures::create_one_sided_only(),
        None,
    )
    .unwrap();
    let port: u16 = env::var("TARI_VAULT_LOCALNET_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let endpoint = format!("http://127.0.0.1:{port}");
    let miner_bin = env::var("TARI_VAULT_LOCALNET_MINER").unwrap();
    let miner_dir = env::var("TARI_VAULT_LOCALNET_MINER_DIR").unwrap();
    let mine = |count: u64| {
        let status = Command::new(&miner_bin)
            .args([
                "--network",
                "localnet",
                "--base-path",
                &miner_dir,
                "--non-interactive",
                "--max-blocks",
                &count.to_string(),
                "-p",
                &format!("miner.base_node_grpc_address={endpoint}"),
                "-p",
                &format!(
                    "miner.wallet_payment_address={}",
                    mining_address.to_base58()
                ),
                "-p",
                "miner.num_mining_threads=1",
                "-p",
                "miner.proof_of_work_algo=sha3x",
                "-p",
                "miner.mine_on_tip_only=false",
            ])
            .status()
            .unwrap();
        assert!(status.success(), "LocalNet miner exited with {status}");
    };
    let mut client = BaseNodeClient::connect(endpoint.clone()).await.unwrap();
    let mut members = std::array::from_fn::<_, 3, _>(|_| PrivateKey::random(&mut rand::rng()));
    members.sort_by_key(|key| CompressedPublicKey::from_secret_key(key).to_hex());
    let keys = std::array::from_fn(|i| CompressedPublicKey::from_secret_key(&members[i]));
    let id = VaultPolicy::enrollment_id(network, &keys);
    let proofs = std::array::from_fn(|i| {
        WalletMessageSchnorrSignature::sign(&members[i], id.as_bytes(), &mut rand::rng()).unwrap()
    });
    let policy = VaultPolicy::enroll(network, keys, &proofs).unwrap();
    mine(4);
    let coinbase = block_outputs(&mut client, 1)
        .await
        .into_iter()
        .find(|output| output.is_coinbase())
        .unwrap();
    let (mask, value, memo, _) = miner
        .try_output_key_recovery(
            &coinbase.commitment,
            &coinbase.encrypted_data,
            &coinbase.sender_offset_public_key,
        )
        .unwrap()
        .unwrap();
    let reward = WalletOutput::new_imported(value, mask, memo, coinbase, &miner).unwrap();
    let mut funding =
        TransactionBuilder::new(constants_for_height(network, 5), miner.clone(), network).unwrap();
    funding
        .with_fee(100_000u64.into())
        .with_input(reward)
        .unwrap()
        .with_change_required();
    for _ in 0..3 {
        funding
            .with_recipient_spec(
                RecipientSpec::stealth(
                    mining_address.clone(),
                    VAULT_VALUE.into(),
                    Default::default(),
                    Default::default(),
                )
                .with_script(policy.script().unwrap()),
            )
            .unwrap();
    }
    funding.reserve_sender_offset_keys(&[]).unwrap();
    submit(&mut client, &funding.build().unwrap().transaction).await;
    mine(1);
    let vaults: Vec<_> = block_outputs(&mut client, 5)
        .await
        .into_iter()
        .filter(|output| policy.matches_output(output))
        .collect();
    assert_eq!(vaults.len(), 3);
    for (index, (input, pair)) in vaults.iter().zip([[0, 1], [0, 2], [1, 2]]).enumerate() {
        let (mask, value, _, _) = miner
            .try_output_key_recovery(
                &input.commitment,
                &input.encrypted_data,
                &input.sender_offset_public_key,
            )
            .unwrap()
            .unwrap();
        assert_eq!(value.0, VAULT_VALUE);
        let input_mask = miner.get_private_key(&mask).unwrap();
        let nonces = MaskNonces::fresh();
        let mut attempt = [0; 32];
        rand::fill(&mut attempt);
        let amount = VAULT_VALUE - SWEEP_FEE;
        let round = VaultRound::new(
            &policy,
            pair,
            FixedHash::new(attempt),
            input,
            &destination,
            amount,
            SWEEP_FEE,
            nonces.commitments(),
        )
        .unwrap();
        let first = round.commit(pair[0], members[pair[0]].clone()).unwrap();
        let second = round.commit(pair[1], members[pair[1]].clone()).unwrap();
        let commitments = [first.commitment(), second.commitment()];
        let first = first.reveal(commitments.clone()).unwrap();
        let second = second.reveal(commitments.clone()).unwrap();
        let reveals = [first.public_shares(), second.public_shares()];
        let candidate = round.propose(&commitments, &reveals, &input_mask).unwrap();
        let review = round.review(&candidate, &input_mask).unwrap();
        let receipt: serde_json::Value = serde_json::from_str(
            &recipient
                .confirm_vault_recipient(
                    &review.session_id().to_hex(),
                    &destination.to_base58(),
                    &serde_json::to_string(&candidate.body.outputs()[0]).unwrap(),
                    amount,
                )
                .unwrap(),
        )
        .unwrap();
        let receipt = WalletMessageSchnorrSignature::new(
            UncompressedPublicKey::from_hex(receipt["nonceHex"].as_str().unwrap()).unwrap(),
            PrivateKey::from_hex(receipt["signatureHex"].as_str().unwrap()).unwrap(),
        );
        let first = first
            .approve(&reveals, &candidate, &input_mask, &receipt)
            .unwrap();
        let second = second
            .approve(&reveals, &candidate, &input_mask, &receipt)
            .unwrap();
        let gates = [first.gate_signature(), second.gate_signature()];
        let partials = [first.sign(&gates).unwrap(), second.sign(&gates).unwrap()];
        let height = 6 + index as u64;
        let finalized = round
            .finalize(
                &commitments,
                &reveals,
                candidate,
                &input_mask,
                &receipt,
                &gates,
                &partials,
                nonces,
                height,
            )
            .unwrap();
        submit(&mut client, &finalized).await;
        mine(1);
        let hash = finalized.body.outputs()[0].hash();
        let mined = block_outputs(&mut client, height)
            .await
            .into_iter()
            .find(|output| output.hash() == hash)
            .unwrap();
        let recovered = recipient
            .view_output(
                &mined.commitment.to_hex(),
                &mined.encrypted_data.to_hex(),
                &mined.sender_offset_public_key.to_hex(),
            )
            .unwrap();
        assert_eq!(recovered.value_micro(), amount);
    }
}

async fn block_outputs(
    client: &mut BaseNodeClient<tonic::transport::Channel>,
    height: u64,
) -> Vec<TransactionOutput> {
    client
        .get_blocks(GetBlocksRequest {
            heights: vec![height],
        })
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap()
        .block
        .unwrap()
        .body
        .unwrap()
        .outputs
        .into_iter()
        .map(|output| output.try_into().unwrap())
        .collect()
}

async fn submit(
    client: &mut BaseNodeClient<tonic::transport::Channel>,
    tx: &Transaction,
) {
    let request = SubmitTransactionRequest::decode(
        wire::submit_transaction_request_bytes(tx)
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let result = client
        .submit_transaction(request)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        result.result,
        SubmitTransactionResult::Accepted as i32,
        "{result:?}"
    );
}
