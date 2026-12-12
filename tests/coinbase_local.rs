//! Local (no network) coinbase generate + recover.

use tari_common::configuration::Network;
use tari_common_types::{
    tari_address::{TariAddress, TariAddressFeatures},
    types::PrivateKey,
};
use tari_transaction_components::{
    generate_coinbase,
    consensus::ConsensusManager,
    key_manager::{KeyManager, SecretTransactionKeyManagerInterface, TransactionKeyManagerInterface},
    transaction_components::MemoField,
};
use tari_utilities::{ByteArray, hex::Hex};

#[test]
fn local_coinbase_recoverable_by_address_view_key() {
    let network = Network::LocalNet;
    let recipient = KeyManager::new_random().unwrap();
    let address = TariAddress::new_dual_address(
        recipient.get_view_key().pub_key,
        recipient.get_spend_key().pub_key,
        network,
        TariAddressFeatures::create_one_sided_only(),
        None,
    )
    .unwrap();
    let miner = KeyManager::new_random().unwrap();
    let consensus = ConsensusManager::builder(network).build();
    let constants = consensus.consensus_constants(1);
    let (output, _kernel) = generate_coinbase(
        0u64.into(),
        5_000_000u64.into(),
        1,
        &Default::default(),
        &miner,
        &address,
        true,
        constants,
        Default::default(),
        MemoField::open_unchecked(vec![], tari_transaction_components::transaction_components::memo_field::TxType::Coinbase),
    )
    .expect("coinbase");
    println!(
        "so={} view={} enc_len={} commit={}",
        output.sender_offset_public_key.to_hex(),
        address.public_view_key().unwrap().to_hex(),
        output.encrypted_data.as_bytes().len(),
        output.commitment.to_hex()
    );
    let recovered = recipient
        .try_output_key_recovery(
            &output.commitment,
            &output.encrypted_data,
            &output.sender_offset_public_key,
        )
        .expect("recovery");
    assert!(recovered.is_some(), "coinbase should be recoverable");
    let (key_id, value, _memo, _prov) = recovered.unwrap();
    assert_eq!(value.0, 5_000_000);
    let _ = key_id;
    let _ = PrivateKey::default();
}

#[test]
#[cfg(feature = "vault-localnet-test")]
fn grpc_roundtrip_preserves_coinbase_recovery() {
    use minotari_app_grpc::conversions::transaction_output::grpc_output_with_payref;
    use std::convert::TryInto;
    let network = Network::LocalNet;
    let recipient = KeyManager::new_random().unwrap();
    let address = TariAddress::new_dual_address(
        recipient.get_view_key().pub_key,
        recipient.get_spend_key().pub_key,
        network,
        TariAddressFeatures::create_one_sided_only(),
        None,
    )
    .unwrap();
    let miner = KeyManager::new_random().unwrap();
    let consensus = ConsensusManager::builder(network).build();
    let (output, _kernel) = generate_coinbase(
        0u64.into(),
        5_000_000u64.into(),
        1,
        &Default::default(),
        &miner,
        &address,
        true,
        consensus.consensus_constants(1),
        Default::default(),
        MemoField::open_unchecked(
            vec![],
            tari_transaction_components::transaction_components::memo_field::TxType::Coinbase,
        ),
    )
    .expect("coinbase");
    let grpc = grpc_output_with_payref(output.clone(), None).expect("to grpc");
    println!(
        "grpc enc_len={} commit_len={} so_len={}",
        grpc.encrypted_data.len(),
        grpc.commitment.len(),
        grpc.sender_offset_public_key.len()
    );
    let back: tari_transaction_components::transaction_components::TransactionOutput = grpc
        .try_into()
        .expect("from grpc");
    assert_eq!(
        back.encrypted_data.as_bytes(),
        output.encrypted_data.as_bytes(),
        "encrypted_data must round-trip"
    );
    assert_eq!(
        back.sender_offset_public_key.to_hex(),
        output.sender_offset_public_key.to_hex()
    );
    let recovered = recipient
        .try_output_key_recovery(&back.commitment, &back.encrypted_data, &back.sender_offset_public_key)
        .expect("recovery");
    assert!(recovered.is_some(), "recovery after grpc round-trip");
}
