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

use tari_common::configuration::Network;
use tari_transaction_components::key_manager::{KeyManager, SecretTransactionKeyManagerInterface};

use super::*;
use crate::wallet::{WasmWallet, create_self_utxo_impl};

fn receipt(
    wallet: &WasmWallet,
    recipient: &TariAddress,
    proposal: &Transaction,
    review: &VaultSweepReview,
    amount: u64,
) -> WalletMessageSchnorrSignature {
    let output = serde_json::to_string(&proposal.body.outputs()[0]).unwrap();
    let response: serde_json::Value = serde_json::from_str(
        &wallet
            .confirm_vault_recipient(
                &review.session_id().to_hex(),
                &recipient.to_base58(),
                &output,
                amount,
            )
            .unwrap(),
    )
    .unwrap();
    WalletMessageSchnorrSignature::new(
        UncompressedPublicKey::from_hex(response["nonceHex"].as_str().unwrap()).unwrap(),
        PrivateKey::from_hex(response["signatureHex"].as_str().unwrap()).unwrap(),
    )
}

#[test]
fn independent_signers_complete_sweep_and_reject_coordinator_redirect() {
    let network = Network::Esmeralda;
    let recipient_wallet = WasmWallet::new("esmeralda").unwrap();
    let recipient =
        TariAddress::from_base58(&recipient_wallet.get_address().unwrap().to_base58()).unwrap();
    let mut members = std::array::from_fn::<_, 3, _>(|_| PrivateKey::random(&mut rand::rng()));
    members.sort_by_key(|key| CompressedPublicKey::from_secret_key(key).to_hex());
    let public = std::array::from_fn(|i| CompressedPublicKey::from_secret_key(&members[i]));
    let id = VaultPolicy::enrollment_id(network, &public);
    let proofs = std::array::from_fn(|i| {
        WalletMessageSchnorrSignature::sign(&members[i], id.as_bytes(), &mut rand::rng()).unwrap()
    });
    let policy = VaultPolicy::enroll(network, public, &proofs).unwrap();
    let funding = KeyManager::new_random().unwrap();
    let funding_output = create_self_utxo_impl(&funding, 5_000_000).unwrap();
    let input_mask = funding
        .get_private_key(funding_output.commitment_mask_key_id())
        .unwrap();
    let mut input: TransactionOutput = funding_output.to_transaction_output().unwrap();
    input.script = policy.script().unwrap();

    for (attempt, (pair, amount, fee)) in [
        ([0, 1], 4_999_000, 1000),
        ([0, 2], 4_999_000, 1000),
        ([1, 2], 4_999_000, 1000),
        ([0, 1], 4_998_000, 2000),
    ]
    .into_iter()
    .enumerate()
    {
        let nonces = MaskNonces::fresh();
        let context = FixedHash::new([attempt as u8 + 1; 32]);
        let round = VaultRound::new(
            policy.clone(),
            pair,
            context,
            input.clone(),
            recipient.clone(),
            amount,
            fee,
            nonces.commitments(),
        )
        .unwrap();
        let first = round.commit(pair[0], members[pair[0]].clone()).unwrap();
        let second = round.commit(pair[1], members[pair[1]].clone()).unwrap();
        assert!(round.commit(pair[0], members[pair[1]].clone()).is_none());
        let commitments = [first.commitment(), second.commitment()];
        let first = first.reveal(commitments.clone()).unwrap();
        let second = second.reveal(commitments.clone()).unwrap();
        let reveals = [first.public_shares(), second.public_shares()];
        let coordinator = &first.committed;
        let coordinator_key = coordinator.key.clone();
        let coordinator_offset = coordinator.sender_offset.clone();
        let coordinator_script_nonce = coordinator.script_nonce.clone();
        let coordinator_metadata_nonce = coordinator.metadata_nonce.clone();
        let copied_mask_nonces = MaskNonces {
            input_value: nonces.input_value.clone(),
            input_mask: nonces.input_mask.clone(),
            output_value: nonces.output_value.clone(),
            output_mask: nonces.output_mask.clone(),
        };
        let mut tampered = reveals.clone();
        tampered[1].dh_share = &tampered[1].dh_share + &tampered[1].sender_offset;
        assert!(
            round
                .propose(&commitments, &tampered, &input_mask)
                .is_none()
        );
        let restart = round.commit(pair[0], members[pair[0]].clone()).unwrap();
        assert!(restart.reveal(commitments.clone()).is_none());
        let proposal = round.propose(&commitments, &reveals, &input_mask).unwrap();
        let review = round.review(&proposal, &input_mask).unwrap();
        let recovery = receipt(&recipient_wallet, &recipient, &proposal, &review, amount);
        let first = first
            .approve(&reveals, &proposal, &input_mask, &recovery)
            .unwrap();
        let second = second
            .approve(&reveals, &proposal, &input_mask, &recovery)
            .unwrap();
        assert_eq!(first.session_id(), second.session_id());
        let gates = [first.gate_signature(), second.gate_signature()];
        let partials = [first.sign(&gates).unwrap(), second.sign(&gates).unwrap()];
        if attempt == 0 {
            let other = VaultRound::new(
                policy.clone(),
                pair,
                FixedHash::new([9; 32]),
                input.clone(),
                recipient.clone(),
                4_998_000,
                2000,
                copied_mask_nonces.commitments(),
            )
            .unwrap();
            assert!(other.propose(&commitments, &reveals, &input_mask).is_none());
            let offset = &reveals[0].sender_offset + &reveals[1].sender_offset;
            let redirected = other
                .build_proposal(offset, &shared_secret(&reveals).unwrap(), &input_mask)
                .unwrap();
            let other_review = other.review(&redirected, &input_mask).unwrap();
            let recipient_receipt = receipt(
                &recipient_wallet,
                &recipient,
                &redirected,
                &other_review,
                4_998_000,
            );
            assert!(other_review.verify_recipient(&recipient_receipt));
            assert!(!other_review.verify_recipient(&recovery));
            let challenges = other.challenges(&redirected, &reveals, &gates).unwrap();
            let coordinator_share = VaultPartial {
                approval: WalletMessageSchnorrSignature::sign(
                    &coordinator_key,
                    challenges
                        .approval_digest(&other.context, other_review.session_id())
                        .as_bytes(),
                    &mut rand::rng(),
                )
                .unwrap(),
                script: CompressedSignature::new_from_schnorr(
                    UncompressedSignature::sign_raw_uniform(
                        &coordinator_key,
                        coordinator_script_nonce,
                        &challenges.script,
                    )
                    .unwrap(),
                ),
                metadata: CompressedSignature::new_from_schnorr(
                    UncompressedSignature::sign_raw_uniform(
                        &coordinator_offset,
                        coordinator_metadata_nonce,
                        &challenges.metadata,
                    )
                    .unwrap(),
                ),
                paired_offset: &coordinator_key - &coordinator_offset,
            };
            let honest_share_from_a = VaultPartial {
                approval: partials[1].approval.clone(),
                script: partials[1].script.clone(),
                metadata: partials[1].metadata.clone(),
                paired_offset: partials[1].paired_offset.clone(),
            };
            let attack = other
                .assemble(
                    redirected,
                    &input_mask,
                    &reveals,
                    &[coordinator_share, honest_share_from_a],
                    copied_mask_nonces,
                    challenges,
                )
                .unwrap();
            assert!(VaultRound::validate(other.policy(), &attack, 10).is_none());
            assert!(
                attack.body.outputs()[0]
                    .verify_metadata_signature()
                    .is_err()
            );
        }

        let result = round
            .finalize(
                &commitments,
                &reveals,
                proposal,
                &input_mask,
                &recovery,
                &gates,
                &partials,
                nonces,
                10,
            )
            .unwrap();
        assert_eq!(result.body.inputs().len(), 1);
        assert_eq!(result.body.outputs().len(), 1);
        assert_eq!(result.body.kernels()[0].fee.0, fee);
        assert_eq!(result.body.inputs()[0].output_hash(), input.hash());
        assert!(result.body.outputs()[0].verify_metadata_signature().is_ok());
        assert!(review.verify_recipient(&receipt(
            &recipient_wallet,
            &recipient,
            &result,
            &review,
            amount
        )));
    }
}
