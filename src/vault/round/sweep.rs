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

use tari_common_types::types::{
    ComAndPubSignature, CommitmentFactory, CompressedCommitment, CompressedSignature,
    UncompressedComAndPubSignature, UncompressedSignature,
};
use tari_crypto::commitment::HomomorphicCommitmentFactory;
use tari_script::{ExecutionStack, StackItem, push_pubkey_script};
use tari_transaction_components::{
    MicroMinotari,
    consensus::ConsensusManager,
    crypto_factories::CryptoFactories,
    key_manager::{KeyManager, TransactionKeyManagerInterface},
    transaction_components::{
        EncryptedData, MemoField, TransactionInput, TransactionInputVersion, TransactionKernel,
        TransactionKernelVersion, TransactionOutputVersion,
        memo_field::TxType,
        one_sided::{public_key_to_output_encryption_key, public_key_to_output_spending_key},
    },
    validation::transaction::TransactionInternalConsistencyValidator,
};

use super::*;
use crate::wallet::review_vault_sweep;

#[derive(Clone, PartialEq, Eq)]
pub struct MaskCommitments {
    pub input: CompressedCommitment,
    pub output: CompressedCommitment,
}

impl MaskCommitments {
    pub(super) fn valid(&self) -> bool {
        self.input != Default::default()
            && self.output != Default::default()
            && self.input != self.output
            && self.input.to_commitment().is_ok()
            && self.output.to_commitment().is_ok()
    }
}

pub struct MaskNonces {
    input_value: PrivateKey,
    input_mask: PrivateKey,
    output_value: PrivateKey,
    output_mask: PrivateKey,
}

impl MaskNonces {
    pub fn fresh() -> Self {
        let mut rng = rand::rng();
        Self {
            input_value: PrivateKey::random(&mut rng),
            input_mask: PrivateKey::random(&mut rng),
            output_value: PrivateKey::random(&mut rng),
            output_mask: PrivateKey::random(&mut rng),
        }
    }

    pub fn commitments(&self) -> MaskCommitments {
        let factory = CommitmentFactory::default();
        MaskCommitments {
            input: CompressedCommitment::from_commitment(
                factory.commit(&self.input_mask, &self.input_value),
            ),
            output: CompressedCommitment::from_commitment(
                factory.commit(&self.output_mask, &self.output_value),
            ),
        }
    }
}

pub struct VaultPartial {
    pub approval: WalletMessageSchnorrSignature,
    pub script: CompressedSignature,
    pub metadata: CompressedSignature,
    pub paired_offset: PrivateKey,
}

impl VaultPartial {
    pub(super) fn sign(
        signer: CommittedSigner,
        session: &FixedHash,
        challenges: &Challenges,
    ) -> Option<Self> {
        let approval = WalletMessageSchnorrSignature::sign(
            &signer.key,
            challenges
                .approval_digest(&signer.round.context, session)
                .as_bytes(),
            &mut rand::rng(),
        )
        .ok()?;
        let script = UncompressedSignature::sign_raw_uniform(
            &signer.key,
            signer.script_nonce,
            &challenges.script,
        )
        .ok()?;
        let metadata = UncompressedSignature::sign_raw_uniform(
            &signer.sender_offset,
            signer.metadata_nonce,
            &challenges.metadata,
        )
        .ok()?;
        Some(Self {
            approval,
            script: CompressedSignature::new_from_schnorr(script),
            metadata: CompressedSignature::new_from_schnorr(metadata),
            paired_offset: &signer.key - &signer.sender_offset,
        })
    }
}

pub(super) struct Challenges {
    stack: ExecutionStack,
    script: [u8; 64],
    metadata: [u8; 64],
}

impl Challenges {
    fn approval_digest(&self, context: &FixedHash, session: &FixedHash) -> FixedHash {
        let mut bytes = b"outruna-vault-signing-approval-v1".to_vec();
        bytes.extend(context.as_bytes());
        bytes.extend(session.as_bytes());
        bytes.extend(self.script);
        bytes.extend(self.metadata);
        digest(&bytes)
    }
}

impl VaultRound {
    pub fn propose(
        &self,
        commitments: &[VaultCommitment; 2],
        reveals: &[VaultReveal; 2],
        input_mask: &PrivateKey,
    ) -> Option<Transaction> {
        let offset = self.verify_reveals(commitments, reveals)?;
        self.build_proposal(offset, &shared_secret(reveals)?, input_mask)
    }

    /// Rotation: sweep the vault input to a new policy-script UTXO.
    /// Returns the proposal plus the new deposit mask (derived from the signer DH).
    pub fn propose_rotation(
        &self,
        commitments: &[VaultCommitment; 2],
        reveals: &[VaultReveal; 2],
        input_mask: &PrivateKey,
        new_policy: &VaultPolicy,
    ) -> Option<(Transaction, PrivateKey)> {
        let offset = self.verify_reveals(commitments, reveals)?;
        let dh = shared_secret(reveals)?;
        let output_mask = public_key_to_output_spending_key(&dh).ok()?;
        let tx = self.build_rotation_proposal(offset, &dh, input_mask, new_policy, &output_mask)?;
        Some((tx, output_mask))
    }

    fn build_rotation_proposal(
        &self,
        offset: UncompressedPublicKey,
        dh: &CompressedPublicKey,
        input_mask: &PrivateKey,
        new_policy: &VaultPolicy,
        output_mask: &PrivateKey,
    ) -> Option<Transaction> {
        let encryption_key = public_key_to_output_encryption_key(dh).ok()?;
        let factory = CommitmentFactory::default();
        if CompressedCommitment::from_commitment(
            factory.commit_value(input_mask, self.amount.checked_add(self.fee)?),
        ) != self.input.commitment
        {
            return None;
        }
        let key_manager = KeyManager::new_random().ok()?;
        let mask_id = key_manager
            .create_encrypted_key(output_mask.clone(), None)
            .ok()?;
        let commitment =
            CompressedCommitment::from_commitment(factory.commit_value(output_mask, self.amount));
        let memo = MemoField::new_empty();
        let encrypted_data = EncryptedData::encrypt_data(
            &encryption_key,
            &commitment,
            self.amount.into(),
            output_mask,
            memo,
        )
        .ok()?;
        let output = TransactionOutput::new_current_version(
            Default::default(),
            commitment,
            Some(
                key_manager
                    .construct_range_proof(&mask_id, self.amount, 0)
                    .ok()?,
            ),
            new_policy.script().ok()?,
            CompressedPublicKey::new_from_pk(offset),
            Default::default(),
            Default::default(),
            encrypted_data,
            MicroMinotari::zero(),
        );
        let mut rng = rand::rng();
        let kernel_offset = PrivateKey::random(&mut rng);
        let excess = &(output_mask - input_mask) - &kernel_offset;
        let excess_pub = CompressedPublicKey::from_secret_key(&excess);
        let nonce = PrivateKey::random(&mut rng);
        let challenge = TransactionKernel::build_kernel_signature_challenge(
            TransactionKernelVersion::get_current_version(),
            &CompressedPublicKey::from_secret_key(&nonce),
            &excess_pub,
            self.fee.into(),
            0,
            &Default::default(),
            &None,
        );
        let signature = UncompressedSignature::sign_raw_uniform(&excess, nonce, &challenge).ok()?;
        let kernel = TransactionKernel::new_current_version(
            Default::default(),
            self.fee.into(),
            0,
            CompressedCommitment::from_commitment(factory.commit_value(&excess, 0)),
            CompressedSignature::new_from_schnorr(signature),
            None,
        );
        let mut input = TransactionInput::new_with_output_hash(
            self.input.hash(),
            Default::default(),
            Default::default(),
        );
        input.add_output_data(self.input.clone());
        Some(Transaction::new(
            vec![input],
            vec![output],
            vec![kernel],
            kernel_offset,
            PrivateKey::default(),
        ))
    }

    /// Rotation review: destination is the new policy, not a personal recipient receipt.
    pub fn verify_rotation(
        &self,
        commitments: &[VaultCommitment; 2],
        reveals: &[VaultReveal; 2],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        new_policy: &VaultPolicy,
    ) -> Option<VaultSweepReview> {
        let offset = self.verify_reveals(commitments, reveals)?;
        let [output] = proposal.body.outputs().as_slice() else {
            return None;
        };
        if CompressedPublicKey::new_from_pk(offset) != output.sender_offset_public_key {
            return None;
        }
        if !new_policy.matches_output(output) {
            return None;
        }
        self.review(proposal, input_mask)
    }

    fn build_proposal(
        &self,
        offset: UncompressedPublicKey,
        dh: &CompressedPublicKey,
        input_mask: &PrivateKey,
    ) -> Option<Transaction> {
        let output_mask = public_key_to_output_spending_key(dh).ok()?;
        let encryption_key = public_key_to_output_encryption_key(dh).ok()?;
        let factory = CommitmentFactory::default();
        if CompressedCommitment::from_commitment(
            factory.commit_value(input_mask, self.amount.checked_add(self.fee)?),
        ) != self.input.commitment
        {
            return None;
        }
        let key_manager = KeyManager::new_random().ok()?;
        let mask_id = key_manager
            .create_encrypted_key(output_mask.clone(), None)
            .ok()?;
        let script_key = key_manager
            .stealth_address_script_spending_key(&mask_id, self.recipient.public_spend_key())
            .ok()?;
        let commitment =
            CompressedCommitment::from_commitment(factory.commit_value(&output_mask, self.amount));
        let memo = MemoField::new_open(
            self.recipient.get_memo_field_payment_id_bytes(),
            TxType::PaymentToOther,
        )
        .ok()?;
        let encrypted_data = EncryptedData::encrypt_data(
            &encryption_key,
            &commitment,
            self.amount.into(),
            &output_mask,
            memo,
        )
        .ok()?;
        let output = TransactionOutput::new_current_version(
            Default::default(),
            commitment,
            Some(
                key_manager
                    .construct_range_proof(&mask_id, self.amount, 0)
                    .ok()?,
            ),
            push_pubkey_script(&script_key),
            CompressedPublicKey::new_from_pk(offset),
            Default::default(),
            Default::default(),
            encrypted_data,
            MicroMinotari::zero(),
        );
        let mut rng = rand::rng();
        let kernel_offset = PrivateKey::random(&mut rng);
        let excess = &(&output_mask - input_mask) - &kernel_offset;
        let excess_pub = CompressedPublicKey::from_secret_key(&excess);
        let nonce = PrivateKey::random(&mut rng);
        let challenge = TransactionKernel::build_kernel_signature_challenge(
            TransactionKernelVersion::get_current_version(),
            &CompressedPublicKey::from_secret_key(&nonce),
            &excess_pub,
            self.fee.into(),
            0,
            &Default::default(),
            &None,
        );
        let signature = UncompressedSignature::sign_raw_uniform(&excess, nonce, &challenge).ok()?;
        let kernel = TransactionKernel::new_current_version(
            Default::default(),
            self.fee.into(),
            0,
            CompressedCommitment::from_commitment(factory.commit_value(&excess, 0)),
            CompressedSignature::new_from_schnorr(signature),
            None,
        );
        let mut input = TransactionInput::new_with_output_hash(
            self.input.hash(),
            Default::default(),
            Default::default(),
        );
        input.add_output_data(self.input.clone());
        Some(Transaction::new(
            vec![input],
            vec![output],
            vec![kernel],
            kernel_offset,
            PrivateKey::default(),
        ))
    }

    pub(super) fn verify_proposal(
        &self,
        commitments: &[VaultCommitment; 2],
        reveals: &[VaultReveal; 2],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        receipt: &WalletMessageSchnorrSignature,
    ) -> Option<VaultSweepReview> {
        let offset = self.verify_reveals(commitments, reveals)?;
        let [output] = proposal.body.outputs().as_slice() else {
            return None;
        };
        if CompressedPublicKey::new_from_pk(offset) != output.sender_offset_public_key {
            return None;
        }
        let dh = shared_secret(reveals)?;
        let mask = public_key_to_output_spending_key(&dh).ok()?;
        let encryption_key = public_key_to_output_encryption_key(&dh).ok()?;
        let (value, recovered_mask, memo) = EncryptedData::decrypt_data(
            &encryption_key,
            &output.commitment,
            &output.encrypted_data,
        )
        .ok()?;
        let factory = CommitmentFactory::default();
        if value.0 != self.amount
            || recovered_mask != mask
            || CompressedCommitment::from_commitment(factory.commit_value(&mask, self.amount))
                != output.commitment
            || memo.get_payment_id() != self.recipient.get_memo_field_payment_id_bytes()
        {
            return None;
        }
        let key_manager = KeyManager::new_random().ok()?;
        let mask_id = key_manager.create_encrypted_key(mask, None).ok()?;
        let key = key_manager
            .stealth_address_script_spending_key(&mask_id, self.recipient.public_spend_key())
            .ok()?;
        if output.script != push_pubkey_script(&key) {
            return None;
        }
        let review = self.review(proposal, input_mask)?;
        review.verify_recipient(receipt).then_some(review)
    }

    pub fn review(
        &self,
        proposal: &Transaction,
        input_mask: &PrivateKey,
    ) -> Option<VaultSweepReview> {
        review_vault_sweep(
            &self.policy,
            self.quorum,
            &self.attempt,
            &self.input,
            input_mask,
            &self.recipient,
            self.amount,
            self.fee,
            proposal,
        )
    }

    pub(super) fn challenges(
        &self,
        proposal: &Transaction,
        reveals: &[VaultReveal; 2],
        gates: &[CompressedCheckSigSchnorrSignature; 2],
    ) -> Option<Challenges> {
        let [input] = proposal.body.inputs().as_slice() else {
            return None;
        };
        let [output] = proposal.body.outputs().as_slice() else {
            return None;
        };
        if input.version != TransactionInputVersion::get_current_version()
            || output.version != TransactionOutputVersion::get_current_version()
        {
            return None;
        }
        let script = self.policy.script().ok()?;
        let quorum = self.policy.quorum(self.quorum)?;
        let stack = ExecutionStack::new(gates.iter().cloned().map(StackItem::Signature).collect());
        if script.execute(&stack).ok()? != StackItem::PublicKey(quorum.clone()) {
            return None;
        }
        let [first, second] = reveals;
        let script_nonce =
            CompressedPublicKey::new_from_pk(&first.script_nonce + &second.script_nonce);
        let metadata_nonce =
            CompressedPublicKey::new_from_pk(&first.metadata_nonce + &second.metadata_nonce);
        Some(Challenges {
            script: TransactionInput::build_script_signature_challenge(
                input.version,
                &self.masks.input,
                &script_nonce,
                &script,
                &stack,
                &quorum,
                &self.input.commitment,
            ),
            metadata: TransactionOutput::build_metadata_signature_challenge(
                output.version,
                &output.script,
                &output.features,
                &output.sender_offset_public_key,
                &self.masks.output,
                &metadata_nonce,
                &output.commitment,
                &output.covenant,
                &output.encrypted_data,
                output.minimum_value_promise,
            ),
            stack,
        })
    }

    pub fn finalize(
        &self,
        commitments: &[VaultCommitment; 2],
        reveals: &[VaultReveal; 2],
        proposal: Transaction,
        input_mask: &PrivateKey,
        receipt: &WalletMessageSchnorrSignature,
        gates: &[CompressedCheckSigSchnorrSignature; 2],
        partials: &[VaultPartial; 2],
        nonces: MaskNonces,
        height: u64,
    ) -> Option<Transaction> {
        let review = self.verify_proposal(commitments, reveals, &proposal, input_mask, receipt)?;
        if nonces.commitments() != self.masks {
            return None;
        }
        let challenges = self.challenges(&proposal, reveals, gates)?;
        let approval = challenges.approval_digest(&self.context, review.session_id());
        for (slot, partial) in partials.iter().enumerate() {
            let key = self.policy.members[self.quorum[slot]]
                .to_public_key()
                .ok()?;
            let reveal = &reveals[slot];
            let script = partial.script.to_schnorr_signature().ok()?;
            let metadata = partial.metadata.to_schnorr_signature().ok()?;
            if *partial.approval.get_public_nonce() == Default::default()
                || !partial.approval.verify(&key, approval.as_bytes())
                || script.get_public_nonce() != &reveal.script_nonce
                || metadata.get_public_nonce() != &reveal.metadata_nonce
                || !script.verify_raw_uniform(&key, &challenges.script)
                || !metadata.verify_raw_uniform(&reveal.sender_offset, &challenges.metadata)
                || UncompressedPublicKey::from_secret_key(&partial.paired_offset)
                    != &key - &reveal.sender_offset
            {
                return None;
            }
        }
        let result = self.assemble(proposal, input_mask, reveals, partials, nonces, challenges)?;
        Self::validate(&self.policy, &result, height)?;
        Some(result)
    }

    pub(crate) fn validate(policy: &VaultPolicy, proposal: &Transaction, height: u64) -> Option<()> {
        let validator = TransactionInternalConsistencyValidator::new(
            false,
            ConsensusManager::builder(policy.network()).build(),
            CryptoFactories::default(),
        );
        validator.validate(proposal, None, None, height).ok()
    }

    fn assemble(
        &self,
        mut proposal: Transaction,
        input_mask: &PrivateKey,
        reveals: &[VaultReveal; 2],
        partials: &[VaultPartial; 2],
        nonces: MaskNonces,
        challenges: Challenges,
    ) -> Option<Transaction> {
        let output_mask = public_key_to_output_spending_key(&shared_secret(reveals)?).ok()?;
        let factory = CommitmentFactory::default();
        let zero = PrivateKey::default();
        let mut input_signature = UncompressedComAndPubSignature::sign(
            &PrivateKey::from(self.amount.checked_add(self.fee)?),
            input_mask,
            &zero,
            &nonces.input_value,
            &nonces.input_mask,
            &zero,
            &challenges.script,
            &factory,
        )
        .ok()?;
        let mut output_signature = UncompressedComAndPubSignature::sign(
            &PrivateKey::from(self.amount),
            &output_mask,
            &zero,
            &nonces.output_value,
            &nonces.output_mask,
            &zero,
            &challenges.metadata,
            &factory,
        )
        .ok()?;
        let mut script_offset = PrivateKey::default();
        for partial in partials {
            input_signature = &input_signature + &partial.script.to_schnorr_signature().ok()?;
            output_signature = &output_signature + &partial.metadata.to_schnorr_signature().ok()?;
            script_offset = &script_offset + &partial.paired_offset;
        }
        proposal.script_offset = script_offset;
        let (inputs, outputs) = proposal.body.inputs_mut_with_outputs();
        let [input] = inputs else { return None };
        let [output] = outputs else { return None };
        input.add_output_data(self.input.clone());
        input.input_data = challenges.stack;
        input.script_signature = ComAndPubSignature::new_from_capk_signature(input_signature);
        let commitment = output.commitment.clone();
        proposal
            .body
            .update_metadata_signature(
                &commitment,
                ComAndPubSignature::new_from_capk_signature(output_signature),
            )
            .ok()?;
        Some(proposal)
    }
}

fn shared_secret(reveals: &[VaultReveal; 2]) -> Option<CompressedPublicKey> {
    let shared = &reveals[0].dh_share + &reveals[1].dh_share;
    (shared != Default::default()).then(|| CompressedPublicKey::new_from_pk(shared))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
