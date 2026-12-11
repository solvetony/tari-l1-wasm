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

pub mod sweep;

use tari_common_types::{
    tari_address::TariAddress,
    types::{
        CompressedPublicKey, FixedHash, PrivateKey, UncompressedPublicKey,
        WalletMessageSchnorrSignature,
    },
};
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_script::{CheckSigSchnorrSignature, CompressedCheckSigSchnorrSignature};
use tari_transaction_components::transaction_components::{Transaction, TransactionOutput};
use tari_utilities::{ByteArray, hex::Hex};

use super::{RecipientDhProof, VaultPolicy};
use crate::{
    hashing::blake2b_256_hex,
    wallet::{VaultSweepReview, valid_vault_recipient},
};
use sweep::{MaskCommitments, VaultPartial};

#[derive(Clone)]
pub struct VaultRound {
    policy: VaultPolicy,
    quorum: [usize; 2],
    attempt: FixedHash,
    input: TransactionOutput,
    recipient: TariAddress,
    amount: u64,
    fee: u64,
    context: FixedHash,
    masks: MaskCommitments,
}

impl VaultRound {
    pub fn new(
        policy: VaultPolicy,
        quorum: [usize; 2],
        attempt: FixedHash,
        input: TransactionOutput,
        recipient: TariAddress,
        amount: u64,
        fee: u64,
        masks: MaskCommitments,
    ) -> Option<Self> {
        policy.quorum(quorum)?;
        if attempt == FixedHash::zero()
            || !policy.matches_output(&input)
            || !valid_vault_recipient(&recipient, policy.network())
            || !masks.valid()
            || amount == 0
            || amount.checked_add(fee).is_none()
        {
            return None;
        }
        let context = digest(
            format!(
                "outruna-vault-round-v1:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
                policy.id().to_hex(),
                quorum[0],
                quorum[1],
                attempt.to_hex(),
                input.hash().to_hex(),
                recipient.to_base58(),
                amount,
                fee,
                masks.input.to_hex(),
                masks.output.to_hex(),
            )
            .as_bytes(),
        );
        Some(Self {
            policy,
            quorum,
            attempt,
            input,
            recipient,
            amount,
            fee,
            context,
            masks,
        })
    }

    pub fn context(&self) -> &FixedHash {
        &self.context
    }

    pub fn policy(&self) -> &VaultPolicy {
        &self.policy
    }

    pub fn quorum_pair(&self) -> [usize; 2] {
        self.quorum
    }

    pub fn attempt(&self) -> &FixedHash {
        &self.attempt
    }

    pub fn input(&self) -> &TransactionOutput {
        &self.input
    }

    pub fn recipient(&self) -> &TariAddress {
        &self.recipient
    }

    pub fn amount(&self) -> u64 {
        self.amount
    }

    pub fn fee(&self) -> u64 {
        self.fee
    }

    pub fn masks(&self) -> &MaskCommitments {
        &self.masks
    }

    pub fn commit(&self, member: usize, key: PrivateKey) -> Option<CommittedSigner> {
        let public_key = UncompressedPublicKey::from_secret_key(&key);
        if !self.quorum.contains(&member)
            || self.policy.members.get(member)?.to_public_key().ok()? != public_key
        {
            return None;
        }
        let mut rng = rand::rng();
        let sender_offset = PrivateKey::random(&mut rng);
        let script_nonce = PrivateKey::random(&mut rng);
        let metadata_nonce = PrivateKey::random(&mut rng);
        let view = self.recipient.public_view_key()?.to_public_key().ok()?;
        let (dh_share, dh_proof) = RecipientDhProof::prove(&self.context, &view, &sender_offset)?;
        let reveal = VaultReveal {
            sender_offset: UncompressedPublicKey::from_secret_key(&sender_offset),
            script_nonce: UncompressedPublicKey::from_secret_key(&script_nonce),
            metadata_nonce: UncompressedPublicKey::from_secret_key(&metadata_nonce),
            dh_share,
            dh_proof,
        };
        let hash = reveal.digest(&self.context);
        let signature =
            WalletMessageSchnorrSignature::sign(&key, hash.as_bytes(), &mut rng).ok()?;
        Some(CommittedSigner {
            round: self.clone(),
            member,
            key,
            sender_offset,
            script_nonce,
            metadata_nonce,
            reveal,
            commitment: VaultCommitment {
                context: self.context,
                hash,
                signature,
            },
        })
    }

    fn verify_commitment(&self, slot: usize, commitment: &VaultCommitment) -> bool {
        let Ok(key) = self.policy.members[self.quorum[slot]].to_public_key() else {
            return false;
        };
        commitment.context == self.context
            && *commitment.signature.get_public_nonce() != Default::default()
            && commitment
                .signature
                .verify(&key, commitment.hash.as_bytes())
    }

    fn verify_reveals(
        &self,
        commitments: &[VaultCommitment; 2],
        reveals: &[VaultReveal; 2],
    ) -> Option<UncompressedPublicKey> {
        let view = self.recipient.public_view_key()?.to_public_key().ok()?;
        let [first, second] = reveals;
        for (slot, reveal) in reveals.iter().enumerate() {
            if reveal.digest(&self.context) != commitments[slot].hash
                || !self.verify_commitment(slot, &commitments[slot])
                || !reveal.dh_proof.verify(
                    &self.context,
                    &view,
                    &reveal.sender_offset,
                    &reveal.dh_share,
                )
            {
                return None;
            }
        }
        let public_shares = [
            &first.sender_offset,
            &second.sender_offset,
            &first.script_nonce,
            &second.script_nonce,
            &first.metadata_nonce,
            &second.metadata_nonce,
        ];
        for (index, share) in public_shares.iter().enumerate() {
            if **share == Default::default() || public_shares[..index].contains(share) {
                return None;
            }
        }
        let offset = &first.sender_offset + &second.sender_offset;
        let script_nonce = &first.script_nonce + &second.script_nonce;
        let metadata_nonce = &first.metadata_nonce + &second.metadata_nonce;
        if offset == Default::default()
            || script_nonce == Default::default()
            || metadata_nonce == Default::default()
            || script_nonce == metadata_nonce
        {
            return None;
        }
        Some(offset)
    }
}

#[derive(Clone)]
pub struct VaultCommitment {
    pub context: FixedHash,
    pub hash: FixedHash,
    pub signature: WalletMessageSchnorrSignature,
}

#[derive(Clone)]
pub struct VaultReveal {
    pub sender_offset: UncompressedPublicKey,
    pub script_nonce: UncompressedPublicKey,
    pub metadata_nonce: UncompressedPublicKey,
    pub dh_share: UncompressedPublicKey,
    pub dh_proof: RecipientDhProof,
}

impl VaultReveal {
    fn digest(&self, context: &FixedHash) -> FixedHash {
        let mut bytes = b"outruna-vault-signing-commitment-v1".to_vec();
        bytes.extend(context.as_bytes());
        for point in [
            &self.sender_offset,
            &self.script_nonce,
            &self.metadata_nonce,
            &self.dh_share,
            &self.dh_proof.generator_nonce,
            &self.dh_proof.view_nonce,
        ] {
            bytes.extend(point.as_bytes());
        }
        bytes.extend(self.dh_proof.response.as_bytes());
        digest(&bytes)
    }
}

pub struct CommittedSigner {
    round: VaultRound,
    member: usize,
    key: PrivateKey,
    sender_offset: PrivateKey,
    script_nonce: PrivateKey,
    metadata_nonce: PrivateKey,
    reveal: VaultReveal,
    commitment: VaultCommitment,
}

impl CommittedSigner {
    pub fn commitment(&self) -> VaultCommitment {
        self.commitment.clone()
    }

    pub fn reveal(self, commitments: [VaultCommitment; 2]) -> Option<RevealedSigner> {
        let slot = self
            .round
            .quorum
            .iter()
            .position(|&member| member == self.member)?;
        if commitments[slot].hash != self.commitment.hash
            || !self.round.verify_commitment(0, &commitments[0])
            || !self.round.verify_commitment(1, &commitments[1])
        {
            return None;
        }
        Some(RevealedSigner {
            committed: self,
            commitments,
        })
    }
}

pub struct RevealedSigner {
    committed: CommittedSigner,
    commitments: [VaultCommitment; 2],
}

impl RevealedSigner {
    pub fn public_shares(&self) -> VaultReveal {
        self.committed.reveal.clone()
    }

    pub fn commitments(&self) -> [VaultCommitment; 2] {
        self.commitments.clone()
    }

    pub fn approve(
        self,
        reveals: &[VaultReveal; 2],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        receipt: &WalletMessageSchnorrSignature,
    ) -> Option<ApprovedSigner> {
        let review = self.committed.round.verify_proposal(
            &self.commitments,
            reveals,
            proposal,
            input_mask,
            receipt,
        )?;
        let signature = CheckSigSchnorrSignature::sign(
            &self.committed.key,
            self.committed.round.policy.id().as_bytes(),
            &mut rand::rng(),
        )
        .ok()?;
        Some(ApprovedSigner {
            approved: self.committed,
            review,
            proposal: proposal.clone(),
            reveals: reveals.clone(),
            gate: CompressedCheckSigSchnorrSignature::new_from_schnorr(signature),
        })
    }
}

pub struct ApprovedSigner {
    approved: CommittedSigner,
    review: VaultSweepReview,
    proposal: Transaction,
    reveals: [VaultReveal; 2],
    gate: CompressedCheckSigSchnorrSignature,
}

impl ApprovedSigner {
    pub fn session_id(&self) -> &FixedHash {
        self.review.session_id()
    }

    pub fn gate_signature(&self) -> CompressedCheckSigSchnorrSignature {
        self.gate.clone()
    }

    pub fn sign(self, gates: &[CompressedCheckSigSchnorrSignature; 2]) -> Option<VaultPartial> {
        let round = &self.approved.round;
        let slot = round
            .quorum
            .iter()
            .position(|&member| member == self.approved.member)?;
        if gates[slot] != self.gate {
            return None;
        }
        let challenges = round.challenges(&self.proposal, &self.reveals, gates)?;
        VaultPartial::sign(self.approved, self.review.session_id(), &challenges)
    }
}

fn digest(bytes: &[u8]) -> FixedHash {
    FixedHash::from_hex(&blake2b_256_hex(bytes)).expect("32-byte digest")
}
