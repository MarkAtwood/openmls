//! Decryption of a [`SemiPrivateMessage`] by an external receiver
//! (draft-mahy-mls-semiprivatemessage §3.3), up to the point where it
//! joins the path every other handshake takes.

use openmls_traits::{crypto::OpenMlsCrypto, types::Ciphersuite};

use super::{
    codec::deserialize_ciphertext_content, mls_auth_content_in::VerifiableAuthenticatedContentIn,
    mls_content_in::FramedContentIn, Sender, WireFormat,
};
use crate::{
    ciphersuite::signable::Verifiable,
    error::LibraryError,
    semiprivate_message::{PerMessageKeyAndNonces, SemiPrivateMessage, SemiPrivateMessageError},
};

impl SemiPrivateMessage {
    /// Decrypts this frame's `ciphertext` with `keys`, the external
    /// receiver's unsealed per-message keys, and returns the content for
    /// signature verification (draft-mahy-mls-semiprivatemessage §3.3,
    /// second paragraph).
    ///
    /// The content is opened with the nonce XORed with the `reuse_guard`
    /// and with the `SemiPrivateContentAAD` as additional data, its
    /// padding must be all zero, and `framed_content_tbs_hash` must be
    /// the hash of the `FramedContentTBS` the signature will be verified
    /// over. That TBS carries [`WireFormat::SemiPrivateMessage`]: the
    /// wire format is part of what the sender signs (RFC 9420 §6.1), so a
    /// handshake signed for another framing does not verify as this one.
    ///
    /// The sender is the member at `keys.sender_leaf_index`. An external
    /// receiver cannot decrypt the `encrypted_sender_data` that tells a
    /// member, so the sealed index is its only source; the signature
    /// check that follows is what binds the content to that leaf.
    ///
    /// `serialized_context` is the receiver's own GroupContext, which the
    /// TBS of a member's handshake includes.
    pub(crate) fn to_verifiable_content(
        &self,
        crypto: &impl OpenMlsCrypto,
        ciphersuite: Ciphersuite,
        keys: &PerMessageKeyAndNonces,
        serialized_context: Vec<u8>,
    ) -> Result<VerifiableAuthenticatedContentIn, SemiPrivateMessageError> {
        let aad = self
            .content_aad()
            .map_err(LibraryError::missing_bound_check)?;
        // RFC 9420 §6.3.2: the reuse_guard is XORed into the nonce's
        // first four octets. `unseal_keys` has checked the nonce has the
        // AEAD's length, which is longer.
        let mut nonce = keys.nonce.as_slice().to_vec();
        for (byte, guard) in nonce.iter_mut().zip(keys.reuse_guard) {
            *byte ^= guard;
        }
        let plaintext = crypto
            .aead_decrypt(
                ciphersuite.aead_algorithm(),
                keys.key.as_slice(),
                self.ciphertext(),
                &nonce,
                &aad,
            )
            .map_err(|_| SemiPrivateMessageError::AeadError)?;

        // The content is decoded as a PrivateMessageContent's is, which
        // checks the padding (ValSem011). The frame's content type has
        // been checked to be a proposal or a commit, which is the only
        // difference between the two structs.
        let content =
            deserialize_ciphertext_content(&mut plaintext.as_slice(), self.content_type())
                .map_err(|_| SemiPrivateMessageError::MalformedContent)?;

        let verifiable = VerifiableAuthenticatedContentIn::new(
            WireFormat::SemiPrivateMessage,
            FramedContentIn {
                group_id: self.group_id().clone(),
                epoch: self.epoch(),
                sender: Sender::Member(keys.sender_leaf_index),
                authenticated_data: self.authenticated_data().into(),
                body: content.content,
            },
            serialized_context,
            content.auth,
        );

        // The hash is over the same bytes the signature is verified over.
        let tbs = verifiable
            .unsigned_payload()
            .map_err(LibraryError::missing_bound_check)?;
        let tbs_hash = crypto
            .hash(ciphersuite.hash_algorithm(), &tbs)
            .map_err(LibraryError::unexpected_crypto_error)?;
        if tbs_hash != self.framed_content_tbs_hash() {
            return Err(SemiPrivateMessageError::FramedContentTbsHashMismatch);
        }

        Ok(verifiable)
    }
}
