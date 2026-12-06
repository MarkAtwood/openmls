//! A [`PublicGroup`] reading a `SemiPrivateMessage` as one of the group's
//! external receivers (draft-mahy-mls-semiprivatemessage §3.3).
//!
//! The sender in this file is built by hand from the presentation
//! language of §3.1 and RFC 9420: every structure the receiver decodes,
//! hashes, decrypts or verifies is assembled here field by field, with
//! its own length prefixes, rather than by the code under test. A
//! mistake in that code's encoding therefore cannot make the two sides
//! agree. Only the cryptographic primitives and the encoding of the
//! Proposal or Commit body, neither of which this feature touches, come
//! from OpenMLS.

use openmls_traits::{
    crypto::OpenMlsCrypto, random::OpenMlsRand, signatures::Signer, types::HpkeKeyPair,
};
use tls_codec::{Deserialize, Serialize};

use super::PublicGroup;
use crate::{
    binary_tree::LeafNodeIndex,
    framing::{ProcessedMessageContent, Sender},
    group::{
        mls_group::tests_and_kats::utils::setup_client, proposal_store::ProposalStore, GroupId,
        MlsGroup, MlsGroupCreateConfig, PublicProcessMessageError, ValidationError,
        PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
    },
    key_packages::KeyPackage,
    messages::{
        proposals::{AddProposal, Proposal, ProposalOrRef},
        Commit,
    },
    semiprivate_message::{SemiPrivateMessage, SemiPrivateMessageError},
};

/// `mls_public_message` (RFC 9420 §6).
const WIRE_FORMAT_PUBLIC: u16 = 0x0001;
/// `mls_semiprivate_message`, the value §5.1 suggests.
const WIRE_FORMAT_SEMIPRIVATE: u16 = 0x0011;

/// RFC 9420 §2.1.2: a variable-size vector, its length as a 1-, 2- or
/// 4-octet header.
fn vl(bytes: &[u8]) -> Vec<u8> {
    let len = bytes.len();
    let mut out = if len < 0x40 {
        vec![len as u8]
    } else if len < 0x4000 {
        (0x4000 | len as u16).to_be_bytes().to_vec()
    } else {
        (0x8000_0000 | len as u32).to_be_bytes().to_vec()
    };
    out.extend_from_slice(bytes);
    out
}

/// A group of Alice (leaf 0) and Bob (leaf 1), a hub tracking it as a
/// [`PublicGroup`], and the hub's external receiver key.
struct Fixture {
    public_group: PublicGroup,
    alice_signer: openmls_basic_credential::SignatureKeyPair,
    receiver: HpkeKeyPair,
    receiver_ref: Vec<u8>,
    charlie_key_package: KeyPackage,
}

fn fixture(
    ciphersuite: crate::prelude::Ciphersuite,
    provider: &impl crate::storage::OpenMlsProvider,
) -> Fixture {
    let (alice_credential, _, alice_signer, _) = setup_client("Alice", ciphersuite, provider);
    let (_, bob_kpb, _, _) = setup_client("Bob", ciphersuite, provider);
    let (_, charlie_kpb, _, _) = setup_client("Charlie", ciphersuite, provider);

    let config = MlsGroupCreateConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .ciphersuite(ciphersuite)
        .build();
    let mut alice_group = MlsGroup::new_with_group_id(
        provider,
        &alice_signer,
        &config,
        GroupId::from_slice(b"semiprivate"),
        alice_credential,
    )
    .expect("Alice creates the group");
    alice_group
        .add_members(
            provider,
            &alice_signer,
            core::slice::from_ref(bob_kpb.key_package()),
        )
        .expect("Alice adds Bob");
    alice_group
        .merge_pending_commit(provider)
        .expect("Alice merges");

    let group_info = alice_group
        .export_group_info(provider.crypto(), &alice_signer, false)
        .expect("a GroupInfo")
        .into_verifiable_group_info()
        .expect("is a GroupInfo");
    let (public_group, _) = PublicGroup::from_external(
        provider.crypto(),
        provider.storage(),
        alice_group.export_ratchet_tree().into(),
        group_info,
        ProposalStore::new(),
    )
    .expect("the hub tracks the group");

    let receiver = provider
        .crypto()
        .derive_hpke_keypair(ciphersuite.hpke_config(), &[0x42; 32])
        .expect("an HPKE key pair");
    // ExternalReceiverRef = hash(ExternalReceiver) (§3.1): the public key,
    // then a basic(1) credential.
    let mut entry = vl(&receiver.public);
    entry.extend([0x00, 0x01]);
    entry.extend(vl(b"hub"));
    let receiver_ref = provider
        .crypto()
        .hash(ciphersuite.hash_algorithm(), &entry)
        .expect("hashes");

    Fixture {
        public_group,
        alice_signer,
        receiver,
        receiver_ref,
        charlie_key_package: charlie_kpb.key_package().clone(),
    }
}

/// What a sender puts in a `SemiPrivateMessage`, and the ways the tests
/// below make it wrong.
#[derive(Clone)]
struct Handshake {
    /// The `content_type` of the content, 2 for a proposal and 3 for a
    /// commit.
    content_type: u8,
    /// The `content_type` the frame claims, normally `content_type`.
    frame_content_type: u8,
    /// The Proposal or Commit, encoded.
    body: Vec<u8>,
    sender_leaf: u32,
    epoch: u64,
    authenticated_data: Vec<u8>,
    /// The wire format in the `FramedContentTBS` the sender signs.
    signed_wire_format: u16,
    /// The wire format in the `FramedContentTBS` the sender hashes into
    /// `framed_content_tbs_hash`.
    hashed_wire_format: u16,
    padding: Vec<u8>,
    /// Zero octets appended to the key the sender seals, though not to
    /// the one it encrypts with.
    sealed_key_extra: usize,
    /// A nonce to seal in place of the one `partial_context_hash` covers.
    sealed_nonce: Option<Vec<u8>>,
}

impl Handshake {
    fn new(content_type: u8, body: Vec<u8>, epoch: u64) -> Self {
        Self {
            content_type,
            frame_content_type: content_type,
            body,
            sender_leaf: 0,
            epoch,
            authenticated_data: vec![0xde, 0xad],
            signed_wire_format: WIRE_FORMAT_SEMIPRIVATE,
            hashed_wire_format: WIRE_FORMAT_SEMIPRIVATE,
            padding: vec![0; 7],
            sealed_key_extra: 0,
            sealed_nonce: None,
        }
    }
}

/// A sealed handshake, with what the tests check the receiver's state
/// against.
struct Sealed {
    message: SemiPrivateMessage,
    /// RFC 9420 §6's `FramedContent`, encoded.
    framed_content: Vec<u8>,
    signature: Vec<u8>,
    confirmation_tag: Option<Vec<u8>>,
}

/// Builds the `SemiPrivateMessage` §3.1 describes, addressed to the
/// fixture's external receiver.
///
/// The per-message key and nonce are random rather than taken from a
/// handshake ratchet: the external receiver never sees the ratchet, only
/// the sealed keys, so nothing it does depends on where they came from.
fn seal(
    fixture: &Fixture,
    crypto: &impl OpenMlsCrypto,
    rand: &impl OpenMlsRand,
    handshake: &Handshake,
) -> Sealed {
    let ciphersuite = fixture.public_group.ciphersuite();
    let hash = |bytes: &[u8]| {
        crypto
            .hash(ciphersuite.hash_algorithm(), bytes)
            .expect("hashes")
    };
    let group_id = fixture.public_group.group_id().as_slice().to_vec();
    let group_context = fixture
        .public_group
        .group_context()
        .tls_serialize_detached()
        .expect("encodes");

    let key = rand
        .random_vec(ciphersuite.aead_key_length())
        .expect("randomness");
    let nonce = rand
        .random_vec(ciphersuite.aead_nonce_length())
        .expect("randomness");
    let reuse_guard: [u8; 4] = rand.random_array().expect("randomness");

    // partial_context_hash = hash(sender_leaf_index || nonce), over the
    // two fields' encodings.
    let mut hashed = handshake.sender_leaf.to_be_bytes().to_vec();
    hashed.extend(vl(&nonce));
    let partial_context_hash = hash(&hashed);

    // PerMessageKeyAndNonces, sealed under SemiPrivateMessageContext.
    let mut sealed_key = key.clone();
    sealed_key.resize(key.len() + handshake.sealed_key_extra, 0x00);
    let mut keys = vl(&sealed_key);
    keys.extend(vl(handshake.sealed_nonce.as_deref().unwrap_or(&nonce)));
    keys.extend(reuse_guard);
    keys.extend(handshake.sender_leaf.to_be_bytes());
    let mut context = vl(&group_id);
    context.extend(handshake.epoch.to_be_bytes());
    context.extend(vl(&partial_context_hash));
    // EncryptWithLabel (RFC 9420 §5.1.3): info is EncryptContext.
    let mut info = vl(b"MLS 1.0 SemiPrivateMessageReceiver");
    info.extend(vl(&context));
    let sealed_keys = crypto
        .hpke_seal(
            ciphersuite.hpke_config(),
            &fixture.receiver.public,
            &info,
            &[],
            &keys,
        )
        .expect("seals");

    // FramedContent, then FramedContentTBS for a member sender.
    let mut framed_content = vl(&group_id);
    framed_content.extend(handshake.epoch.to_be_bytes());
    framed_content.push(0x01); // sender_type: member
    framed_content.extend(handshake.sender_leaf.to_be_bytes());
    framed_content.extend(vl(&handshake.authenticated_data));
    framed_content.push(handshake.content_type);
    framed_content.extend(&handshake.body);
    let tbs = |wire_format: u16| {
        let mut tbs = vec![0x00, 0x01]; // mls10
        tbs.extend(wire_format.to_be_bytes());
        tbs.extend(&framed_content);
        tbs.extend(&group_context);
        tbs
    };
    let framed_content_tbs_hash = hash(&tbs(handshake.hashed_wire_format));
    // SignWithLabel (RFC 9420 §5.1.2): the signed value is SignContent.
    let mut sign_content = vl(b"MLS 1.0 FramedContentTBS");
    sign_content.extend(vl(&tbs(handshake.signed_wire_format)));
    let signature = fixture.alice_signer.sign(&sign_content).expect("signs");

    // SemiPrivateMessageContent. An external receiver cannot check the
    // confirmation tag, so a commit carries one of the right length.
    let confirmation_tag =
        (handshake.content_type == 3).then(|| vec![0x5a; ciphersuite.hash_length()]);
    let mut plaintext = handshake.body.clone();
    plaintext.extend(vl(&signature));
    if let Some(tag) = &confirmation_tag {
        plaintext.extend(vl(tag));
    }
    plaintext.extend(&handshake.padding);

    // KeyForExternalReceiver, then SemiPrivateContentAAD, which is the
    // frame up to and including framed_content_tbs_hash.
    let mut key_entry = vl(&fixture.receiver_ref);
    key_entry.extend(vl(sealed_keys.kem_output.as_slice()));
    key_entry.extend(vl(sealed_keys.ciphertext.as_slice()));
    let mut frame = vl(&group_id);
    frame.extend(handshake.epoch.to_be_bytes());
    frame.push(handshake.frame_content_type);
    frame.extend(vl(&handshake.authenticated_data));
    frame.extend(vl(&partial_context_hash));
    frame.extend(vl(&key_entry));
    frame.extend(vl(&framed_content_tbs_hash));
    let aad = frame.clone();

    let mut guarded_nonce = nonce.clone();
    for (byte, guard) in guarded_nonce.iter_mut().zip(reuse_guard) {
        *byte ^= guard;
    }
    let ciphertext = crypto
        .aead_encrypt(
            ciphersuite.aead_algorithm(),
            &key,
            &plaintext,
            &guarded_nonce,
            &aad,
        )
        .expect("seals the content");
    // A member's sender data, which the external receiver cannot read.
    frame.extend(vl(&[0x00; 8]));
    frame.extend(vl(&ciphertext));

    Sealed {
        message: SemiPrivateMessage::tls_deserialize_exact(frame.as_slice())
            .expect("the frame decodes"),
        framed_content,
        signature,
        confirmation_tag,
    }
}

/// A Commit adding Charlie by value, with no path (RFC 9420 §12.4: an Add
/// alone needs none).
fn add_charlie_commit(fixture: &Fixture) -> Vec<u8> {
    Commit {
        proposals: vec![ProposalOrRef::Proposal(Box::new(Proposal::Add(Box::new(
            AddProposal {
                key_package: fixture.charlie_key_package.clone(),
            },
        ))))],
        path: None,
    }
    .tls_serialize_detached()
    .expect("encodes")
}

/// Remove(Bob), hand-encoded: `proposal_type` remove(3), then
/// `uint32 removed`.
const REMOVE_BOB: &[u8] = &[0x00, 0x03, 0x00, 0x00, 0x00, 0x01];

fn process(
    fixture: &Fixture,
    crypto: &impl OpenMlsCrypto,
    message: SemiPrivateMessage,
) -> Result<crate::framing::ProcessedMessage, PublicProcessMessageError> {
    fixture.public_group.process_semiprivate_message(
        crypto,
        message,
        &fixture.receiver_ref,
        &fixture.receiver.private,
    )
}

/// The external receiver stages a Commit sent as a SemiPrivateMessage,
/// and merging it advances the group: a new epoch, a new member, and a
/// transcript that covers the semiprivate wire format.
#[openmls_test::openmls_test]
fn a_semiprivate_commit_advances_the_public_group() {
    let provider = &Provider::default();
    let mut fixture = fixture(ciphersuite, provider);
    let epoch = fixture.public_group.group_context().epoch().as_u64();
    let interim_before = fixture.public_group.interim_transcript_hash().to_vec();

    let handshake = Handshake::new(3, add_charlie_commit(&fixture), epoch);
    let sealed = seal(&fixture, provider.crypto(), provider.rand(), &handshake);
    let processed = process(&fixture, provider.crypto(), sealed.message.clone())
        .expect("the hub processes the commit");

    assert_eq!(processed.sender(), &Sender::Member(LeafNodeIndex::new(0)));
    assert_eq!(processed.aad(), [0xde, 0xad]);
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected a staged commit");
    };
    fixture
        .public_group
        .merge_commit(provider.storage(), *staged)
        .expect("merges");

    assert_eq!(
        fixture.public_group.group_context().epoch().as_u64(),
        epoch + 1
    );
    assert_eq!(fixture.public_group.members().count(), 3);

    // RFC 9420 §8.2: confirmed_transcript_hash = Hash(interim || wire_format
    // || FramedContent || signature<V>). The hub's state must have taken in
    // the semiprivate wire format, or it would not match the members'.
    let mut input = interim_before;
    input.extend(WIRE_FORMAT_SEMIPRIVATE.to_be_bytes());
    input.extend(&sealed.framed_content);
    input.extend(vl(&sealed.signature));
    let expected = provider
        .crypto()
        .hash(ciphersuite.hash_algorithm(), &input)
        .unwrap();
    assert_eq!(
        fixture
            .public_group
            .group_context()
            .confirmed_transcript_hash(),
        expected
    );
    assert!(sealed.confirmation_tag.is_some());
}

/// A proposal sent as a SemiPrivateMessage is queued under the reference
/// the members compute, which covers the semiprivate wire format
/// (RFC 9420 §5.2).
#[openmls_test::openmls_test]
fn a_semiprivate_proposal_is_queued_under_its_reference() {
    let provider = &Provider::default();
    let fixture = fixture(ciphersuite, provider);
    let epoch = fixture.public_group.group_context().epoch().as_u64();

    let handshake = Handshake::new(2, REMOVE_BOB.to_vec(), epoch);
    let sealed = seal(&fixture, provider.crypto(), provider.rand(), &handshake);
    let processed =
        process(&fixture, provider.crypto(), sealed.message).expect("the hub reads the proposal");

    let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
        panic!("expected a proposal");
    };
    assert!(matches!(
        queued.proposal(),
        Proposal::Remove(remove) if remove.removed() == LeafNodeIndex::new(1)
    ));

    // ProposalRef = RefHash("MLS 1.0 Proposal Reference",
    // AuthenticatedContent), and AuthenticatedContent is wire_format ||
    // FramedContent || FramedContentAuthData.
    let mut authenticated_content = WIRE_FORMAT_SEMIPRIVATE.to_be_bytes().to_vec();
    authenticated_content.extend(&sealed.framed_content);
    authenticated_content.extend(vl(&sealed.signature));
    let mut ref_input = vl(b"MLS 1.0 Proposal Reference");
    ref_input.extend(vl(&authenticated_content));
    let expected = provider
        .crypto()
        .hash(ciphersuite.hash_algorithm(), &ref_input)
        .unwrap();
    assert_eq!(queued.proposal_reference_ref().as_slice(), expected);
}

/// The property that makes re-framing impossible: a handshake signed as a
/// PublicMessage does not verify as a SemiPrivateMessage, even when every
/// hash the frame carries is right.
#[openmls_test::openmls_test]
fn a_signature_over_another_wire_format_is_refused() {
    let provider = &Provider::default();
    let fixture = fixture(ciphersuite, provider);
    let epoch = fixture.public_group.group_context().epoch().as_u64();

    let mut handshake = Handshake::new(3, add_charlie_commit(&fixture), epoch);
    handshake.signed_wire_format = WIRE_FORMAT_PUBLIC;
    let sealed = seal(&fixture, provider.crypto(), provider.rand(), &handshake);
    assert_eq!(
        process(&fixture, provider.crypto(), sealed.message).unwrap_err(),
        PublicProcessMessageError::ValidationError(ValidationError::InvalidSignature)
    );
}

/// `framed_content_tbs_hash` is checked against the semiprivate wire
/// format, so a sender hashing (and signing) a PublicMessage TBS is
/// refused before the signature is looked at.
#[openmls_test::openmls_test]
fn a_tbs_hash_over_another_wire_format_is_refused() {
    let provider = &Provider::default();
    let fixture = fixture(ciphersuite, provider);
    let epoch = fixture.public_group.group_context().epoch().as_u64();

    let mut handshake = Handshake::new(2, REMOVE_BOB.to_vec(), epoch);
    handshake.signed_wire_format = WIRE_FORMAT_PUBLIC;
    handshake.hashed_wire_format = WIRE_FORMAT_PUBLIC;
    let sealed = seal(&fixture, provider.crypto(), provider.rand(), &handshake);
    assert_eq!(
        process(&fixture, provider.crypto(), sealed.message).unwrap_err(),
        PublicProcessMessageError::SemiPrivateMessage(
            SemiPrivateMessageError::FramedContentTbsHashMismatch
        )
    );
}

/// Each of §3.3's checks refuses a message that fails it, with its own
/// error.
#[openmls_test::openmls_test]
fn each_external_receiver_check_refuses() {
    let provider = &Provider::default();
    let fixture = fixture(ciphersuite, provider);
    let epoch = fixture.public_group.group_context().epoch().as_u64();
    let base = Handshake::new(2, REMOVE_BOB.to_vec(), epoch);
    let semiprivate = |error| PublicProcessMessageError::SemiPrivateMessage(error);

    let refused = |handshake: &Handshake| {
        let sealed = seal(&fixture, provider.crypto(), provider.rand(), handshake);
        process(&fixture, provider.crypto(), sealed.message).unwrap_err()
    };

    // Not addressed to this receiver.
    let sealed = seal(&fixture, provider.crypto(), provider.rand(), &base);
    assert_eq!(
        fixture
            .public_group
            .process_semiprivate_message(
                provider.crypto(),
                sealed.message.clone(),
                b"another receiver",
                &fixture.receiver.private,
            )
            .unwrap_err(),
        semiprivate(SemiPrivateMessageError::NotAddressed)
    );

    // The right reference, the wrong private key.
    let other = provider
        .crypto()
        .derive_hpke_keypair(ciphersuite.hpke_config(), &[0x43; 32])
        .unwrap();
    assert_eq!(
        fixture
            .public_group
            .process_semiprivate_message(
                provider.crypto(),
                sealed.message,
                &fixture.receiver_ref,
                &other.private,
            )
            .unwrap_err(),
        semiprivate(SemiPrivateMessageError::KeyDecryptionFailed)
    );

    // The sealed nonce is not the one partial_context_hash covers.
    let mut handshake = base.clone();
    handshake.sealed_nonce = Some(vec![0x00; ciphersuite.aead_nonce_length()]);
    assert_eq!(
        refused(&handshake),
        semiprivate(SemiPrivateMessageError::PartialContextHashMismatch)
    );

    // A key of the wrong length for the AEAD.
    let mut handshake = base.clone();
    handshake.sealed_key_extra = 1;
    assert_eq!(
        refused(&handshake),
        semiprivate(SemiPrivateMessageError::MalformedKeys)
    );

    // Padding that is not all zero (RFC 9420 §6.3.2).
    let mut handshake = base.clone();
    handshake.padding = vec![0x00, 0x01, 0x00];
    assert_eq!(
        refused(&handshake),
        semiprivate(SemiPrivateMessageError::MalformedContent)
    );

    // An application message, which §3.1 does not define for this frame.
    let mut handshake = base.clone();
    handshake.frame_content_type = 1;
    assert_eq!(
        refused(&handshake),
        semiprivate(SemiPrivateMessageError::ApplicationContent)
    );

    // The frame names a past epoch (ValSem003).
    let mut handshake = base.clone();
    handshake.epoch = epoch - 1;
    assert_eq!(
        refused(&handshake),
        PublicProcessMessageError::ValidationError(ValidationError::WrongEpoch)
    );

    // The sealed keys name a leaf the hub's tree does not have (ValSem004).
    let mut handshake = base.clone();
    handshake.sender_leaf = 5;
    assert_eq!(
        refused(&handshake),
        PublicProcessMessageError::ValidationError(ValidationError::UnknownMember)
    );

    // The ciphertext does not open: the frame was altered after sealing,
    // here in the authenticated data, which is part of the AAD.
    let sealed = seal(&fixture, provider.crypto(), provider.rand(), &base);
    let mut wire = sealed.message.tls_serialize_detached().unwrap();
    // group_id<V> "semiprivate" (a prefix and 11 octets), epoch (8),
    // content_type (1), then authenticated_data<V>: its prefix, then 0xde.
    assert_eq!(wire[22], 0xde);
    wire[22] = 0xdf;
    let altered = SemiPrivateMessage::tls_deserialize_exact(wire.as_slice()).unwrap();
    assert_eq!(
        process(&fixture, provider.crypto(), altered).unwrap_err(),
        semiprivate(SemiPrivateMessageError::AeadError)
    );
}
