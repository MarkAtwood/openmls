use std::{
    borrow::{Borrow, BorrowMut},
    marker::PhantomData,
};

use openmls_traits::storage::{traits, Key, StorageProvider};
use rusqlite::Connection;

use crate::{
    codec::Codec,
    encryption_key_pairs::{
        StorableEncryptionKeyPair, StorableEncryptionKeyPairRef, StorableEncryptionPublicKeyRef,
    },
    epoch_key_pairs::{StorableEpochKeyPairs, StorableEpochKeyPairsRef},
    group_data::{GroupDataType, StorableGroupData, StorableGroupDataRef},
    key_packages::{StorableHashRef, StorableKeyPackage, StorableKeyPackageRef},
    own_leaf_nodes::{StorableLeafNode, StorableLeafNodeRef},
    proposals::{StorableProposal, StorableProposalRef},
    psks::{StorablePskBundle, StorablePskBundleRef, StorablePskIdRef},
    signature_key_pairs::{
        StorableSignatureKeyPairs, StorableSignatureKeyPairsRef, StorableSignaturePublicKeyRef,
    },
    STORAGE_PROVIDER_VERSION,
};

#[cfg(feature = "virtual-clients-draft")]
use crate::vc_secrets::StorableEntityRef as StorableVcSecretRef;

refinery::embed_migrations!("migrations");

/// Storage provider for OpenMLS using Sqlite through the `rusqlite` crate.
/// Implements the [`StorageProvider`] trait. The codec used by the storage
/// provider is set by the generic parameter `C`.
///
/// Every row the provider writes carries its owner, an opaque byte string,
/// and every read, update and delete is limited to that owner's rows. Several
/// providers with different owners can therefore share one database, even
/// when they are members of the same group: each sees only its own state. A
/// provider made with [`SqliteStorageProvider::new`] is the empty owner.
pub struct SqliteStorageProvider<C: Codec, ConnectionRef: Borrow<Connection>> {
    connection: ConnectionRef,
    owner: Vec<u8>,
    _codec: PhantomData<C>,
}

impl<C: Codec, ConnectionRef: Borrow<Connection>> SqliteStorageProvider<C, ConnectionRef> {
    /// Create a new instance of the [`SqliteStorageProvider`] for the empty
    /// owner. This is the same as `with_owner(connection, Vec::new())`, and it
    /// sees the rows written before the database had owners.
    pub fn new(connection: ConnectionRef) -> Self {
        Self::with_owner(connection, Vec::new())
    }

    /// Create a new instance of the [`SqliteStorageProvider`] that reads and
    /// writes only the rows of `owner`. The owner is an opaque byte string:
    /// the provider compares it byte for byte and never interprets it.
    pub fn with_owner(connection: ConnectionRef, owner: impl Into<Vec<u8>>) -> Self {
        Self {
            connection,
            owner: owner.into(),
            _codec: PhantomData,
        }
    }
}

impl<C: Codec, ConnectionRef: BorrowMut<Connection>> SqliteStorageProvider<C, ConnectionRef> {
    /// Initialize the database with the necessary tables.
    ///
    /// This method is deprecated and replaced by `run_migrations`, which
    /// specifies a unique name for the refinery migration table.
    #[deprecated(since = "0.2.0", note = "use `run_migrations()` instead")]
    pub fn initialize(&mut self) -> Result<(), refinery::Error> {
        migrations::runner().run(self.connection.borrow_mut())?;
        Ok(())
    }

    /// Initialize the database with the necessary tables.
    pub fn run_migrations(&mut self) -> Result<(), refinery::Error> {
        let mut runner = migrations::runner();
        runner.set_migration_table_name("openmls_sqlite_storage_migrations");

        runner.run(self.connection.borrow_mut())?;
        Ok(())
    }
}

pub(super) struct StorableKeyRef<'a, GroupId: Key<STORAGE_PROVIDER_VERSION>>(pub &'a GroupId);

impl<C: Codec, ConnectionRef: Borrow<Connection>> StorageProvider<STORAGE_PROVIDER_VERSION>
    for SqliteStorageProvider<C, ConnectionRef>
{
    type Error = rusqlite::Error;

    fn write_mls_join_config<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(config).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::JoinGroupConfig,
        )
    }

    fn append_own_leaf_node<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        LeafNode: traits::LeafNode<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        StorableLeafNodeRef(leaf_node).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
        )
    }

    fn queue_proposal<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ProposalRef: traits::ProposalRef<STORAGE_PROVIDER_VERSION>,
        QueuedProposal: traits::QueuedProposal<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        StorableProposalRef(proposal_ref, proposal).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
        )
    }

    fn write_tree<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        TreeSync: traits::TreeSync<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(tree).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::Tree,
        )
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(interim_transcript_hash).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::InterimTranscriptHash,
        )
    }

    fn write_context<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        GroupContext: traits::GroupContext<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(group_context).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::Context,
        )
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(confirmation_tag).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::ConfirmationTag,
        )
    }

    fn write_group_state<
        GroupState: traits::GroupState<STORAGE_PROVIDER_VERSION>,
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(group_state).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::GroupState,
        )
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        MessageSecrets: traits::MessageSecrets<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(message_secrets).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::MessageSecrets,
        )?;
        Ok(())
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(resumption_psk_store).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::ResumptionPskStore,
        )
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(own_leaf_index).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::OwnLeafIndex,
        )?;
        Ok(())
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(group_epoch_secrets).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::GroupEpochSecrets,
        )?;
        Ok(())
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<STORAGE_PROVIDER_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        StorableSignatureKeyPairsRef(signature_key_pair).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            public_key,
        )
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<STORAGE_PROVIDER_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        StorableEncryptionKeyPairRef(key_pair).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            public_key,
        )
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        EpochKey: traits::EpochKey<STORAGE_PROVIDER_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        StorableEpochKeyPairsRef(key_pairs).store::<C, _, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            epoch,
            leaf_index,
        )
    }

    fn write_key_package<
        HashReference: traits::HashReference<STORAGE_PROVIDER_VERSION>,
        KeyPackage: traits::KeyPackage<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        StorableKeyPackageRef(key_package).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            hash_ref,
        )
    }

    fn write_psk<
        PskId: traits::PskId<STORAGE_PROVIDER_VERSION>,
        PskBundle: traits::PskBundle<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        StorablePskBundleRef(psk).store::<C, _>(self.connection.borrow(), &self.owner, psk_id)
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::JoinGroupConfig,
        )
    }

    fn own_leaf_nodes<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        LeafNode: traits::LeafNode<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        StorableLeafNode::load::<C, _>(self.connection.borrow(), &self.owner, group_id)
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ProposalRef: traits::ProposalRef<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        StorableProposal::<u8, ProposalRef>::load_refs::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
        )
    }

    fn queued_proposals<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ProposalRef: traits::ProposalRef<STORAGE_PROVIDER_VERSION>,
        QueuedProposal: traits::QueuedProposal<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        StorableProposal::load::<C, _>(self.connection.borrow(), &self.owner, group_id)
    }

    fn tree<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        TreeSync: traits::TreeSync<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::Tree,
        )
    }

    fn group_context<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        GroupContext: traits::GroupContext<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::Context,
        )
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::InterimTranscriptHash,
        )
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::ConfirmationTag,
        )
    }

    fn group_state<
        GroupState: traits::GroupState<STORAGE_PROVIDER_VERSION>,
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::GroupState,
        )
    }

    fn message_secrets<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        MessageSecrets: traits::MessageSecrets<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::MessageSecrets,
        )
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::ResumptionPskStore,
        )
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::OwnLeafIndex,
        )
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::GroupEpochSecrets,
        )
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<STORAGE_PROVIDER_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        StorableSignatureKeyPairs::load::<C, _>(self.connection.borrow(), &self.owner, public_key)
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<STORAGE_PROVIDER_VERSION>,
        EncryptionKey: traits::EncryptionKey<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        StorableEncryptionKeyPair::load::<C, _>(self.connection.borrow(), &self.owner, public_key)
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        EpochKey: traits::EpochKey<STORAGE_PROVIDER_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        StorableEpochKeyPairs::load::<C, _, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            epoch,
            leaf_index,
        )
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<STORAGE_PROVIDER_VERSION>,
        KeyPackage: traits::KeyPackage<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        StorableKeyPackage::load::<C, _>(self.connection.borrow(), &self.owner, hash_ref)
    }

    fn psk<
        PskBundle: traits::PskBundle<STORAGE_PROVIDER_VERSION>,
        PskId: traits::PskId<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        StorablePskBundle::load::<C, _>(self.connection.borrow(), &self.owner, psk_id)
    }

    fn remove_proposal<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ProposalRef: traits::ProposalRef<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_proposal::<C, _>(
            self.connection.borrow(),
            &self.owner,
            proposal_ref,
        )
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_leaf_nodes::<C>(self.connection.borrow(), &self.owner)
    }

    fn delete_group_config<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::JoinGroupConfig,
        )
    }

    fn delete_tree<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::Tree,
        )
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::ConfirmationTag,
        )
    }

    fn delete_group_state<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::GroupState,
        )
    }

    fn delete_context<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::Context,
        )
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::InterimTranscriptHash,
        )
    }

    fn delete_message_secrets<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::MessageSecrets,
        )
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::ResumptionPskStore,
        )
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::OwnLeafIndex,
        )
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::GroupEpochSecrets,
        )
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ProposalRef: traits::ProposalRef<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id)
            .delete_all_proposals::<C>(self.connection.borrow(), &self.owner)?;
        Ok(())
    }

    fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        StorableSignaturePublicKeyRef(public_key).delete::<C>(self.connection.borrow(), &self.owner)
    }

    fn delete_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        StorableEncryptionPublicKeyRef(public_key)
            .delete::<C>(self.connection.borrow(), &self.owner)
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        EpochKey: traits::EpochKey<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_epoch_key_pair::<C, _>(
            self.connection.borrow(),
            &self.owner,
            epoch,
            leaf_index,
        )
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<STORAGE_PROVIDER_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        #[cfg(feature = "virtual-clients-draft")]
        StorableKeyRef(hash_ref)
            .delete_retained_key_package_material::<C>(self.connection.borrow(), &self.owner)?;
        StorableHashRef(hash_ref).delete_key_package::<C>(self.connection.borrow(), &self.owner)
    }

    fn delete_psk<PskKey: traits::PskId<STORAGE_PROVIDER_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        StorablePskIdRef(psk_id).delete::<C>(self.connection.borrow(), &self.owner)
    }

    #[cfg(feature = "extensions-draft")]
    fn write_application_export_tree<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        application_export_tree: &ApplicationExportTree,
    ) -> Result<(), Self::Error> {
        StorableGroupDataRef(application_export_tree).store::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::ApplicationExportTree,
        )
    }

    #[cfg(feature = "extensions-draft")]
    fn application_export_tree<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ApplicationExportTree>, Self::Error> {
        StorableGroupData::load::<C, _>(
            self.connection.borrow(),
            &self.owner,
            group_id,
            GroupDataType::ApplicationExportTree,
        )
    }

    #[cfg(feature = "extensions-draft")]
    fn delete_application_export_tree<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id).delete_group_data::<C>(
            self.connection.borrow(),
            &self.owner,
            GroupDataType::ApplicationExportTree,
        )
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn write_vc_emulation_epoch_state<
        EpochId: traits::VcEpochId<STORAGE_PROVIDER_VERSION>,
        VcEmulationEpochState: traits::VcEmulationEpochState<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        epoch_id: &EpochId,
        vc_emulation_epoch_state: &VcEmulationEpochState,
    ) -> Result<(), Self::Error> {
        StorableVcSecretRef(vc_emulation_epoch_state).store_vc_emulation_epoch_state::<C, _>(
            self.connection.borrow(),
            &self.owner,
            epoch_id,
        )
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn vc_emulation_epoch_state<
        EpochId: traits::VcEpochId<STORAGE_PROVIDER_VERSION>,
        VcEmulationEpochState: traits::VcEmulationEpochState<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        epoch_id: &EpochId,
    ) -> Result<Option<VcEmulationEpochState>, Self::Error> {
        StorableKeyRef(epoch_id).load_vc_emulation_epoch_state::<C, VcEmulationEpochState>(
            self.connection.borrow(),
            &self.owner,
        )
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn delete_vc_emulation_state_if_unreferenced<
        EpochId: traits::VcEpochId<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        epoch_id: &EpochId,
    ) -> Result<bool, Self::Error> {
        // The application should call this within a transaction so the liveness
        // check and the deletions apply atomically and a material stored
        // concurrently cannot be orphaned.
        if StorableKeyRef(epoch_id).has_retained_key_package_material_for_epoch::<C>(
            self.connection.borrow(),
            &self.owner,
        )? {
            return Ok(false);
        }
        StorableKeyRef(epoch_id)
            .delete_vc_emulation_epoch_state::<C>(self.connection.borrow(), &self.owner)?;
        StorableKeyRef(epoch_id)
            .delete_vc_operation_tree::<C>(self.connection.borrow(), &self.owner)?;
        Ok(true)
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn write_vc_emulation_bindings<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        VcEmulationBindings: traits::VcEmulationBindings<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        bindings: &VcEmulationBindings,
    ) -> Result<(), Self::Error> {
        crate::vc_secrets::StorableEmulationBindingRef(bindings)
            .store_vc_emulation_bindings::<C, _>(self.connection.borrow(), &self.owner, group_id)
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn vc_emulation_bindings<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        VcEmulationBindings: traits::VcEmulationBindings<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<VcEmulationBindings>, Self::Error> {
        StorableKeyRef(group_id).load_vc_emulation_bindings::<C, VcEmulationBindings>(
            self.connection.borrow(),
            &self.owner,
        )
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn delete_vc_emulation_bindings<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id)
            .delete_vc_emulation_bindings::<C>(self.connection.borrow(), &self.owner)
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn write_registered_vc_emulation_epoch<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        RegisteredVcEmulationEpoch: traits::RegisteredVcEmulationEpoch<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        registered: &RegisteredVcEmulationEpoch,
    ) -> Result<(), Self::Error> {
        crate::vc_secrets::StorableRegisteredVcEmulationEpochRef(registered)
            .store_registered_vc_emulation_epoch::<C, _>(
                self.connection.borrow(),
                &self.owner,
                group_id,
            )
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn registered_vc_emulation_epoch<
        GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>,
        RegisteredVcEmulationEpoch: traits::RegisteredVcEmulationEpoch<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<RegisteredVcEmulationEpoch>, Self::Error> {
        StorableKeyRef(group_id)
            .load_registered_vc_emulation_epoch::<C, RegisteredVcEmulationEpoch>(
                self.connection.borrow(),
                &self.owner,
            )
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn delete_registered_vc_emulation_epoch<GroupId: traits::GroupId<STORAGE_PROVIDER_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(group_id)
            .delete_registered_vc_emulation_epoch::<C>(self.connection.borrow(), &self.owner)
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn write_vc_operation_tree<
        EpochId: traits::VcEpochId<STORAGE_PROVIDER_VERSION>,
        VcOperationTree: traits::VcOperationTree<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        epoch_id: &EpochId,
        vc_operation_tree: &VcOperationTree,
    ) -> Result<(), Self::Error> {
        crate::vc_secrets::StorableOperationTreeRef(vc_operation_tree)
            .store_vc_operation_tree::<C, _>(self.connection.borrow(), &self.owner, epoch_id)
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn vc_operation_tree<
        EpochId: traits::VcEpochId<STORAGE_PROVIDER_VERSION>,
        VcOperationTree: traits::VcOperationTree<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        epoch_id: &EpochId,
    ) -> Result<Option<VcOperationTree>, Self::Error> {
        StorableKeyRef(epoch_id)
            .load_vc_operation_tree::<C, VcOperationTree>(self.connection.borrow(), &self.owner)
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn write_retained_key_package_material_batch<
        EpochId: traits::VcEpochId<STORAGE_PROVIDER_VERSION>,
        VcOperationTree: traits::VcOperationTree<STORAGE_PROVIDER_VERSION>,
        KeyPackageRef: traits::HashReference<STORAGE_PROVIDER_VERSION>,
        RetainedKeyPackageMaterial: traits::RetainedKeyPackageMaterial<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        epoch_id: &EpochId,
        operation_tree: &VcOperationTree,
        materials: &[(KeyPackageRef, RetainedKeyPackageMaterial)],
    ) -> Result<(), Self::Error> {
        // The application should call this within a transaction so the advanced
        // tree and all materials are written together and roll back together on
        // error, leaving the tree unadvanced.
        crate::vc_secrets::StorableOperationTreeRef(operation_tree)
            .store_vc_operation_tree::<C, _>(self.connection.borrow(), &self.owner, epoch_id)?;
        for (hash_ref, record) in materials {
            crate::vc_secrets::StorableRetainedKeyPackageMaterialRef(record)
                .store_retained_key_package_material::<C, _, _>(
                    self.connection.borrow(),
                    &self.owner,
                    epoch_id,
                    hash_ref,
                )?;
        }
        Ok(())
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn retained_key_package_material<
        KeyPackageRef: traits::HashReference<STORAGE_PROVIDER_VERSION>,
        RetainedKeyPackageMaterial: traits::RetainedKeyPackageMaterial<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<RetainedKeyPackageMaterial>, Self::Error> {
        StorableKeyRef(hash_ref)
            .load_retained_key_package_material::<C, RetainedKeyPackageMaterial>(
                self.connection.borrow(),
                &self.owner,
            )
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn has_retained_key_package_material_for_epoch<
        EpochId: traits::VcEpochId<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        epoch_id: &EpochId,
    ) -> Result<bool, Self::Error> {
        StorableKeyRef(epoch_id)
            .has_retained_key_package_material_for_epoch::<C>(self.connection.borrow(), &self.owner)
    }

    #[cfg(feature = "virtual-clients-draft")]
    fn delete_retained_key_package_material<
        KeyPackageRef: traits::HashReference<STORAGE_PROVIDER_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        StorableKeyRef(hash_ref)
            .delete_retained_key_package_material::<C>(self.connection.borrow(), &self.owner)
    }
}

#[cfg(test)]
mod tests {
    use openmls_traits::storage::{traits, Entity, Key, StorageProvider};
    use rusqlite::{params, Connection};
    use serde::{Deserialize, Serialize};

    use super::{migrations, SqliteStorageProvider};
    use crate::Codec;

    #[derive(Default)]
    struct JsonCodec;

    impl Codec for JsonCodec {
        type Error = serde_json::Error;

        fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
            serde_json::to_vec(value)
        }

        fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
            serde_json::from_slice(slice)
        }
    }

    #[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
    struct B(Vec<u8>);
    impl Key<1> for B {}
    impl Entity<1> for B {}
    impl traits::GroupId<1> for B {}
    impl traits::TreeSync<1> for B {}
    impl traits::LeafNode<1> for B {}
    impl traits::HashReference<1> for B {}
    impl traits::KeyPackage<1> for B {}
    impl traits::QueuedProposal<1> for B {}
    impl traits::ProposalRef<1> for B {}

    fn json<T: Serialize>(value: &T) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    /// Rows written before the owner migration become the empty owner's:
    /// `new()` reads them after the migration, another owner does not, and
    /// both can write the same keys afterwards.
    #[test]
    fn rows_from_before_owners_are_the_empty_owners() {
        let mut connection = Connection::open_in_memory().unwrap();
        let mut runner = migrations::runner().set_target(refinery::Target::Version(6));
        runner.set_migration_table_name("openmls_sqlite_storage_migrations");
        runner.run(&mut connection).unwrap();

        let group = B(b"group".to_vec());
        let kp_ref = B(b"kp".to_vec());
        connection
            .execute(
                "INSERT INTO openmls_group_data (provider_version, group_id, data_type, group_data)
                VALUES (1, ?1, 'tree', ?2)",
                params![json(&group), json(&B(b"old tree".to_vec()))],
            )
            .unwrap();
        for leaf in [&b"leaf 1"[..], b"leaf 2"] {
            connection
                .execute(
                    "INSERT INTO openmls_own_leaf_nodes (provider_version, group_id, leaf_node)
                    VALUES (1, ?1, ?2)",
                    params![json(&group), json(&B(leaf.to_vec()))],
                )
                .unwrap();
        }
        connection
            .execute(
                "INSERT INTO openmls_key_packages (provider_version, key_package_ref, key_package)
                VALUES (1, ?1, ?2)",
                params![json(&kp_ref), json(&B(b"old kp".to_vec()))],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO openmls_proposals (provider_version, group_id, proposal_ref, proposal)
                VALUES (1, ?1, ?2, ?3)",
                params![
                    json(&group),
                    json(&kp_ref),
                    json(&B(b"old proposal".to_vec()))
                ],
            )
            .unwrap();

        SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut connection)
            .run_migrations()
            .unwrap();

        let old = SqliteStorageProvider::<JsonCodec, &Connection>::new(&connection);
        let other = SqliteStorageProvider::<JsonCodec, &Connection>::with_owner(
            &connection,
            b"other".to_vec(),
        );
        assert_eq!(old.tree(&group).unwrap(), Some(B(b"old tree".to_vec())));
        assert_eq!(
            old.own_leaf_nodes::<B, B>(&group).unwrap(),
            vec![B(b"leaf 1".to_vec()), B(b"leaf 2".to_vec())]
        );
        assert_eq!(
            old.key_package(&kp_ref).unwrap(),
            Some(B(b"old kp".to_vec()))
        );
        assert_eq!(
            old.queued_proposals::<B, B, B>(&group).unwrap(),
            vec![(kp_ref.clone(), B(b"old proposal".to_vec()))]
        );
        assert_eq!(other.tree::<B, B>(&group).unwrap(), None);
        assert!(other.own_leaf_nodes::<B, B>(&group).unwrap().is_empty());
        assert_eq!(other.key_package::<B, B>(&kp_ref).unwrap(), None);

        // The autoincrement id carried over: a new leaf node sorts after the
        // migrated ones.
        old.append_own_leaf_node(&group, &B(b"leaf 3".to_vec()))
            .unwrap();
        other
            .write_tree(&group, &B(b"other tree".to_vec()))
            .unwrap();
        assert_eq!(
            old.own_leaf_nodes::<B, B>(&group).unwrap().last(),
            Some(&B(b"leaf 3".to_vec()))
        );
        assert_eq!(old.tree(&group).unwrap(), Some(B(b"old tree".to_vec())));
        assert_eq!(other.tree(&group).unwrap(), Some(B(b"other tree".to_vec())));
    }
}
