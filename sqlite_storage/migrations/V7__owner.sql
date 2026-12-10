-- Several clients in one database. Every table gains an `owner` column, an
-- opaque byte string naming the client a row belongs to, first in its primary
-- key, so two clients that are members of the same group, or that hold the
-- same key package reference or PSK id, keep separate rows. A provider made
-- with `SqliteStorageProvider::new` is the empty owner, and every row that
-- exists before this migration becomes the empty owner's.
--
-- SQLite cannot alter a primary key, so each table is rebuilt: create the new
-- table, copy the rows with owner x'', drop the old table, rename the new one.

-- openmls_encryption_keys
CREATE TABLE openmls_encryption_keys_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    key_pair BLOB NOT NULL,
    PRIMARY KEY (owner, public_key)
);
INSERT INTO openmls_encryption_keys_new (owner, provider_version, public_key, key_pair)
SELECT x'', provider_version, public_key, key_pair
FROM openmls_encryption_keys;
DROP TABLE openmls_encryption_keys;
ALTER TABLE openmls_encryption_keys_new RENAME TO openmls_encryption_keys;

-- openmls_epoch_keys_pairs
CREATE TABLE openmls_epoch_keys_pairs_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    epoch_id BLOB NOT NULL,
    leaf_index INTEGER NOT NULL,
    key_pairs BLOB NOT NULL,
    PRIMARY KEY (owner, group_id, epoch_id, leaf_index)
);
INSERT INTO openmls_epoch_keys_pairs_new (owner, provider_version, group_id, epoch_id, leaf_index, key_pairs)
SELECT x'', provider_version, group_id, epoch_id, leaf_index, key_pairs
FROM openmls_epoch_keys_pairs;
DROP TABLE openmls_epoch_keys_pairs;
ALTER TABLE openmls_epoch_keys_pairs_new RENAME TO openmls_epoch_keys_pairs;

-- openmls_group_data
CREATE TABLE openmls_group_data_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    data_type TEXT NOT NULL CHECK (data_type IN (
        'join_group_config',
        'tree',
        'interim_transcript_hash',
        'context',
        'confirmation_tag',
        'group_state',
        'message_secrets',
        'resumption_psk_store',
        'own_leaf_index',
        'use_ratchet_tree_extension',
        'group_epoch_secrets',
        'application_export_tree'
    )),
    group_data BLOB NOT NULL,
    PRIMARY KEY (owner, group_id, data_type)
);
INSERT INTO openmls_group_data_new (owner, provider_version, group_id, data_type, group_data)
SELECT x'', provider_version, group_id, data_type, group_data
FROM openmls_group_data;
DROP TABLE openmls_group_data;
ALTER TABLE openmls_group_data_new RENAME TO openmls_group_data;

-- openmls_key_packages
CREATE TABLE openmls_key_packages_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    key_package_ref BLOB NOT NULL,
    key_package BLOB NOT NULL,
    PRIMARY KEY (owner, key_package_ref)
);
INSERT INTO openmls_key_packages_new (owner, provider_version, key_package_ref, key_package)
SELECT x'', provider_version, key_package_ref, key_package
FROM openmls_key_packages;
DROP TABLE openmls_key_packages;
ALTER TABLE openmls_key_packages_new RENAME TO openmls_key_packages;

-- openmls_own_leaf_nodes keeps its row id as the primary key: the id orders a
-- group's leaf nodes and has no meaning across owners. Rows are found by
-- (owner, group_id), which the index serves.
CREATE TABLE openmls_own_leaf_nodes_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id BLOB NOT NULL,
    leaf_node BLOB NOT NULL
);
INSERT INTO openmls_own_leaf_nodes_new (owner, provider_version, id, group_id, leaf_node)
SELECT x'', provider_version, id, group_id, leaf_node
FROM openmls_own_leaf_nodes;
DROP TABLE openmls_own_leaf_nodes;
ALTER TABLE openmls_own_leaf_nodes_new RENAME TO openmls_own_leaf_nodes;
CREATE INDEX openmls_own_leaf_nodes_owner_group_id
    ON openmls_own_leaf_nodes (owner, group_id);

-- openmls_proposals
CREATE TABLE openmls_proposals_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    proposal_ref BLOB NOT NULL,
    proposal BLOB NOT NULL,
    PRIMARY KEY (owner, group_id, proposal_ref)
);
INSERT INTO openmls_proposals_new (owner, provider_version, group_id, proposal_ref, proposal)
SELECT x'', provider_version, group_id, proposal_ref, proposal
FROM openmls_proposals;
DROP TABLE openmls_proposals;
ALTER TABLE openmls_proposals_new RENAME TO openmls_proposals;

-- openmls_psks
CREATE TABLE openmls_psks_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    psk_id BLOB NOT NULL,
    psk_bundle BLOB NOT NULL,
    PRIMARY KEY (owner, psk_id)
);
INSERT INTO openmls_psks_new (owner, provider_version, psk_id, psk_bundle)
SELECT x'', provider_version, psk_id, psk_bundle
FROM openmls_psks;
DROP TABLE openmls_psks;
ALTER TABLE openmls_psks_new RENAME TO openmls_psks;

-- openmls_signature_keys
CREATE TABLE openmls_signature_keys_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    signature_key BLOB NOT NULL,
    PRIMARY KEY (owner, public_key)
);
INSERT INTO openmls_signature_keys_new (owner, provider_version, public_key, signature_key)
SELECT x'', provider_version, public_key, signature_key
FROM openmls_signature_keys;
DROP TABLE openmls_signature_keys;
ALTER TABLE openmls_signature_keys_new RENAME TO openmls_signature_keys;

-- vc_emulation_group_secrets
CREATE TABLE vc_emulation_group_secrets_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    epoch_id BLOB NOT NULL,
    secret_type TEXT NOT NULL CHECK (secret_type IN (
        'pprf',
        'emulation_epoch_state'
    )),
    vc_secret BLOB NOT NULL,
    PRIMARY KEY (owner, epoch_id, secret_type)
);
INSERT INTO vc_emulation_group_secrets_new (owner, provider_version, epoch_id, secret_type, vc_secret)
SELECT x'', provider_version, epoch_id, secret_type, vc_secret
FROM vc_emulation_group_secrets;
DROP TABLE vc_emulation_group_secrets;
ALTER TABLE vc_emulation_group_secrets_new RENAME TO vc_emulation_group_secrets;

-- vc_emulation_bindings
CREATE TABLE vc_emulation_bindings_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    bindings BLOB NOT NULL,
    PRIMARY KEY (owner, group_id)
);
INSERT INTO vc_emulation_bindings_new (owner, provider_version, group_id, bindings)
SELECT x'', provider_version, group_id, bindings
FROM vc_emulation_bindings;
DROP TABLE vc_emulation_bindings;
ALTER TABLE vc_emulation_bindings_new RENAME TO vc_emulation_bindings;

-- vc_operation_trees
CREATE TABLE vc_operation_trees_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    epoch_id BLOB NOT NULL,
    operation_tree BLOB NOT NULL,
    PRIMARY KEY (owner, epoch_id)
);
INSERT INTO vc_operation_trees_new (owner, provider_version, epoch_id, operation_tree)
SELECT x'', provider_version, epoch_id, operation_tree
FROM vc_operation_trees;
DROP TABLE vc_operation_trees;
ALTER TABLE vc_operation_trees_new RENAME TO vc_operation_trees;

-- vc_retained_key_package_material (dropping the table drops its index)
CREATE TABLE vc_retained_key_package_material_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    key_package_ref BLOB NOT NULL,
    epoch_id BLOB NOT NULL,
    record BLOB NOT NULL,
    PRIMARY KEY (owner, key_package_ref)
);
INSERT INTO vc_retained_key_package_material_new (owner, provider_version, key_package_ref, epoch_id, record)
SELECT x'', provider_version, key_package_ref, epoch_id, record
FROM vc_retained_key_package_material;
DROP TABLE vc_retained_key_package_material;
ALTER TABLE vc_retained_key_package_material_new RENAME TO vc_retained_key_package_material;
CREATE INDEX vc_retained_key_package_material_epoch_id
    ON vc_retained_key_package_material (owner, epoch_id);

-- registered_vc_emulation_epochs
CREATE TABLE registered_vc_emulation_epochs_new (
    owner BLOB NOT NULL DEFAULT x'',
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    registration BLOB NOT NULL,
    PRIMARY KEY (owner, group_id)
);
INSERT INTO registered_vc_emulation_epochs_new (owner, provider_version, group_id, registration)
SELECT x'', provider_version, group_id, registration
FROM registered_vc_emulation_epochs;
DROP TABLE registered_vc_emulation_epochs;
ALTER TABLE registered_vc_emulation_epochs_new RENAME TO registered_vc_emulation_epochs;
