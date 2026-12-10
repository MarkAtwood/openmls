//! Several providers with different owners on one database: each reads,
//! overwrites and deletes only its own rows, even where the keys coincide.

use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::storage::{traits, Entity, Key, StorageProvider};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

#[derive(Default)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// One type for every key and entity, so a test can name the same key for
/// two owners and give each owner a value of its own.
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
struct B(Vec<u8>);

impl Key<1> for B {}
impl Entity<1> for B {}
impl traits::GroupId<1> for B {}
impl traits::SignaturePublicKey<1> for B {}
impl traits::HashReference<1> for B {}
impl traits::PskId<1> for B {}
impl traits::EncryptionKey<1> for B {}
impl traits::EpochKey<1> for B {}
impl traits::QueuedProposal<1> for B {}
impl traits::TreeSync<1> for B {}
impl traits::GroupContext<1> for B {}
impl traits::InterimTranscriptHash<1> for B {}
impl traits::ConfirmationTag<1> for B {}
impl traits::SignatureKeyPair<1> for B {}
impl traits::PskBundle<1> for B {}
impl traits::HpkeKeyPair<1> for B {}
impl traits::GroupState<1> for B {}
impl traits::GroupEpochSecrets<1> for B {}
impl traits::LeafNodeIndex<1> for B {}
impl traits::MessageSecrets<1> for B {}
impl traits::ResumptionPskStore<1> for B {}
impl traits::KeyPackage<1> for B {}
impl traits::MlsGroupJoinConfig<1> for B {}
impl traits::LeafNode<1> for B {}
impl traits::ApplicationExportTree<1> for B {}
impl traits::ProposalRef<1> for B {}
#[cfg(feature = "virtual-clients-draft")]
impl traits::VcEpochId<1> for B {}
#[cfg(feature = "virtual-clients-draft")]
impl traits::VcEmulationEpochState<1> for B {}
#[cfg(feature = "virtual-clients-draft")]
impl traits::VcEmulationBindings<1> for B {}
#[cfg(feature = "virtual-clients-draft")]
impl traits::RegisteredVcEmulationEpoch<1> for B {}
#[cfg(feature = "virtual-clients-draft")]
impl traits::VcOperationTree<1> for B {}
#[cfg(feature = "virtual-clients-draft")]
impl traits::RetainedKeyPackageMaterial<1> for B {}

type Provider<'a> = SqliteStorageProvider<JsonCodec, &'a Connection>;

/// The keys every owner uses: the same for all of them.
fn group() -> B {
    B(b"group".to_vec())
}
fn key() -> B {
    B(b"key".to_vec())
}
fn epoch() -> B {
    B(b"epoch".to_vec())
}
const LEAF: u32 = 7;

/// The value `owner` stores under `what`, distinct per owner.
fn v(owner: &[u8], what: &str) -> B {
    let mut bytes = owner.to_vec();
    bytes.push(b':');
    bytes.extend_from_slice(what.as_bytes());
    B(bytes)
}

fn migrated() -> Connection {
    let mut connection = Connection::open_in_memory().unwrap();
    SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut connection)
        .run_migrations()
        .unwrap();
    connection
}

/// Write one value of every kind the provider stores, under the shared keys.
fn write_all(p: &Provider, owner: &[u8]) {
    let g = group();
    p.write_mls_join_config(&g, &v(owner, "join_config"))
        .unwrap();
    p.append_own_leaf_node(&g, &v(owner, "leaf_node")).unwrap();
    p.queue_proposal(&g, &key(), &v(owner, "proposal")).unwrap();
    p.write_tree(&g, &v(owner, "tree")).unwrap();
    p.write_interim_transcript_hash(&g, &v(owner, "interim_transcript_hash"))
        .unwrap();
    p.write_context(&g, &v(owner, "context")).unwrap();
    p.write_confirmation_tag(&g, &v(owner, "confirmation_tag"))
        .unwrap();
    p.write_group_state(&g, &v(owner, "group_state")).unwrap();
    p.write_message_secrets(&g, &v(owner, "message_secrets"))
        .unwrap();
    p.write_resumption_psk_store(&g, &v(owner, "resumption_psk_store"))
        .unwrap();
    p.write_own_leaf_index(&g, &v(owner, "own_leaf_index"))
        .unwrap();
    p.write_group_epoch_secrets(&g, &v(owner, "group_epoch_secrets"))
        .unwrap();
    p.write_signature_key_pair(&key(), &v(owner, "signature_key_pair"))
        .unwrap();
    p.write_encryption_key_pair(&key(), &v(owner, "encryption_key_pair"))
        .unwrap();
    p.write_encryption_epoch_key_pairs(&g, &epoch(), LEAF, &[v(owner, "epoch_key_pairs")])
        .unwrap();
    p.write_key_package(&key(), &v(owner, "key_package"))
        .unwrap();
    p.write_psk(&key(), &v(owner, "psk")).unwrap();
    #[cfg(feature = "extensions-draft")]
    p.write_application_export_tree(&g, &v(owner, "application_export_tree"))
        .unwrap();
    #[cfg(feature = "virtual-clients-draft")]
    {
        p.write_vc_emulation_epoch_state(&epoch(), &v(owner, "vc_emulation_epoch_state"))
            .unwrap();
        p.write_vc_emulation_bindings(&g, &v(owner, "vc_emulation_bindings"))
            .unwrap();
        p.write_registered_vc_emulation_epoch(&g, &v(owner, "registered_vc_emulation_epoch"))
            .unwrap();
        p.write_retained_key_package_material_batch(
            &epoch(),
            &v(owner, "vc_operation_tree"),
            &[(key(), v(owner, "retained_key_package_material"))],
        )
        .unwrap();
    }
}

/// Everything `p` reads under the shared keys, named, as `Option`s: `None`
/// for an absent value, an empty list or `false`.
fn read_all(p: &Provider) -> Vec<(&'static str, Option<B>)> {
    let g = group();
    #[allow(unused_mut)]
    let mut out: Vec<(&'static str, Option<B>)> = vec![
        ("join_config", p.mls_group_join_config(&g).unwrap()),
        (
            "leaf_node",
            one(p.own_leaf_nodes::<B, B>(&g).unwrap(), "leaf nodes"),
        ),
        (
            "proposal",
            one(p.queued_proposals::<B, B, B>(&g).unwrap(), "proposals").map(|(r, q)| {
                assert_eq!(r, key());
                q
            }),
        ),
        (
            "proposal_ref",
            one(p.queued_proposal_refs::<B, B>(&g).unwrap(), "proposal refs"),
        ),
        ("tree", p.tree(&g).unwrap()),
        (
            "interim_transcript_hash",
            p.interim_transcript_hash(&g).unwrap(),
        ),
        ("context", p.group_context(&g).unwrap()),
        ("confirmation_tag", p.confirmation_tag(&g).unwrap()),
        ("group_state", p.group_state(&g).unwrap()),
        ("message_secrets", p.message_secrets(&g).unwrap()),
        ("resumption_psk_store", p.resumption_psk_store(&g).unwrap()),
        ("own_leaf_index", p.own_leaf_index(&g).unwrap()),
        ("group_epoch_secrets", p.group_epoch_secrets(&g).unwrap()),
        ("signature_key_pair", p.signature_key_pair(&key()).unwrap()),
        (
            "encryption_key_pair",
            p.encryption_key_pair(&key()).unwrap(),
        ),
        (
            "epoch_key_pairs",
            one(
                p.encryption_epoch_key_pairs::<B, B, B>(&g, &epoch(), LEAF)
                    .unwrap(),
                "epoch key pairs",
            ),
        ),
        ("key_package", p.key_package(&key()).unwrap()),
        ("psk", p.psk(&key()).unwrap()),
    ];
    #[cfg(feature = "extensions-draft")]
    out.push((
        "application_export_tree",
        p.application_export_tree(&g).unwrap(),
    ));
    #[cfg(feature = "virtual-clients-draft")]
    {
        out.push((
            "vc_emulation_epoch_state",
            p.vc_emulation_epoch_state(&epoch()).unwrap(),
        ));
        out.push((
            "vc_emulation_bindings",
            p.vc_emulation_bindings(&g).unwrap(),
        ));
        out.push((
            "registered_vc_emulation_epoch",
            p.registered_vc_emulation_epoch(&g).unwrap(),
        ));
        out.push(("vc_operation_tree", p.vc_operation_tree(&epoch()).unwrap()));
        out.push((
            "retained_key_package_material",
            p.retained_key_package_material(&key()).unwrap(),
        ));
        out.push((
            "has_retained_key_package_material_for_epoch",
            p.has_retained_key_package_material_for_epoch(&epoch())
                .unwrap()
                .then(|| B(b"true".to_vec())),
        ));
    }
    out
}

/// At most one element, which the shared keys guarantee per owner.
fn one<T: std::fmt::Debug>(mut items: Vec<T>, what: &str) -> Option<T> {
    assert!(items.len() <= 1, "more than one of {what}: {items:?}");
    items.pop()
}

/// What `read_all` returns for an owner that wrote everything.
fn expected(owner: &[u8]) -> Vec<(&'static str, Option<B>)> {
    let p_names = [
        "join_config",
        "leaf_node",
        "proposal",
        "proposal_ref",
        "tree",
        "interim_transcript_hash",
        "context",
        "confirmation_tag",
        "group_state",
        "message_secrets",
        "resumption_psk_store",
        "own_leaf_index",
        "group_epoch_secrets",
        "signature_key_pair",
        "encryption_key_pair",
        "epoch_key_pairs",
        "key_package",
        "psk",
    ];
    #[allow(unused_mut)]
    let mut out: Vec<(&'static str, Option<B>)> = p_names
        .iter()
        .map(|&name| {
            let value = if name == "proposal_ref" {
                key()
            } else {
                v(owner, name)
            };
            (name, Some(value))
        })
        .collect();
    #[cfg(feature = "extensions-draft")]
    out.push((
        "application_export_tree",
        Some(v(owner, "application_export_tree")),
    ));
    #[cfg(feature = "virtual-clients-draft")]
    {
        for name in [
            "vc_emulation_epoch_state",
            "vc_emulation_bindings",
            "registered_vc_emulation_epoch",
            "vc_operation_tree",
            "retained_key_package_material",
        ] {
            out.push((name, Some(v(owner, name))));
        }
        out.push((
            "has_retained_key_package_material_for_epoch",
            Some(B(b"true".to_vec())),
        ));
    }
    out
}

/// What `read_all` returns for an owner with no rows.
fn nothing() -> Vec<(&'static str, Option<B>)> {
    expected(b"").into_iter().map(|(n, _)| (n, None)).collect()
}

/// Call every delete the provider has, for the shared keys.
fn delete_all(p: &Provider) {
    let g = group();
    p.remove_proposal(&g, &key()).unwrap();
    p.delete_own_leaf_nodes(&g).unwrap();
    p.delete_group_config(&g).unwrap();
    p.delete_tree(&g).unwrap();
    p.delete_confirmation_tag(&g).unwrap();
    p.delete_group_state(&g).unwrap();
    p.delete_context(&g).unwrap();
    p.delete_interim_transcript_hash(&g).unwrap();
    p.delete_message_secrets(&g).unwrap();
    p.delete_all_resumption_psk_secrets(&g).unwrap();
    p.delete_own_leaf_index(&g).unwrap();
    p.delete_group_epoch_secrets(&g).unwrap();
    p.delete_signature_key_pair(&key()).unwrap();
    p.delete_encryption_key_pair(&key()).unwrap();
    p.delete_encryption_epoch_key_pairs(&g, &epoch(), LEAF)
        .unwrap();
    // Also deletes the retained key package material with the virtual
    // clients feature.
    p.delete_key_package(&key()).unwrap();
    p.delete_psk(&key()).unwrap();
    #[cfg(feature = "extensions-draft")]
    p.delete_application_export_tree::<B, B>(&g).unwrap();
    #[cfg(feature = "virtual-clients-draft")]
    {
        p.delete_retained_key_package_material(&key()).unwrap();
        // Unreferenced now that this owner's retained material is gone, so
        // this deletes this owner's epoch state and operation tree.
        p.delete_vc_emulation_state_if_unreferenced(&epoch())
            .unwrap();
        p.delete_vc_emulation_bindings(&g).unwrap();
        p.delete_registered_vc_emulation_epoch(&g).unwrap();
    }
}

#[test]
fn owners_with_the_same_keys_keep_separate_rows() {
    let connection = migrated();
    let alice = Provider::with_owner(&connection, b"alice".to_vec());
    let bob = Provider::with_owner(&connection, b"bob".to_vec());

    write_all(&alice, b"alice");
    assert_eq!(read_all(&bob), nothing());

    // Bob's writes use every key Alice used. Before owners, each would have
    // replaced Alice's row (or, for proposals, been ignored).
    write_all(&bob, b"bob");
    assert_eq!(read_all(&alice), expected(b"alice"));
    assert_eq!(read_all(&bob), expected(b"bob"));

    // Alice overwriting her rows leaves Bob's.
    write_all(&alice, b"alice2");
    assert_eq!(read_all(&bob), expected(b"bob"));
    // Own leaf nodes are appended, not replaced: Alice now has two.
    assert_eq!(
        alice.own_leaf_nodes::<B, B>(&group()).unwrap(),
        vec![v(b"alice", "leaf_node"), v(b"alice2", "leaf_node")]
    );
    assert_eq!(bob.own_leaf_nodes::<B, B>(&group()).unwrap().len(), 1);

    // An owner with no rows, and the empty owner, read nothing.
    assert_eq!(
        read_all(&Provider::with_owner(&connection, b"carol".to_vec())),
        nothing()
    );
    assert_eq!(read_all(&Provider::new(&connection)), nothing());
}

#[test]
fn one_owners_deletes_leave_the_others_rows() {
    let connection = migrated();
    let alice = Provider::with_owner(&connection, b"alice".to_vec());
    let bob = Provider::with_owner(&connection, b"bob".to_vec());
    write_all(&alice, b"alice");
    write_all(&bob, b"bob");

    delete_all(&alice);
    assert_eq!(read_all(&alice), nothing());
    assert_eq!(read_all(&bob), expected(b"bob"));

    delete_all(&bob);
    assert_eq!(read_all(&bob), nothing());

    // Every table is empty: no delete missed a row.
    for table in tables(&connection) {
        let rows: i64 = connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0, "{table} still has rows");
    }
}

#[test]
fn clear_proposal_queue_is_per_owner() {
    let connection = migrated();
    let alice = Provider::with_owner(&connection, b"alice".to_vec());
    let bob = Provider::with_owner(&connection, b"bob".to_vec());
    write_all(&alice, b"alice");
    write_all(&bob, b"bob");

    alice.clear_proposal_queue::<B, B>(&group()).unwrap();
    assert!(alice
        .queued_proposal_refs::<B, B>(&group())
        .unwrap()
        .is_empty());
    assert_eq!(
        bob.queued_proposal_refs::<B, B>(&group()).unwrap(),
        vec![key()]
    );
}

/// With the virtual clients feature, an epoch's emulation state is deleted
/// only when no retained key package material refers to it. That check is
/// per owner: Bob's reference does not keep Alice's state, and Alice's
/// delete does not remove Bob's.
#[cfg(feature = "virtual-clients-draft")]
#[test]
fn emulation_state_references_are_per_owner() {
    let connection = migrated();
    let alice = Provider::with_owner(&connection, b"alice".to_vec());
    let bob = Provider::with_owner(&connection, b"bob".to_vec());
    write_all(&alice, b"alice");
    write_all(&bob, b"bob");

    alice.delete_retained_key_package_material(&key()).unwrap();
    assert!(!alice
        .has_retained_key_package_material_for_epoch(&epoch())
        .unwrap());
    assert!(bob
        .has_retained_key_package_material_for_epoch(&epoch())
        .unwrap());

    alice
        .delete_vc_emulation_state_if_unreferenced(&epoch())
        .unwrap();
    assert_eq!(
        alice.vc_emulation_epoch_state::<B, B>(&epoch()).unwrap(),
        None
    );
    assert_eq!(alice.vc_operation_tree::<B, B>(&epoch()).unwrap(), None);
    assert_eq!(
        bob.vc_emulation_epoch_state::<B, B>(&epoch()).unwrap(),
        Some(v(b"bob", "vc_emulation_epoch_state"))
    );
    assert_eq!(
        bob.vc_operation_tree::<B, B>(&epoch()).unwrap(),
        Some(v(b"bob", "vc_operation_tree"))
    );

    // Bob's material still refers to the epoch, so his state stays.
    bob.delete_vc_emulation_state_if_unreferenced(&epoch())
        .unwrap();
    assert_eq!(
        bob.vc_emulation_epoch_state::<B, B>(&epoch()).unwrap(),
        Some(v(b"bob", "vc_emulation_epoch_state"))
    );
}

#[test]
fn new_is_the_empty_owner() {
    let connection = migrated();
    let new = Provider::new(&connection);
    let empty = Provider::with_owner(&connection, Vec::new());

    write_all(&new, b"new");
    assert_eq!(read_all(&empty), expected(b"new"));

    delete_all(&empty);
    assert_eq!(read_all(&new), nothing());

    write_all(&empty, b"empty");
    assert_eq!(read_all(&new), expected(b"empty"));
}

/// Owners are compared byte for byte: a prefix, an extension or a different
/// case is another owner.
#[test]
fn owners_are_compared_byte_for_byte() {
    let connection = migrated();
    let alice = Provider::with_owner(&connection, b"alice".to_vec());
    write_all(&alice, b"alice");
    for other in [&b"alic"[..], b"alice\0", b"Alice", b"\0"] {
        assert_eq!(
            read_all(&Provider::with_owner(&connection, other.to_vec())),
            nothing(),
            "owner {other:?}"
        );
        delete_all(&Provider::with_owner(&connection, other.to_vec()));
    }
    assert_eq!(read_all(&alice), expected(b"alice"));
}

/// Every table the migrations create has `owner` as the first column of its
/// primary key (`openmls_own_leaf_nodes`, keyed by a row id, has it first in
/// its index instead), defaulting to the empty owner.
#[test]
fn every_table_has_the_owner_column() {
    let connection = migrated();
    let tables = tables(&connection);
    assert_eq!(tables.len(), 13, "{tables:?}");
    for table in tables {
        let mut stmt = connection
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        let columns = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let owner = columns
            .iter()
            .find(|(name, ..)| name == "owner")
            .unwrap_or_else(|| panic!("{table} has no owner column"));
        assert!(owner.1, "{table}.owner is nullable");
        assert_eq!(owner.2.as_deref(), Some("x''"), "{table}.owner default");
        if table == "openmls_own_leaf_nodes" {
            let first: String = connection
                .query_row(
                    "SELECT name FROM pragma_index_info('openmls_own_leaf_nodes_owner_group_id')
                     WHERE seqno = 0",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(first, "owner");
        } else {
            assert_eq!(owner.3, 1, "{table}: owner is not first in the key");
        }
    }
}

fn tables(connection: &Connection) -> Vec<String> {
    let mut stmt = connection
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table'
                AND name NOT LIKE 'sqlite_%'
                AND name != 'openmls_sqlite_storage_migrations'
             ORDER BY name",
        )
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
