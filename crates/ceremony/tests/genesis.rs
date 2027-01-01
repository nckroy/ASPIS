// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first change of the authorization tree: what is in it, that the
//! tree's own rules take it, and that it fits what the authorization service
//! takes. Every key is a committed TEST key.

mod common;

use std::{collections::BTreeMap, path::Path as FilePath};

use aspis_ceremony::genesis::{
    Error, FRAGMENTS, FileKind, Genesis, MAX_CERTIFICATE, MAX_CHANGES, MAX_CRL, MAX_FILE_OCTETS,
    MAX_FILES, MAX_RECORDS, POLICIES, Policy, build, profile,
};
use aspis_crypto::hash::sha3_256;
use aspis_object_id::{ObjectId, well_known};
use aspis_tree::{
    Addr, Builder, Change, Found, Hash, Item, Key, Link, Node, Nodes, Path, ReadNodes, RecordRef,
    Was, apply, get, hash,
    key::TokenSlot,
    record::{self, Entry, PrincipalKind, PrincipalState},
};
use aspis_x509::{Certificate, Crl, Request};
use common::{
    ids, longest_name,
    realm::{ADMINISTRATOR, Made},
};

const REALM: &str = "realm.test";

/// The text of a policy that ships, in the test realm.
fn text(name: &str) -> String {
    Policy::named(name).unwrap().text(&ids()).unwrap()
}

/// The changes of a genesis with their records.
fn entries(genesis: &Genesis) -> Vec<(Path, &[u8])> {
    let mut rest = &genesis.records[..];
    let out = genesis
        .changes
        .iter()
        .map(|put| {
            let (record, after) = rest.split_at(put.length as usize);
            rest = after;
            (put.path, record)
        })
        .collect();
    assert!(rest.is_empty(), "the lengths use up the records");
    out
}

fn files(genesis: &Genesis) -> Vec<(FileKind, &[u8])> {
    let mut rest = &genesis.octets[..];
    let out = genesis
        .files
        .iter()
        .map(|file| {
            let (octets, after) = rest.split_at(file.length as usize);
            rest = after;
            (file.kind, octets)
        })
        .collect();
    assert!(rest.is_empty(), "the lengths use up the octets");
    out
}

/// Nodes in memory. The tree has some 45 records, so its nodes are few.
#[derive(Default)]
struct Store(Vec<Node>);

impl ReadNodes for Store {
    type Error = ();

    fn read(&mut self, at: Addr) -> Result<Node, ()> {
        self.0.get(at.0 as usize).copied().ok_or(())
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, ()> {
        assert!(self.0.len() < 1_000, "the library adds without end");
        self.0.push(*node);
        Ok(Addr(self.0.len() as u64 - 1))
    }

    fn free(&mut self, _: Addr) -> Result<(), ()> {
        Ok(())
    }

    fn detach(&mut self, _: Link) -> Result<(), ()> {
        panic!("nothing is revoked")
    }
}

fn reference(at: usize, record: &[u8]) -> RecordRef {
    RecordRef {
        hash: hash::record(record),
        len: record.len() as u32,
        at: Addr(at as u64),
    }
}

/// The tree's top by [`Builder`], which takes the records in order.
fn built(entries: &[(Path, &[u8])]) -> Hash {
    let (mut store, mut builder) = (Store::default(), Builder::new());
    for (at, (path, record)) in entries.iter().enumerate() {
        let item = Item::Leaf {
            path: *path,
            record: reference(at, record),
        };
        builder.push(&mut store, &item).unwrap();
    }
    builder.finish(&mut store).unwrap().unwrap().hash
}

/// The tree's top by [`apply`], which takes them as a set of changes.
fn applied(entries: &[(Path, &[u8])]) -> (Store, Link) {
    let changes: Vec<_> = entries
        .iter()
        .enumerate()
        .map(|(at, (path, record))| Change::Put {
            path: *path,
            record: reference(at, record),
            was: Was::Absent,
        })
        .collect();
    let mut store = Store::default();
    let top = apply(&mut store, None, 1, &changes).unwrap().unwrap();
    (store, top)
}

#[test]
fn a_whole_genesis_with_real_keys() {
    let made = Made::new(REALM);
    let genesis = build(&made.material()).unwrap();
    let entries = entries(&genesis);
    // 27 of its own, and one for each of the 53 schema fragments.
    assert_eq!(entries.len(), 80);
    assert!(entries.windows(2).all(|pair| pair[0].0 < pair[1].0));
    for (path, record) in &entries {
        // Nobody has set anything yet, so the start values hold.
        let found = record::check(path, record).unwrap();
        assert!(!matches!(
            found,
            Entry::RealmSettings(_) | Entry::NodeSettings(_)
        ));
    }
    let (mut store, top) = applied(&entries);
    assert_eq!(built(&entries), top.hash);
    for (at, (path, record)) in entries.iter().enumerate() {
        let found = get(&mut store, Some(top), path).unwrap();
        assert_eq!(found, Found::Present(reference(at, record)));
    }
    // The same material gives the same octets.
    assert_eq!(build(&made.material()).unwrap(), genesis);
}

#[test]
fn the_records_are_the_plans() {
    let made = Made::new(REALM);
    let genesis = build(&made.material()).unwrap();
    let ids = ids();
    let records: BTreeMap<_, _> = entries(&genesis).into_iter().collect();
    let entry = |key: Key| record::decode(records[&key.path()]).unwrap();

    let Entry::Realm(realm) = entry(Key::Realm) else {
        panic!("the realm's own record");
    };
    assert_eq!((realm.realm, &*realm.domain), (ids.realm.octets(), REALM));
    assert_eq!(realm.founding_node, Some(ids.node.octets()));
    assert_eq!(
        realm.emergency_key.as_deref(),
        Some(&made.emergency_key[..])
    );

    let principal = |id| match entry(Key::Principal(id)) {
        Entry::Principal(principal) => principal,
        other => panic!("{other:?}"),
    };
    let groups = |id| principal(id).groups.iter().collect::<Vec<_>>();
    for (id, kind) in [
        (ids.node, PrincipalKind::NODE),
        (ids.administrator, PrincipalKind::PERSON),
        (ids.service, PrincipalKind::SERVICE),
        (ids.registry, PrincipalKind::SERVICE),
        (ids.dm, PrincipalKind::SERVICE),
    ] {
        let found = principal(id);
        assert_eq!((found.kind, found.state), (kind, PrincipalState::ACTIVE));
    }
    assert_eq!(groups(ids.administrator), [ids.administrators.octets()]);
    // Only the person has a name, which they type to log in.
    let name = |id| principal(id).name.map(|n| n.to_string());
    assert_eq!(name(ids.administrator).as_deref(), Some(ADMINISTRATOR));
    for id in [ids.node, ids.service, ids.registry, ids.dm] {
        assert!(name(id).is_none() && groups(id).is_empty());
    }
    let node = principal(ids.node);
    assert_eq!(
        **node.genesis_key.as_ref().unwrap(),
        made.genesis_key.to_bytes()
    );
    let proof: Vec<_> = node.genesis_proof.as_ref().unwrap().iter().collect();
    assert_eq!(proof, sha3_256(made.node.as_der()));
    let Entry::Group(group) = entry(Key::Principal(ids.administrators)) else {
        panic!("the group");
    };
    assert_eq!(&*group.name, "administrators");

    let policy = |name| match entry(Key::policy(name)) {
        Entry::Policy(policy) => policy.text.to_string(),
        other => panic!("{other:?}"),
    };
    for shipped in POLICIES {
        assert_eq!(policy(shipped.name), text(shipped.name));
    }
    let policies = records.values().filter(|record| {
        let entry = record::decode(record).unwrap();
        matches!(entry, Entry::Policy(_))
    });
    assert_eq!(policies.count(), POLICIES.len());

    // The realm's first key for tokens, whole: whoever checks a token takes it
    // from here (ADR 0099, rule 22).
    let Entry::TokenKey(token) = entry(Key::TokenKey(TokenSlot::FIRST)) else {
        panic!("the key for tokens");
    };
    assert_eq!((token.slot, &token.key[..]), (1, &made.token_key[..]));

    for (issuer, principal, certificate, number) in [
        (ids.realm, ids.rpc_ca, &made.rpc_ca, profile::RPC_CA),
        (ids.realm, ids.https_ca, &made.https_ca, profile::HTTPS_CA),
        (ids.realm, ids.realm, &made.tree, profile::TREE),
        (ids.node, ids.node, &made.node, profile::FOUNDING_NODE),
    ] {
        let of = records.values().find_map(|r| match record::decode(r) {
            Ok(Entry::Certificate(found)) if found.profile == number => Some(found),
            _ => None,
        });
        let found = of.unwrap();
        assert_eq!(found.issuer, issuer.octets());
        assert_eq!(found.principal, principal.octets());
        let signed: Vec<_> = found.signed_part.iter().collect();
        assert_eq!(signed, certificate.tbs_hash());
        let public: Vec<_> = found.key.iter().collect();
        assert_eq!(public, sha3_256(certificate.public_key_octets()));
        let serial: Vec<_> = found.serial.iter().collect();
        assert_eq!(serial, certificate.serial().as_octets());
        let validity = certificate.validity();
        for (found, want) in [
            (&found.not_before, validity.not_before()),
            (&found.not_after, validity.not_after()),
        ] {
            assert_eq!((found.seconds, found.nanos), (want.seconds(), 0));
        }
        assert!(found.not_before.seconds < found.not_after.seconds);
        let key = Key::IssuerHead(aspis_tree::key::IssuerPart::of(&issuer));
        assert!(matches!(entry(key), Entry::Issuer(_)));
    }
}

/// Every record of a schema fragment, whole: a decision point validates
/// policies against these texts, and against nothing else.
#[test]
fn the_schema_records_are_the_fragments() {
    let made = Made::new(REALM);
    let genesis = build(&made.material()).unwrap();
    let mut found = BTreeMap::new();
    for (path, record) in entries(&genesis) {
        if let Entry::Schema(schema) = record::decode(record).unwrap() {
            let id = ObjectId::from_octets(schema.interface);
            assert_eq!(path, Key::schema(&id, schema.major).path());
            let text = schema.text.to_string();
            let old = found.insert((id.octets(), schema.major), (schema.minor, text));
            assert!(old.is_none());
        }
    }
    let want: BTreeMap<_, _> = FRAGMENTS
        .iter()
        .map(|f| {
            let number = well_known::number_of(f.interface).unwrap();
            let id = well_known::reserved(number).unwrap();
            assert!(f.text.contains("namespace"), "{}", f.interface);
            ((id.octets(), f.major), (f.minor, f.text.to_string()))
        })
        .collect();
    assert_eq!(want.len(), FRAGMENTS.len());
    assert_eq!(found, want);
}

/// The records but the schema fragments', octet for octet. **These values
/// were computed apart from the library,** by `tests/data/genesis-golden.py`,
/// which says how to run it.
///
/// The fragments' records are left out, since each new interface adds one,
/// and the test above compares them with their files. Whatever else changes
/// here changes what a realm is founded with. So compute the values anew, and
/// don't take them from the failure.
#[test]
fn the_other_records_are_what_another_program_computes() {
    let made = Made::new(REALM);
    let genesis = build(&made.material()).unwrap();
    let own: Vec<_> = entries(&genesis)
        .into_iter()
        .filter(|(_, r)| !matches!(record::decode(r), Ok(Entry::Schema(_))))
        .collect();
    let octets = own.iter().map(|(_, record)| *record).collect::<Vec<_>>();
    let octets = octets.concat();
    assert_eq!((own.len(), octets.len()), (27, 15_382));
    let records = "1332e12d7749a9c12843b36c664f32b9cb70ddaf515e90e4f792f22e118f2449";
    assert_eq!(hex(&sha3_256(&octets)), records);
    let top = "f89a3e4250f1af86ee9d1aaa3293c3e3b0bf2b1fcd3f2ea9453e7c61047c115c";
    assert_eq!(built(&own).to_string(), top);
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

/// What `tests/data/genesis-golden.py` reads. All of it is public.
#[test]
#[ignore = "writes the file that MATERIAL names"]
fn write_the_material() {
    let (made, ids) = (Made::new(REALM), ids());
    let of = |id: ObjectId| id.octets().to_vec();
    let material = [
        ("realm", of(ids.realm)),
        ("node", of(ids.node)),
        ("administrator", of(ids.administrator)),
        ("administrators", of(ids.administrators)),
        (
            "administrators.text",
            ids.administrators.to_string().into_bytes(),
        ),
        ("service", of(ids.service)),
        ("registry", of(ids.registry)),
        ("dm", of(ids.dm)),
        (
            "root_directory.text",
            root_directory(&ids).to_string().into_bytes(),
        ),
        ("token_key", made.token_key.to_vec()),
        ("emergency_key", made.emergency_key.clone()),
        ("rpc_ca", of(ids.rpc_ca)),
        ("https_ca", of(ids.https_ca)),
        ("genesis_key", made.genesis_key.to_bytes().to_vec()),
        ("rpc_ca.cer", made.rpc_ca.as_der().to_vec()),
        ("https_ca.cer", made.https_ca.as_der().to_vec()),
        ("tree.cer", made.tree.as_der().to_vec()),
        ("node.cer", made.node.as_der().to_vec()),
    ];
    let lines = material.map(|(name, octets)| format!("{name} {}\n", hex(&octets)));
    let file = std::env::var_os("MATERIAL").expect("MATERIAL names a file");
    std::fs::write(file, lines.concat()).unwrap();
}

#[test]
fn the_files_are_the_certificates_requests_and_list() {
    let made = Made::new(REALM);
    let genesis = build(&made.material()).unwrap();
    let want = [
        (FileKind::ROOT_CERTIFICATE, made.root.as_der()),
        (FileKind::TREE_CERTIFICATE, made.tree.as_der()),
        (FileKind::RPC_CA_CERTIFICATE, made.rpc_ca.as_der()),
        (FileKind::HTTPS_CA_CERTIFICATE, made.https_ca.as_der()),
        (FileKind::NODE_CERTIFICATE, made.node.as_der()),
        (FileKind::CRL, made.crl.as_der()),
        (FileKind::RPC_CA_REQUEST, made.rpc_request.as_der()),
        (FileKind::HTTPS_CA_REQUEST, made.https_request.as_der()),
    ];
    let files = files(&genesis);
    assert_eq!(files, want);
    // The numbers of the authorization service's own list.
    let numbers: Vec<_> = files.iter().map(|(kind, _)| kind.0).collect();
    assert_eq!(numbers, [1, 2, 3, 4, 5, 6, 7, 8]);
    for (kind, octets) in files {
        match kind {
            FileKind::CRL => drop(Crl::decode(octets).unwrap()),
            FileKind::RPC_CA_REQUEST | FileKind::HTTPS_CA_REQUEST => {
                drop(Request::decode(octets).unwrap())
            }
            _ => drop(Certificate::decode(octets).unwrap()),
        }
    }
}

/// Prints how large a genesis is, and holds it to what the authorization
/// service takes in one call.
fn measure(domain: &str) -> Genesis {
    let genesis = build(&Made::new(domain).material()).unwrap();
    println!("a realm's name of {} octets:", domain.len());
    println!(
        "  {} changes, {} octets of records",
        genesis.changes.len(),
        genesis.records.len()
    );
    println!(
        "  {} files, {} octets",
        genesis.files.len(),
        genesis.octets.len()
    );
    for file in &genesis.files {
        println!("    {:?}: {}", file.kind, file.length);
        let most = match file.kind {
            FileKind::CRL => MAX_CRL,
            _ => MAX_CERTIFICATE,
        };
        assert!(file.length as usize <= most);
    }
    // Each new interface adds a schema fragment, and so a change. Long before
    // the service refuses a founding, somebody must decide what to leave out.
    const MOST: usize = 90;
    assert!(genesis.changes.len() <= MOST && MOST < MAX_CHANGES);
    assert!(genesis.records.len() <= MAX_RECORDS);
    assert!(genesis.files.len() <= MAX_FILES);
    assert!(genesis.octets.len() <= MAX_FILE_OCTETS);
    let entries = entries(&genesis);
    assert_eq!(built(&entries), applied(&entries).1.hash);
    genesis
}

#[test]
fn the_longest_name_fits() {
    // The authorization service's limits (C30a).
    assert_eq!((MAX_CHANGES, MAX_RECORDS), (96, 65_536));
    assert_eq!((MAX_FILES, MAX_FILE_OCTETS), (8, 98_304));
    assert_eq!((MAX_CERTIFICATE, MAX_CRL), (10_240, 65_536));
    let short = measure(REALM);
    let long = measure(&longest_name());
    assert_eq!(short.changes.len(), long.changes.len());
    assert!(short.octets.len() < long.octets.len());
}

#[test]
fn what_the_tree_refuses_is_refused_here() {
    let made = Made::new(REALM);
    // A node whose key isn't the one that its ID is made from.
    let other = common::key("spare").public();
    let material = aspis_ceremony::genesis::Material {
        genesis_key: &other,
        ..made.material()
    };
    let error = Err(Error::Record(record::RecordError::GenesisKey));
    assert_eq!(build(&material), error);
    // A name that nobody could type to log in.
    for administrator_name in ["", "Test Administrator", "-a"] {
        let material = aspis_ceremony::genesis::Material {
            administrator_name,
            ..made.material()
        };
        let error = Err(Error::Record(record::RecordError::NodeName));
        assert_eq!(build(&material), error, "{administrator_name:?}");
    }
    // One certificate in two places.
    let material = aspis_ceremony::genesis::Material {
        https_ca: &made.rpc_ca,
        ..made.material()
    };
    assert_eq!(build(&material), Err(Error::Twice));
    // An emergency key that is too short to be one.
    let material = aspis_ceremony::genesis::Material {
        emergency_key: &made.emergency_key[1..],
        ..made.material()
    };
    let error = Err(Error::Record(record::RecordError::EmergencyKey));
    assert_eq!(build(&material), error);
}

// ---- The policies and the schema fragments -------------------------------

/// The text without comments and with single spaces.
fn plain(text: &str) -> String {
    let lines = text.lines().filter(|line| !line.starts_with("//"));
    let text: Vec<_> = lines.flat_map(str::split_whitespace).collect();
    text.join(" ")
}

fn root() -> &'static FilePath {
    FilePath::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

#[test]
fn the_ceiling_is_adr_0085s() {
    let folder = root().join("docs/decisions");
    let record = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            let name = path.file_name().unwrap().to_str().unwrap();
            name.starts_with("0085-") && !name.contains(' ')
        });
    let record = plain(&std::fs::read_to_string(record.unwrap()).unwrap());
    assert!(
        record.contains(&plain(&text("token-ceiling"))),
        "rule 9's text"
    );
}

/// The policies, word for word. The realm's first signed root grants what six
/// of them say to every administrator, so a change of one must be made here
/// too, by hand.
#[test]
fn the_policies_grant_this_and_nothing_else() {
    let id = ids().administrators;
    let ask = format!(
        "permit ( principal in aspis::group::\"{id}\", \
         action in [aspis::Action::\"aspis.catalog/1/discover\", \
         aspis::Action::\"aspis.pdp/1/@decide\", \
         aspis::Action::\"aspis.pdp/1/@search\"], resource is aspis::pdp );"
    );
    assert_eq!(plain(&text("administrators-ask")), ask);
    let change = format!(
        "permit ( principal in aspis::group::\"{id}\", \
         action in [aspis::Action::\"aspis.catalog/1/discover\", \
         aspis::Action::\"aspis.policy/1/@administer\"], resource is aspis::policy );"
    );
    assert_eq!(plain(&text("administrators-change")), change);
    let external = "forbid (principal, action, resource) when { principal.kind == \"external\" };";
    assert_eq!(plain(&text("external-principals")), external);
    // Without a token nobody gets past it but a node, for these two actions.
    let two = "action in [aspis::Action::\"aspis.ca/1/@enroll\", \
               aspis::Action::\"aspis.ca/1/@renew\"]";
    let ceiling = format!(
        "forbid (principal, action, resource) unless {{ (context has token && \
         context.token.scopes.containsAny(context.action_scopes)) || (!(context has token) && \
         principal.kind == \"node\" && {two}) }};"
    );
    assert_eq!(plain(&text("token-ceiling")), ceiling);
    let certify = format!(
        "permit ( principal, {two}, resource is aspis::ca ) \
         when {{ principal.kind == \"node\" }};"
    );
    assert_eq!(plain(&text("nodes-certify")), certify);
    let on_a_node = |groups: &[&str]| -> String {
        let one = |g: &&str| format!(", aspis::Action::\"aspis.node/1/@{g}\"");
        let groups: String = groups.iter().map(one).collect();
        format!(
            "action in [aspis::Action::\"aspis.catalog/1/discover\"{groups}], \
             resource is aspis::node )"
        )
    };
    let all = [
        "time",
        "set_time",
        "network",
        "servers",
        "logs",
        "shutdown",
        "fonts",
        "set_fonts",
    ];
    let operate = format!(
        "permit ( principal in aspis::group::\"{id}\", {};",
        on_a_node(&all)
    );
    assert_eq!(plain(&text("administrators-operate")), operate);
    let look = format!(
        "permit ( principal, {} when {{ principal.kind == \"person\" }};",
        on_a_node(&["time", "network", "servers", "fonts"])
    );
    assert_eq!(plain(&text("people-look")), look);
    // Mounting isn't among what they may do with directories.
    let root = root_directory(&ids());
    let directories = format!(
        "permit ( principal in aspis::group::\"{id}\", \
         action in [aspis::Action::\"aspis.catalog/1/discover\", \
         aspis::Action::\"aspis.directory/1/@lookup\", \
         aspis::Action::\"aspis.directory/1/@list\", \
         aspis::Action::\"aspis.directory/1/@change\", \
         aspis::Action::\"aspis.collection/1/@read\", \
         aspis::Action::\"aspis.base/1/@describe\"], \
         resource in aspis::directory::\"{root}\" );"
    );
    assert_eq!(plain(&text("administrators-directories")), directories);
    let people = format!(
        "permit ( principal in aspis::group::\"{id}\", \
         action in [aspis::Action::\"aspis.catalog/1/discover\", \
         aspis::Action::\"aspis.people/1/@see\"], resource is aspis::people );"
    );
    assert_eq!(plain(&text("administrators-people")), people);
    let me = "permit ( principal, action in [aspis::Action::\"aspis.catalog/1/discover\", \
              aspis::Action::\"aspis.people/1/@me\"], resource is aspis::people ) when { principal.kind == \"person\" };";
    assert_eq!(plain(&text("people-me")), me);
    // A realm's settings and a node's, and nothing else of a node: `resource is`
    // takes one type, so both are in the condition. The one before it is what
    // the policy service asks of every policy that could touch it.
    let way =
        format!("unless {{ principal in aspis::group::\"{id}\" && resource is aspis::policy }}");
    let on_settings = |groups: [&str; 2]| {
        let [one, other] = groups.map(|g| format!("aspis::Action::\"aspis.settings/1/@{g}\""));
        format!(
            "action in [aspis::Action::\"aspis.catalog/1/discover\", {one}, {other}], resource )"
        )
    };
    let either = "resource is aspis::settings || resource is aspis::node";
    let settings = format!(
        "permit ( principal in aspis::group::\"{id}\", {} {way} when {{ {either} }};",
        on_settings(["read", "change"])
    );
    assert_eq!(plain(&text("administrators-settings")), settings);
    let own = format!(
        "permit ( principal, {} {way} when {{ principal.kind == \"person\" && ({either}) }};",
        on_settings(["read", "own"])
    );
    assert_eq!(plain(&text("people-settings")), own);
    assert_eq!(POLICIES.len(), 12);
}

/// The founding node's root directory.
fn root_directory(ids: &aspis_ceremony::ids::Ids) -> ObjectId {
    well_known::root_directory(ids.node.authority()).unwrap()
}

#[test]
fn only_an_object_id_is_put_into_a_policy() {
    let id = ids().administrators;
    let group = format!("aspis::group::\"{id}\"");
    let root = format!("aspis::directory::\"{}\"", root_directory(&ids()));
    for (name, groups, directories) in [
        ("token-ceiling", 0, 0),
        ("external-principals", 0, 0),
        ("administrators-ask", 1, 0),
        ("administrators-change", 1, 0),
        ("nodes-certify", 0, 0),
        ("administrators-operate", 1, 0),
        ("people-look", 0, 0),
        ("administrators-directories", 1, 1),
        ("administrators-people", 1, 0),
        ("people-me", 0, 0),
        ("administrators-settings", 2, 0),
        ("people-settings", 1, 0),
    ] {
        let text = text(name);
        assert!(!text.contains("{{"), "{name}");
        assert_eq!(text.matches("aspis::group::").count(), groups, "{name}");
        assert_eq!(text.matches(&group).count(), groups, "{name}");
        assert_eq!(text.matches("aspis::directory::").count(), directories);
        assert_eq!(text.matches(&root).count(), directories, "{name}");
    }
    // A placeholder that nobody fills in is no policy.
    let odd = Policy {
        name: "odd",
        file: "permit (principal == aspis::person::\"{{nobody}}\", action, resource);",
    };
    assert_eq!(odd.text(&ids()), Err(Error::Placeholder));
    // Nothing in an ID's text can end the string that it is in.
    let is_safe = |c: char| c.is_ascii_alphanumeric() || "-:.".contains(c);
    assert!(id.to_string().chars().all(is_safe), "{id}");
}

/// Every `.cedarschema` under a folder, with its path from there. A name
/// with a space is a conflict copy that iCloud made.
fn schemas(folder: &FilePath, below: &str, out: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let below = format!("{below}/{name}");
        if name.contains(' ') {
            continue;
        } else if path.is_dir() {
            schemas(&path, &below, out);
        } else if name.ends_with(".cedarschema") {
            out.insert(below, std::fs::read_to_string(&path).unwrap());
        }
    }
}

#[test]
fn the_fragments_are_all_that_are_committed() {
    let mut committed = BTreeMap::new();
    schemas(&root().join("interfaces"), "", &mut committed);
    let ours: BTreeMap<_, _> = FRAGMENTS
        .iter()
        .map(|f| {
            let folder = f.interface.replace('.', "/");
            let path = format!("/{folder}/v{}.cedarschema", f.major);
            (path, f.text.to_string())
        })
        .collect();
    assert_eq!(ours.len(), FRAGMENTS.len());
    assert_eq!(ours, committed);
    let octets: usize = FRAGMENTS.iter().map(|f| f.text.len()).sum();
    println!("{} fragments, {octets} octets:", FRAGMENTS.len());
    for f in FRAGMENTS {
        println!(
            "  {}/{}.{}: {}",
            f.interface,
            f.major,
            f.minor,
            f.text.len()
        );
        // The newest minor is the one whose grammar is committed last.
        let newest = |minor| {
            let folder = f.interface.replace('.', "/");
            let name = format!("interfaces/{folder}/v{}.{minor}.abnf", f.major);
            root().join(name).exists()
        };
        assert!(newest(f.minor) && !newest(f.minor + 1), "{}", f.interface);
    }
}
