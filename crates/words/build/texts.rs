// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looks up what a table of commands names in `interfaces/`: the items that say
//! what its columns are, the methods that its commands call, and the errors that
//! those can end with. It is a part of the build script, and of a test.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use idl::{
    Limits,
    ast::{self, AttrArg, MemberKind},
    doc::{Block, Doc, Inline},
};
use idl_rt::names::InterfaceRef;

use crate::table::{Means, Table};

/// The system errors, which every call can end with.
const SYSTEM: &str = "aspis.rpc/1";

/// One major of an interface.
pub struct Interface {
    id: [u8; 32],
    major: u16,
    /// The first paragraph of each item's comment, by its path. Empty if it has
    /// none.
    items: BTreeMap<String, String>,
    codes: BTreeMap<String, u16>,
    /// The errors that each method declares.
    methods: BTreeMap<String, Vec<String>>,
}

/// The interfaces that were read so far.
pub struct Interfaces {
    root: PathBuf,
    read: BTreeMap<String, Interface>,
    /// Every file that was looked at, also one that isn't there.
    pub files: BTreeSet<PathBuf>,
}

/// An error, and what it means to a person.
#[derive(Debug, PartialEq, Eq)]
pub struct Error {
    pub id: [u8; 32],
    pub major: u16,
    pub code: u16,
    /// Such as `aspis.directory/1`.
    pub interface: String,
    pub name: String,
    pub says: String,
}

/// All that the help needs, in an order that doesn't change.
#[derive(Debug, PartialEq, Eq)]
pub struct Texts {
    /// An item, and what it is.
    pub items: BTreeMap<String, String>,
    /// By their key: the interface's ID, its major and the code.
    pub errors: Vec<Error>,
    /// The places in `errors` of each method that the table calls.
    pub calls: BTreeMap<String, Vec<usize>>,
}

/// The first paragraph of a comment as plain text.
pub fn paragraph(doc: &Doc) -> String {
    let Some(Block::Paragraph(parts)) = doc.blocks.first() else {
        return String::new();
    };
    let mut text = String::new();
    for part in parts {
        match part {
            Inline::Text(part) | Inline::Code(part) | Inline::Link { text: part, .. } => {
                text.push_str(part);
            }
            Inline::XRef(name) => write!(text, "{name}").expect("a string"),
        }
    }
    text.trim().to_string()
}

impl Interfaces {
    pub fn new(root: &Path) -> Self {
        Interfaces {
            root: root.to_path_buf(),
            read: BTreeMap::new(),
            files: BTreeSet::new(),
        }
    }

    /// `name` is such as `aspis.directory/1`.
    pub fn get(&mut self, name: &str) -> Result<&Interface, String> {
        if !self.read.contains_key(name) {
            let interface = self.read(name)?;
            self.read.insert(name.to_string(), interface);
        }
        Ok(&self.read[name])
    }

    fn read(&mut self, name: &str) -> Result<Interface, String> {
        let (path, major) = name
            .split_once('/')
            .ok_or_else(|| format!("{name} is no interface with its major"))?;
        let root = &self.root;
        let files = &mut self.files;
        let mut file = |name: &str, major: &str| {
            let place = format!("{}/v{major}.idl", name.replace('.', "/"));
            let place = root.join(place);
            files.insert(place.clone());
            fs::read(place)
        };
        let source = file(path, major).map_err(|no| format!("{name}: {no}"))?;
        let mut resolve = |r: &InterfaceRef<'_>| file(r.name, &r.major.to_string()).ok();
        let checked = idl::check(&source, &mut resolve, &Limits::default())
            .map_err(|no| format!("{name}: {no:?}"))?;

        let unit = checked.unit();
        let id = ast::attr(&unit.file.interface.attrs, "object_id");
        let id = match id.and_then(|id| id.args.as_deref()) {
            Some([AttrArg::Id(id, _)]) => idl::ids::octets(id),
            _ => None,
        };
        let mut interface = Interface {
            id: id.ok_or_else(|| format!("{name} has no ID"))?,
            major: unit.major(),
            items: BTreeMap::new(),
            codes: BTreeMap::new(),
            methods: BTreeMap::new(),
        };
        for item in idl::doc::model(&checked).items {
            let text = paragraph(&item.doc);
            interface.items.insert(item.path.join("."), text);
        }
        for member in unit.members() {
            match &member.kind {
                MemberKind::Error {
                    name: error, code, ..
                } => {
                    let code = code.value.and_then(|code| u16::try_from(code).ok());
                    let code = code.ok_or_else(|| format!("{name}.{} has no code", error.name))?;
                    interface.codes.insert(error.name.clone(), code);
                }
                MemberKind::Method(method) => {
                    let errors = method.errors.iter().map(|error| error.name.clone());
                    interface
                        .methods
                        .insert(method.name.name.clone(), errors.collect());
                }
                _ => {}
            }
        }
        Ok(interface)
    }

    /// The first paragraph of an item's comment, such as that of
    /// `aspis.collection/1.member_kind`.
    fn item(&mut self, name: &str) -> Result<String, String> {
        let (interface, item) = split(name)?;
        let items = &self.get(interface)?.items;
        let text = items
            .get(item)
            .ok_or_else(|| format!("{name} leads nowhere"))?;
        if text.is_empty() {
            return Err(format!("{name} has no comment"));
        }
        Ok(text.clone())
    }
}

/// `aspis.collection/1.member_kind` as its interface and the item.
fn split(name: &str) -> Result<(&str, &str), String> {
    let slash = name.find('/');
    let dot = slash.and_then(|at| name[at..].find('.').map(|dot| at + dot));
    let dot = dot.ok_or_else(|| format!("{name} is no item of an interface"))?;
    Ok((&name[..dot], &name[dot + 1..]))
}

/// Everything that `table` names. An interface that isn't in the tree yet is
/// left out, as its row says.
pub fn texts(table: &Table, interfaces: &mut Interfaces) -> Result<Texts, String> {
    let mut texts = Texts {
        items: BTreeMap::new(),
        errors: Vec::new(),
        calls: BTreeMap::new(),
    };

    let mut says = BTreeMap::new();
    for (name, own) in table.says {
        let (interface, error) = split(name)?;
        if !interfaces.get(interface)?.codes.contains_key(error) {
            return Err(format!("{name} is no error"));
        }
        if says.insert(*name, *own).is_some() {
            return Err(format!("{name} has two sentences"));
        }
    }

    for command in table.commands {
        for column in command.prints.iter().flat_map(|rows| rows.columns) {
            if let Means::Item(name) = column.means {
                texts.items.insert(name.to_string(), interfaces.item(name)?);
            }
        }
    }

    // The errors that anybody can meet, each once, in the order of their keys.
    let mut wanted: BTreeSet<(String, String)> = BTreeSet::new();
    let mut calls = Vec::new();
    for command in table.commands {
        for call in command.calls.iter().filter(|call| call.is_there) {
            let interface = interfaces.get(call.interface)?;
            for method in call.methods {
                let errors = interface
                    .methods
                    .get(*method)
                    .ok_or_else(|| format!("{} has no method {method}", call.interface))?;
                let whole = |error: &String| (call.interface.to_string(), error.clone());
                wanted.extend(errors.iter().map(whole));
                calls.push((call.interface, *method, errors.clone()));
            }
        }
    }
    let system = interfaces.get(SYSTEM)?.codes.keys();
    wanted.extend(system.map(|error| (SYSTEM.to_string(), error.clone())));
    for (name, error) in wanted {
        let whole = format!("{name}.{error}");
        let text = match says.get(whole.as_str()) {
            Some(own) => own.to_string(),
            None => interfaces.item(&whole)?,
        };
        let interface = interfaces.get(&name)?;
        texts.errors.push(Error {
            id: interface.id,
            major: interface.major,
            code: interface.codes[&error],
            interface: name,
            name: error,
            says: text,
        });
    }
    texts
        .errors
        .sort_by_key(|error| (error.id, error.major, error.code));
    for (interface, method, errors) in calls {
        let place = |error: &String| {
            let mut all = texts.errors.iter();
            all.position(|one| one.interface == interface && one.name == *error)
        };
        let places = errors.iter().filter_map(place).collect();
        texts.calls.insert(format!("{interface}.{method}"), places);
    }
    Ok(texts)
}

/// The texts as constants, for `src/help.rs`.
pub fn rust(texts: &Texts) -> String {
    let mut to = String::new();
    to.push_str("/// An item of an interface, and what it is.\n");
    to.push_str("pub static ITEMS: &[(&str, &str)] = &[\n");
    for (name, text) in &texts.items {
        writeln!(to, "    ({name:?}, {text:?}),").expect("a string");
    }
    to.push_str("];\n/// The errors that a command can end with, by their keys.\n");
    to.push_str("pub static ERRORS: &[Error] = &[\n");
    for error in &texts.errors {
        let Error {
            id,
            major,
            code,
            interface,
            name,
            says,
        } = error;
        writeln!(
            to,
            "    Error {{ interface: {interface:?}, name: {name:?}, says: {says:?}, \
             key: ErrorKey {{ interface: {id:?}, major: {major}, code: {code} }} }},"
        )
        .expect("a string");
    }
    to.push_str("];\n/// The places in `ERRORS` of what each method can end with.\n");
    to.push_str("pub static CALLS: &[(&str, &[u16])] = &[\n");
    for (name, places) in &texts.calls {
        writeln!(to, "    ({name:?}, &{places:?}),").expect("a string");
    }
    to.push_str("];\n");
    to
}
