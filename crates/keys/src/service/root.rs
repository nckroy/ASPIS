// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The methods of `aspis.keys.root`: the realm's root key, for one session
//! (C35).
//!
//! **The root key is stored nowhere,** and what is here of it goes together:
//! the open key, its octets, the staging area, the encrypted file and the
//! recovery key are one [`Session`], and each way to end it drops that whole.
//! There are six: `end`; a client with no session left
//! ([`Keys::root_client_left`]); [`ROOT_LIFE`]; a resume of the machine
//! ([`Keys::resumed`]); a service that stops or fails; and [`Keys::clear`].
//! The last two are [`Keys::forget`]'s.
//!
//! **At most five keys are open at any time,** whatever a client asks for:
//! the four that rows hold, and either the root's or, inside `certify_node`,
//! the genesis key. More might not fit the process's heap, and running out of
//! it ends the node. So `certify_node` waits while a root key is there, and
//! what is compared with a root key that is there is compared as octets.
//!
//! **The emergency secret goes with the root key** (ADR 0098, rule 3): it is
//! made with it, is in the same file, and is erased with it. After `end` of a
//! saved key the emergency public key alone stays in memory, for
//! [`Keys::certify_node`]. No other way to end a session leaves it.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::{Zeroizing, aead, composite, xwing};

use super::{Keys, Phase, Trouble, WaitsFor};
use crate::{
    Scheme,
    emergency::{EmergencyDigest, EmergencyKey},
    root::{AboutRoot, FileError, RootFile, RootSecrets},
    scheme::Signature,
    secret::{EmergencySecret, Record, RecoveryKey},
    world::{SECOND, Time, World},
};

/// How long a root key may stay, from when it was made or opened.
pub const ROOT_LIFE: u64 = 3 * 60 * 60 * SECOND;
/// How many signatures a root key makes in one session, repeats included.
pub const ROOT_SIGNATURES: u32 = 16;
/// The staging area, in octets.
pub const STAGED: usize = 4096;
/// The longest piece that goes into it.
pub const ROOT_PIECE: usize = 768;

/// Who asks: a client's account, by a number that the program gives it and
/// that no other account has at the same time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Client(pub u64);

/// Why something wasn't done (`aspis.keys.root`'s errors).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RootError {
    /// Not yet.
    NotNow(WaitsFor),
    /// Not in this boot.
    Stopped,
    /// No key is ready.
    NoSpare,
    /// Another client has the session, or this one another root key.
    Busy,
    /// No root key is there.
    NoRoot,
    /// There is no encrypted file.
    NotSealed,
    /// The key came from a file, so it is saved.
    AlreadySaved,
    /// The piece doesn't fit where the staging area ends, or the staging area
    /// hasn't the length that was given.
    OutOfOrder {
        /// The octets that it has.
        filled: u16,
    },
    /// It isn't a file that this recovery key opens, or not this key's.
    BadFile,
    /// The key was made here, and no copy of it was checked.
    Unchecked,
    /// It has made [`ROOT_SIGNATURES`].
    UsedUp,
}

impl From<Trouble> for RootError {
    fn from(trouble: Trouble) -> Self {
        match trouble {
            Trouble::NotNow(waits_for) => Self::NotNow(waits_for),
            Trouble::Stopped => Self::Stopped,
            Trouble::Offline | Trouble::Unfinished => Self::NotNow(WaitsFor::Storage),
        }
    }
}

impl From<FileError> for RootError {
    fn from(_: FileError) -> Self {
        Self::BadFile
    }
}

/// What `make` and `open` return.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RootPublic<'a> {
    /// The root's public key.
    pub public_key: &'a [u8],
    /// The digest of the emergency public key that goes with it.
    pub emergency: &'a EmergencyDigest,
}

/// Everything of one client's session with a root key.
pub(super) struct Session<K> {
    client: Client,
    /// When it began, or its key was made or opened.
    since: Time,
    staging: Option<Staging>,
    key: Option<Box<RootKey<K>>>,
}

/// The pieces of a file, so far. The buffer never grows.
struct Staging {
    area: Record,
    filled: usize,
}

struct RootKey<K> {
    about: AboutRoot,
    open: Box<K>,
    /// The octets again, to compare a file with without opening it, and the
    /// emergency secret.
    secrets: RootSecrets,
    public: Vec<u8>,
    emergency: EmergencyKey,
    /// Whether it was made here, and isn't one from a file.
    made: bool,
    /// Whether a file of it is known to be kept outside.
    saved: bool,
    sealed: Option<Sealed>,
    signatures: u32,
}

/// What the last `seal` made.
struct Sealed {
    file: Record,
    recovery: RecoveryKey,
}

impl<K> RootKey<K> {
    /// Whether a file that this recovery key opens is this key's, with the
    /// same emergency secret. The file's halves are a pair then, since the
    /// key's are.
    fn is_in(&self, file: &RootFile, secrets: &RootSecrets) -> bool {
        *file.about() == self.about && file.public_key() == self.public && secrets.is(&self.secrets)
    }

    fn public(&self) -> RootPublic<'_> {
        RootPublic {
            public_key: &self.public,
            emergency: self.emergency.digest(),
        }
    }
}

impl<W: World, S: Scheme> Keys<W, S> {
    /// Whether a root key is there.
    pub(super) fn has_root_key(&self) -> bool {
        self.root.as_ref().is_some_and(|s| s.key.is_some())
    }

    /// Whose the root key's session is, if there is one. **Nothing tells the
    /// service that a client's sessions have ended,** so after each message
    /// the program looks whether this one still has any, and calls
    /// [`Self::root_client_left`] if not.
    pub fn root_client(&self) -> Option<Client> {
        self.root.as_ref().map(|s| s.client)
    }

    /// This client has no session of the interface any more.
    pub fn root_client_left(&mut self, client: Client) {
        if self.root_client() == Some(client) {
            self.root = None;
            self.tell();
        }
    }

    /// Ends a session that is too old.
    pub(super) fn expire_root(&mut self) {
        let now = self.world.now();
        if self
            .root
            .as_ref()
            .is_some_and(|s| now.since(s.since) >= ROOT_LIFE)
        {
            self.root = None;
        }
    }

    /// What comes before every method but `end`: the session's age, whether
    /// the service serves, whether the machine was resumed, and whose the
    /// session is.
    fn root_call(&mut self, client: Client) -> Result<(), RootError> {
        self.expire_root();
        self.serving()?;
        self.watch()?;
        match self.root_client() {
            Some(other) if other != client => Err(RootError::Busy),
            _ => Ok(()),
        }
    }

    /// Has the entropy service look whether this machine is a copy, before
    /// something of the root key is made, used or shown. Its octets aren't
    /// needed.
    fn look(&mut self) -> Result<(), Trouble> {
        self.fresh(&mut [0; 32], false, &[32])
    }

    fn root_key(&self) -> Result<&RootKey<S::Key>, RootError> {
        let session = self.root.as_ref();
        session
            .and_then(|s| s.key.as_deref())
            .ok_or(RootError::NoRoot)
    }

    fn root_key_mut(&mut self) -> Result<&mut RootKey<S::Key>, RootError> {
        let session = self.root.as_mut();
        session
            .and_then(|s| s.key.as_deref_mut())
            .ok_or(RootError::NoRoot)
    }

    /// `make`: the spare key becomes the realm's root key, and an emergency
    /// secret is drawn.
    pub fn make_root(
        &mut self,
        client: Client,
        about: AboutRoot,
    ) -> Result<RootPublic<'_>, RootError> {
        let made = self.try_make_root(client, about);
        self.tell();
        made?;
        Ok(self.root_key()?.public())
    }

    fn try_make_root(&mut self, client: Client, about: AboutRoot) -> Result<(), RootError> {
        self.root_call(client)?;
        if !about.is_sound() {
            return Err(RootError::BadFile);
        }
        if let Ok(key) = self.root_key() {
            return if key.made && key.about == about {
                Ok(())
            } else {
                Err(RootError::Busy)
            };
        }
        if self.spare.is_none() {
            return Err(RootError::NoSpare);
        }
        // The entropy service looks whether this machine is a copy before it
        // answers: a copy has the same spare. The secret outlasts every key
        // of a session, so its entropy is physical, as the recovery key's is.
        let mut secret = Zeroizing::new([0; xwing::SECRET_KEY_LEN]);
        self.fresh(&mut secret[..], true, &[xwing::SECRET_KEY_LEN])?;
        let no_secret = RootError::NotNow(WaitsFor::Entropy);
        let secret = EmergencySecret::new(&secret).ok_or(no_secret)?;
        let emergency = secret.public_key().ok_or(no_secret)?;
        let spare = self.spare.take().ok_or(RootError::NoSpare)?;
        // The next one is searched for.
        self.due = self.rest;
        let open = S::open(&spare.private, &spare.public[..]).ok_or(RootError::NoSpare)?;
        self.hold(
            client,
            RootKey {
                about,
                open,
                secrets: RootSecrets {
                    private_key: spare.private,
                    emergency: secret,
                },
                public: spare.public.to_vec(),
                emergency,
                made: true,
                saved: false,
                sealed: None,
                signatures: 0,
            },
        );
        Ok(())
    }

    /// Has this key from now on, beside what the client has staged.
    fn hold(&mut self, client: Client, key: RootKey<S::Key>) {
        let now = self.world.now();
        let staging = self.root.take().and_then(|s| s.staging);
        self.root = Some(Session {
            client,
            since: now,
            staging,
            key: Some(Box::new(key)),
        });
    }

    /// `fill`: a piece of a file, from 0 on, or the last piece again.
    pub fn fill_root(
        &mut self,
        client: Client,
        offset: u16,
        piece: &[u8],
    ) -> Result<(), RootError> {
        let filled = self.try_fill_root(client, offset.into(), piece);
        self.tell();
        filled
    }

    fn try_fill_root(
        &mut self,
        client: Client,
        offset: usize,
        piece: &[u8],
    ) -> Result<(), RootError> {
        self.root_call(client)?;
        let filled = self.staged().map_or(0, <[u8]>::len);
        let refused = Err(RootError::OutOfOrder {
            filled: u16::try_from(filled).unwrap_or(u16::MAX),
        });
        let end = offset.saturating_add(piece.len());
        if !(1..=ROOT_PIECE).contains(&piece.len()) || end > STAGED {
            return refused;
        }
        if offset == 0 {
            let now = self.world.now();
            let session = self.root.get_or_insert_with(|| Session {
                client,
                since: now,
                staging: None,
                key: None,
            });
            session.staging = Some(Staging {
                area: Record::zeros(STAGED),
                filled: 0,
            });
        } else if end == filled && self.staged().and_then(|s| s.get(offset..)) == Some(piece) {
            return Ok(());
        } else if offset != filled {
            return refused;
        }
        let staging = self.root.as_mut().and_then(|s| s.staging.as_mut());
        let Some(staging) = staging else {
            return refused;
        };
        let Some(to) = staging.area.octets_mut().get_mut(offset..end) else {
            return refused;
        };
        to.copy_from_slice(piece);
        staging.filled = end;
        Ok(())
    }

    /// What is staged.
    fn staged(&self) -> Option<&[u8]> {
        let staging = self.root.as_ref()?.staging.as_ref()?;
        staging.area.octets().get(..staging.filled)
    }

    /// The staged file, and the secrets in it.
    fn staged_key(
        &self,
        length: u16,
        recovery: &[u8; aead::KEY_LEN],
    ) -> Result<(RootFile, RootSecrets), RootError> {
        let staged = self.staged().unwrap_or(&[]);
        if staged.len() != usize::from(length) {
            return Err(RootError::OutOfOrder {
                filled: u16::try_from(staged.len()).unwrap_or(u16::MAX),
            });
        }
        let file = RootFile::read(staged)?;
        let recovery = RecoveryKey::new(recovery).ok_or(RootError::BadFile)?;
        let secrets = file.open(&recovery)?;
        Ok((file, secrets))
    }

    /// `open`: the root key that is saved in the staged file, with its
    /// emergency secret.
    pub fn open_root(
        &mut self,
        client: Client,
        length: u16,
        recovery: &[u8; aead::KEY_LEN],
    ) -> Result<RootPublic<'_>, RootError> {
        let opened = self.try_open_root(client, length, recovery);
        self.tell();
        opened?;
        Ok(self.root_key()?.public())
    }

    fn try_open_root(
        &mut self,
        client: Client,
        length: u16,
        recovery: &[u8; aead::KEY_LEN],
    ) -> Result<(), RootError> {
        self.root_call(client)?;
        let (file, secrets) = self.staged_key(length, recovery)?;
        if let Ok(key) = self.root_key() {
            return if key.is_in(&file, &secrets) {
                Ok(())
            } else {
                Err(RootError::Busy)
            };
        }
        self.look()?;
        let open = S::open(&secrets.private_key, file.public_key()).ok_or(RootError::BadFile)?;
        let emergency = secrets.emergency.public_key().ok_or(RootError::BadFile)?;
        self.hold(
            client,
            RootKey {
                about: *file.about(),
                open,
                secrets,
                public: file.public_key().to_vec(),
                emergency,
                made: false,
                saved: true,
                sealed: None,
                signatures: 0,
            },
        );
        Ok(())
    }

    /// `sign`, in the order of [`Self::sign`](Keys::sign), and with the empty
    /// context.
    pub fn sign_with_root(
        &mut self,
        client: Client,
        digest: &[u8; composite::PREHASH_LEN],
    ) -> Result<Box<Signature>, RootError> {
        let signature = self.try_sign_with_root(client, digest);
        self.tell();
        signature
    }

    fn try_sign_with_root(
        &mut self,
        client: Client,
        digest: &[u8; composite::PREHASH_LEN],
    ) -> Result<Box<Signature>, RootError> {
        self.root_call(client)?;
        if self.root_key()?.signatures >= ROOT_SIGNATURES {
            return Err(RootError::UsedUp);
        }
        let mut random = Zeroizing::new([0; composite::RANDOMNESS_LEN]);
        self.fresh(&mut random[..], false, &[32, 32, 48])?;
        let key = self.root_key_mut()?;
        let signature =
            S::sign(&key.open, digest, b"", &random).ok_or(RootError::NotNow(WaitsFor::Entropy))?;
        // It counts, whether it leaves or not.
        key.signatures = key.signatures.saturating_add(1);
        if self.watch()? {
            return Err(RootError::NotNow(WaitsFor::Reseed));
        }
        Ok(signature)
    }

    /// `seal`: encrypts a key that was made here, under a new recovery key.
    pub fn seal_root(&mut self, client: Client) -> Result<(), RootError> {
        let sealed = self.try_seal_root(client);
        self.tell();
        sealed
    }

    fn try_seal_root(&mut self, client: Client) -> Result<(), RootError> {
        self.root_call(client)?;
        if !self.root_key()?.made {
            return Err(RootError::AlreadySaved);
        }
        let mut octets = Zeroizing::new([0; aead::KEY_LEN + aead::NONCE_LEN]);
        let parts = [aead::KEY_LEN, aead::NONCE_LEN];
        self.fresh(&mut octets[..], true, &parts)?;
        let key = self.root_key_mut()?;
        let recovery = octets.first_chunk().and_then(RecoveryKey::new);
        let sealed = recovery
            .zip(octets.last_chunk())
            .and_then(|(recovery, nonce)| {
                let file = RootFile::seal(key.about, &key.secrets, &key.public, &recovery, nonce)?;
                let file = file.octets()?;
                Some(Sealed { file, recovery })
            });
        key.sealed = Some(sealed.ok_or(RootError::NotNow(WaitsFor::Entropy))?);
        key.saved = false;
        Ok(())
    }

    fn last_sealed(&self) -> Result<&Sealed, RootError> {
        self.root_key()?.sealed.as_ref().ok_or(RootError::NotSealed)
    }

    /// `sealed`: the file that the last `seal` made.
    pub fn sealed_root(&mut self, client: Client) -> Result<&[u8], RootError> {
        let may = self.root_call(client);
        self.tell();
        may?;
        Ok(self.last_sealed()?.file.octets())
    }

    /// `recovery`: the recovery key of the last `seal`. The program clears
    /// every buffer that it writes it into.
    pub fn root_recovery(&mut self, client: Client) -> Result<&[u8; aead::KEY_LEN], RootError> {
        let may = self.root_call(client).and_then(|()| {
            self.last_sealed()?;
            Ok(self.look()?)
        });
        self.tell();
        may?;
        Ok(self.last_sealed()?.recovery.octets())
    }

    /// `emergency`: the emergency public key that goes with the root key.
    pub fn root_emergency(&mut self, client: Client) -> Result<&[u8], RootError> {
        let may = self.root_call(client);
        self.tell();
        may?;
        Ok(self.root_key()?.emergency.octets())
    }

    /// `check`: whether what is staged is a file of this root key, which this
    /// recovery key opens, with both of its secrets. Then the key may end.
    pub fn check_root(
        &mut self,
        client: Client,
        length: u16,
        recovery: &[u8; aead::KEY_LEN],
    ) -> Result<(), RootError> {
        let checked = self.try_check_root(client, length, recovery);
        self.tell();
        checked
    }

    fn try_check_root(
        &mut self,
        client: Client,
        length: u16,
        recovery: &[u8; aead::KEY_LEN],
    ) -> Result<(), RootError> {
        self.root_call(client)?;
        let key = self.root_key()?;
        if !key.saved && key.sealed.is_none() {
            return Err(RootError::NotSealed);
        }
        let (file, secrets) = self.staged_key(length, recovery)?;
        if !key.is_in(&file, &secrets) {
            return Err(RootError::BadFile);
        }
        let key = self.root_key_mut()?;
        key.saved = true;
        key.sealed = None;
        Ok(())
    }

    /// `end`: erases the root key and all that goes with it, if it is saved.
    /// It waits for nobody, and works whatever the service is doing. The
    /// emergency public key stays. A repeat, whose first answer may have been
    /// lost, finds no key and changes nothing.
    pub fn end_root(&mut self, client: Client) -> Result<(), RootError> {
        self.expire_root();
        if self.phase() == Phase::Serving {
            // Whatever this finds, a key that is still there may go.
            let _ = self.watch();
        }
        let ended = match &self.root {
            None => Ok(()),
            Some(session) if session.client != client => Err(RootError::Busy),
            Some(session) if session.key.as_ref().is_some_and(|k| !k.saved) => {
                Err(RootError::Unchecked)
            }
            Some(_) => {
                if let Some(key) = self.root.take().and_then(|s| s.key) {
                    self.emergency = Some(key.emergency);
                }
                Ok(())
            }
        };
        self.tell();
        ended
    }
}
