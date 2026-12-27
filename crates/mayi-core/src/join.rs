//! Joining another device's vault from a device that already has one,
//! keeping its secrets.
//!
//! The device redeems an ordinary invitation. The vault key it is given then
//! says which case this is. If it is the key it already has, both hold copies
//! of one vault that parted (they removed each other): the two are merged in
//! place. Otherwise a copy of the other vault is made next to this one, this
//! device's secrets are added to it, and it takes this vault's place the next
//! time the app opens it ([`adopt_joined`]). Nothing here changes before
//! [`PendingJoin::finish`], and a backup of the vault as it was is kept.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use mayi_proto::noise::{PairingToken, TokenKind, MODE_ENROL};
use mayi_proto::{read_frame, write_frame};

use crate::model::{ItemMeta, Level, SecretValues, Source};
use crate::server::{dial, dial_device, request_admission, sync_over, ENROL_TIMEOUT};
use crate::sync::{DeviceMsg, Digest, Record};
use crate::vault::{next_version, Bootstrap, DeviceRecord, Stamp, Vault};
use crate::{crypto, now_ms, Error, Result};

/// What joining will do, to show before it is done.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinPreview {
    /// Both devices hold the same vault, so the copies are merged.
    pub same_vault: bool,
    /// The device joined.
    pub device: String,
    /// Secrets this device gains, by name.
    pub gained: Vec<String>,
    /// Secrets the other device gains.
    pub given: Vec<String>,
    /// Changed or deleted here to match the other device.
    pub updated_here: Vec<String>,
    pub deleted_here: Vec<String>,
    /// Changed or deleted there to match this one.
    pub updated_there: Vec<String>,
    pub deleted_there: Vec<String>,
    /// This device's version is kept under a second name: (name, new name).
    pub renamed: Vec<(String, String)>,
    /// Devices and machines of this vault that the other does not know.
    pub left_behind: Vec<String>,
}

impl JoinPreview {
    /// The preview in words, a line each, for the apps to show.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut say = |what: &str, names: &[String]| {
            if !names.is_empty() {
                let count = if names.len() == 1 { "1 secret".into() } else { format!("{} secrets", names.len()) };
                lines.push(format!("{count} {what}: {}", names.join(", ")));
            }
        };
        let there = &self.device;
        say("added to this device", &self.gained);
        say(&format!("added to {there}"), &self.given);
        say("changed here to match the later version", &self.updated_here);
        say(&format!("changed on {there} to match the later version"), &self.updated_there);
        say("deleted here, as on the other device", &self.deleted_here);
        say(&format!("deleted on {there}, as here"), &self.deleted_there);
        for (name, new) in &self.renamed {
            lines.push(format!("Both have a {name}: this device\u{2019}s is kept as {new}"));
        }
        if !self.left_behind.is_empty() {
            lines.push(format!("Not in the joined vault, so add or pair them again: {}", self.left_behind.join(", ")));
        }
        if lines.is_empty() {
            lines.push("Both already hold the same secrets".into());
        }
        if !self.same_vault {
            lines.push(format!(
                "Your secrets will be on every device of {there}\u{2019}s vault. Its recovery key replaces yours, and this \
                 device\u{2019}s activity log starts again"
            ));
        }
        lines
    }
}

pub struct PendingJoin {
    token: PairingToken,
    kind: Kind,
    preview: JoinPreview,
}

enum Kind {
    Same,
    Other { vault: Box<Vault>, path: PathBuf },
}

type Content = Option<(Vec<u8>, String)>;

/// One version of a secret, here or on the other device.
#[derive(Clone)]
struct Version {
    stamp: Stamp,
    /// `None` when deleted. Without the rotation notes: noting that a secret
    /// should be replaced is not a change to it, though it gets a new stamp.
    content: Content,
    meta: ItemMeta,
    raw: Raw,
}

#[derive(Clone)]
struct Raw {
    meta: Vec<u8>,
    payload: Option<Vec<u8>>,
    wraps: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, PartialEq, Eq)]
enum Choice {
    /// The same on both, but for rotation notes.
    Equal,
    Mine,
    Theirs,
    /// Changed on both, and nothing says which change came last.
    Both,
}

/// Decides between two versions of one secret. `base` is what both had when
/// they last synced, if known; `history` is what this device had before;
/// `since` is when this device's content came to be.
fn choose(mine: &Version, theirs: &Version, base: Option<&Content>, history: &[Content], since: u64, my_change: bool) -> Choice {
    if mine.content == theirs.content {
        return Choice::Equal;
    }
    let theirs_changed = match base {
        Some(base) => *base != theirs.content,
        None => !history.contains(&theirs.content),
    };
    if !theirs_changed {
        return Choice::Mine;
    }
    let mine_changed = base.map_or(my_change, |base| *base != mine.content);
    if !mine_changed {
        return Choice::Theirs;
    }
    // Their stamp may be that of a later rotation note, so it only says the
    // change was not after it.
    if since > theirs.stamp.version {
        Choice::Mine
    } else if mine.content.is_none() || theirs.content.is_none() {
        Choice::Theirs
    } else if mine.meta.source == Source::AwsSso {
        // A renewed session: the same sign-in, not a second secret.
        if mine.stamp > theirs.stamp { Choice::Mine } else { Choice::Theirs }
    } else {
        Choice::Both
    }
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    hex::decode(text).map_err(|_| Error::Vault("damaged record received".into()))
}

/// A free name for a second copy of `name`, saying which device it is from.
fn second_name(name: &str, device: &str, taken: &HashSet<String>) -> String {
    let from: Vec<String> = device
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    let from = if from.is_empty() { "other".to_string() } else { from.join("-") };
    let first = format!("{name}-{from}");
    std::iter::once(first.clone())
        .chain((2..).map(|n| format!("{first}-{n}")))
        .find(|candidate| !taken.contains(candidate))
        .expect("endless names")
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn backup_path(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    path.with_file_name(format!("set-aside-{}-{name}", now_ms()))
}

fn owner_only(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(0o600))?)
}

/// Puts a vault made by joining another one in the place of the one at
/// `path`, which is kept as a backup. Call before opening `path`; does
/// nothing if no join was finished.
pub fn adopt_joined(path: &Path) -> Result<()> {
    let joined = sibling(path, ".joined");
    if !joined.exists() {
        return Ok(());
    }
    if path.exists() {
        // Reading it settles a write that was cut off: its journal must not
        // be taken for one of the new file.
        let _ = Connection::open(path)?.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0));
        // `path` always exists: an app that finds no vault would start anew.
        // Android refuses hard links.
        let backup = backup_path(path);
        if fs::hard_link(path, &backup).is_err() {
            fs::copy(path, &backup)?;
            owner_only(&backup)?;
        }
    }
    Ok(fs::rename(&joined, path)?)
}

/// Everything the other device holds. Leaves both as they were: the other
/// side waits for records that do not come.
fn fetch(vault: &Vault, token: &PairingToken) -> Result<Vec<Record>> {
    let (private, _) = vault.noise_keypair()?;
    let (mut reader, mut writer) = dial_device(&token.addresses, token.port, &private, &token.device_public)?;
    write_frame(&mut writer, &DeviceMsg::Digest { entries: Digest::new() })?;
    match read_frame::<_, DeviceMsg>(&mut reader)? {
        Some(DeviceMsg::Reply { records, .. }) => Ok(records),
        Some(DeviceMsg::Error { message }) => Err(Error::Vault(message)),
        _ => Err(Error::Vault("the other device did not say what it holds".into())),
    }
}

impl PendingJoin {
    /// Redeems `token`, an invitation from "Add a device", for `vault`, and
    /// works out what joining will do. The other device lists this one from
    /// here on, even if the join is not finished.
    pub fn prepare(vault: &Vault, token: &str) -> Result<Self> {
        let token = PairingToken::decode(token)?;
        match token.kind {
            TokenKind::Device => {}
            TokenKind::Machine => {
                return Err(Error::Vault("this token pairs a machine; use the one from \"Add a device\"".into()))
            }
            TokenKind::Join => {
                return Err(Error::Vault(
                    "this code comes from a device that is waiting to join; enter it under Add a Device".into(),
                ))
            }
        }
        let (private, public) = vault.noise_keypair()?;
        if public == token.device_public {
            return Err(Error::Vault("this is this device's own invitation; enter it on the other device".into()));
        }
        let name = vault.device_name()?;
        let (mut reader, mut writer) = dial(
            &token.addresses, token.port, MODE_ENROL, &private, &token.device_public, Some(&token.secret), ENROL_TIMEOUT,
        )?;
        let bootstrap = request_admission(&*vault.hw, &name, &public, &mut reader, &mut writer)?;
        drop((reader, writer));

        if *vault.unwrap_vault_key(&bootstrap)? == *vault.vk {
            let merge = Merge::plan(vault, &token, &fetch(vault, &token)?)?;
            return Ok(Self { token, kind: Kind::Same, preview: merge.preview });
        }
        Self::prepare_other(vault, token, &name, &bootstrap, (&private, &public))
    }

    fn prepare_other(
        vault: &Vault, token: PairingToken, name: &str, bootstrap: &Bootstrap, noise: (&[u8; 32], &[u8; 32]),
    ) -> Result<Self> {
        let path = sibling(&vault.path()?, ".joining");
        // Left by a join that was not finished.
        if path.exists() {
            fs::remove_file(&path)?;
        }
        let other = Vault::join(&path, vault.hw.clone(), name, bootstrap, noise)?;
        let prepared = sync_over(&other, &token.addresses, token.port, &token.device_public).and_then(|_| {
            let mut preview = JoinPreview { device: device_named(&other.devices()?, &token), ..Default::default() };
            preview.gained = other.list()?.into_iter().map(|m| m.name).collect();
            for (meta, name) in bring(vault, &other)? {
                if meta.name != name {
                    preview.renamed.push((meta.name, name.clone()));
                }
                preview.given.push(name);
            }
            preview.left_behind = vault
                .devices()?
                .into_iter()
                .filter(|d| !d.removed && d.id != vault.device_id())
                .map(|d| d.name)
                .chain(vault.requesters()?.into_iter().filter(|r| !r.revoked && r.local_to.is_none()).map(|r| r.name))
                .collect();
            Ok(preview)
        });
        match prepared {
            Ok(preview) => Ok(Self { token, kind: Kind::Other { vault: Box::new(other), path }, preview }),
            Err(e) => {
                drop(other);
                let _ = fs::remove_file(&path);
                Err(e)
            }
        }
    }

    pub fn preview(&self) -> &JoinPreview {
        &self.preview
    }

    /// Does it. Returns whether the app must restart to open the joined
    /// vault (see [`adopt_joined`]); a merge is done in place. Fails without
    /// a change to this device's secrets if the owner is needed and denies.
    pub fn finish(self, vault: &Vault) -> Result<bool> {
        match self.kind {
            Kind::Same => merge(vault, &self.token).map(|()| false),
            Kind::Other { vault: other, path } => {
                let done = move_in(vault, &other).and_then(|()| {
                    // What was brought reaches the other device now, or at a
                    // later sync if it went away.
                    let _ = sync_over(&other, &self.token.addresses, self.token.port, &self.token.device_public);
                    drop(other);
                    Ok(fs::rename(&path, sibling(&vault.path()?, ".joined"))?)
                });
                if done.is_err() {
                    let _ = fs::remove_file(&path);
                }
                done.map(|()| true)
            }
        }
    }

    /// Gives up: this device keeps its vault as it is.
    pub fn cancel(self) {
        if let Kind::Other { vault, path } = self.kind {
            drop(vault);
            let _ = fs::remove_file(&path);
        }
    }
}

fn device_named(devices: &[DeviceRecord], token: &PairingToken) -> String {
    let key = hex::encode(token.device_public);
    devices.iter().find(|d| d.noise_public == key).map_or("the other device".into(), |d| d.name.clone())
}

// --- Another vault: bring the secrets along --------------------------------

/// The secrets of `from` to add to `to`, with the name each gets there. One
/// that is there already, the same in every way, is left out; that is told
/// only below level 4, where it takes no fingerprint.
fn bring(from: &Vault, to: &Vault) -> Result<Vec<(ItemMeta, String)>> {
    let metas = from.list()?;
    from.check_openable(&metas.iter().collect::<Vec<_>>())?;
    let there: BTreeMap<String, ItemMeta> = to.list()?.into_iter().map(|m| (m.name.clone(), m)).collect();
    let mut taken: HashSet<String> = there.keys().cloned().chain(metas.iter().map(|m| m.name.clone())).collect();
    let device = from.device_name()?;
    let mut brought = Vec::new();
    for meta in metas {
        let Some(same_name) = there.get(&meta.name) else {
            let name = meta.name.clone();
            brought.push((meta, name));
            continue;
        };
        if meta.level != Level::Biometric
            && rules(&meta) == rules(same_name)
            && to.check_openable(&[same_name]).is_ok()
            && from.reveal(&[&meta], "")? == to.reveal(&[same_name], "")?
        {
            continue;
        }
        let name = second_name(&meta.name, &device, &taken);
        taken.insert(name.clone());
        brought.push((meta, name));
    }
    Ok(brought)
}

/// A secret's metadata without what differs between two copies of it.
fn rules(meta: &ItemMeta) -> String {
    let mut meta = meta.clone();
    meta.id.clear();
    meta.rotate.clear();
    serde_json::to_string(&meta).unwrap_or_default()
}

fn move_in(from: &Vault, to: &Vault) -> Result<()> {
    let brought = bring(from, to)?;
    let metas: Vec<&ItemMeta> = brought.iter().map(|(meta, _)| meta).collect();
    let values = from.reveal(&metas, "Bring your level 4 secrets to the vault you join")?;
    for ((meta, name), values) in brought.iter().zip(&values) {
        let stored = copy_as(to, meta, name, values)?;
        // Read back before the old vault gives way.
        to.check_openable(&[&stored])?;
        if stored.level != Level::Biometric && to.reveal(&[&stored], "")?.first() != Some(values) {
            return Err(Error::Vault(format!("{} did not copy correctly; nothing was changed", meta.name)));
        }
    }
    // The agents here may use no more than before: without a list of their
    // own they would get every secret.
    if let Some(mut acl) = from.this_device()?.agents {
        for name in &mut acl.secrets {
            if let Some((_, new)) = brought.iter().find(|(meta, _)| meta.name == *name) {
                name.clone_from(new);
            }
        }
        to.set_agents_acl(to.device_id(), acl)?;
    }
    Ok(())
}

fn copy_as(to: &Vault, meta: &ItemMeta, name: &str, values: &SecretValues) -> Result<ItemMeta> {
    to.write_item(ItemMeta { id: crypto::random_id(), name: name.into(), ..meta.clone() }, values, false)
}

// --- The same vault: merge two copies that parted ---------------------------

struct Merge {
    preview: JoinPreview,
    choices: Vec<(Version, Version, Choice)>,
    /// (this device's version, the name its second copy gets).
    copies: Vec<(ItemMeta, String)>,
    /// The other device's record as it has it itself.
    other: Option<DeviceRecord>,
    newest: u64,
}

impl Merge {
    fn plan(vault: &Vault, token: &PairingToken, records: &[Record]) -> Result<Self> {
        let key = hex::encode(token.device_public);
        let mut theirs = BTreeMap::new();
        let mut other = None;
        let mut newest = 0;
        for record in records {
            match record {
                Record::Item { id, stamp, deleted, meta, payload, wraps } => {
                    newest = newest.max(stamp.version);
                    let raw = Raw {
                        meta: unhex(meta)?,
                        payload: payload.as_deref().map(unhex).transpose()?,
                        wraps: wraps.iter().map(|(r, w)| Ok((r.clone(), unhex(w)?))).collect::<Result<_>>()?,
                    };
                    theirs.insert(id.clone(), vault.version(id, stamp.clone(), *deleted, raw)?);
                }
                Record::Member { id, stamp, sealed, .. } => {
                    newest = newest.max(stamp.version);
                    let device = vault.open_member(id, &unhex(sealed)?)?;
                    if device.noise_public == key {
                        other = Some(device);
                    }
                }
                Record::Requester { stamp, .. } => newest = newest.max(stamp.version),
                Record::Log { .. } => {}
            }
        }

        let mut preview = JoinPreview {
            same_vault: true,
            device: other.as_ref().map_or("the other device".into(), |d| d.name.clone()),
            ..Default::default()
        };
        let held = match &other {
            Some(other) => vault.held_by(&other.id)?,
            None => BTreeMap::new(),
        };
        let mut mine = vault.versions()?;
        let mut taken: HashSet<String> =
            mine.values().chain(theirs.values()).filter(|v| v.content.is_some()).map(|v| v.meta.name.clone()).collect();
        let device = vault.device_name()?;
        let (mut choices, mut copies) = (Vec::new(), Vec::new());
        for (id, theirs) in theirs {
            let Some(mine) = mine.remove(&id) else {
                if theirs.content.is_some() {
                    preview.gained.push(theirs.meta.name.clone());
                }
                continue;
            };
            let past = vault.past_versions(&id)?;
            let base = held.get(&id).and_then(|stamp| {
                std::iter::once(&mine).chain(&past).find(|v| v.stamp == *stamp).map(|v| v.content.clone())
            });
            let first = past.iter().take_while(|v| v.content == mine.content).last().unwrap_or(&mine);
            let my_change = first.stamp.author == vault.device_id();
            let history: Vec<Content> = past.iter().map(|v| v.content.clone()).collect();
            let choice = choose(&mine, &theirs, base.as_ref(), &history, first.stamp.version, my_change);
            let name = mine.meta.name.clone();
            match (&choice, mine.content.is_some(), theirs.content.is_some()) {
                (Choice::Equal, ..) => {}
                (Choice::Mine, true, true) => preview.updated_there.push(name),
                (Choice::Mine, true, false) => preview.given.push(name),
                (Choice::Mine, false, _) => preview.deleted_there.push(theirs.meta.name.clone()),
                (Choice::Theirs, true, true) => preview.updated_here.push(name),
                (Choice::Theirs, true, false) => preview.deleted_here.push(name),
                (Choice::Theirs, false, _) => preview.gained.push(theirs.meta.name.clone()),
                (Choice::Both, ..) => {
                    let second = second_name(&name, &device, &taken);
                    taken.insert(second.clone());
                    preview.renamed.push((name, second.clone()));
                    copies.push((mine.meta.clone(), second));
                }
            }
            choices.push((mine, theirs, choice));
        }
        // Created on both under one name: only the later would show, so this
        // device's gets a second name.
        let live_there: HashSet<&String> = preview.gained.iter().collect();
        let mut only_here = Vec::new();
        for version in mine.into_values().filter(|v| v.content.is_some()) {
            only_here.push((live_there.contains(&version.meta.name), version.meta));
        }
        for (clashes, meta) in only_here {
            if clashes {
                let second = second_name(&meta.name, &device, &taken);
                taken.insert(second.clone());
                preview.renamed.push((meta.name.clone(), second.clone()));
                preview.given.push(second);
            } else {
                preview.given.push(meta.name);
            }
        }
        Ok(Self { preview, choices, copies, other, newest })
    }
}

fn merge(vault: &Vault, token: &PairingToken) -> Result<()> {
    // Asked again: the owner may have taken a while over the preview.
    let plan = Merge::plan(vault, token, &fetch(vault, token)?)?;

    // Whatever needs the owner comes first, so that a denial changes nothing.
    let metas: Vec<&ItemMeta> = plan.copies.iter().map(|(meta, _)| meta).collect();
    let values = vault.reveal(&metas, "Keep both versions of secrets changed on both devices")?;
    let recipients: Vec<DeviceRecord> = plan.other.iter().cloned().collect();
    let shared = vault.missing_wraps(&recipients, "Share your level 4 secrets with the other device again")?;

    let path = vault.path()?;
    let backup = backup_path(&path);
    vault.conn().execute("VACUUM INTO ?1", [backup.to_string_lossy()])?;
    owner_only(&backup)?;

    {
        let conn = vault.conn();
        vault.observe(&conn, plan.newest)?;
    }
    // Each side recorded the other as removed. The other's own word on itself
    // is kept, but for that; so is this device's on itself.
    if let Some(mut other) = plan.other.clone() {
        if vault.devices()?.iter().any(|d| d.id == other.id) {
            other.removed = false;
            vault.save_device(&other)?;
        }
    }
    let mut me = vault.this_device()?;
    me.removed = false;
    vault.save_device(&me)?;
    vault.add_wraps(&shared)?;

    for ((meta, name), values) in plan.copies.iter().zip(&values) {
        copy_as(vault, meta, name, values)?;
    }
    for (mine, theirs, choice) in &plan.choices {
        settle(vault, mine, theirs, choice)?;
    }
    for (old, new) in &plan.preview.renamed {
        if !plan.copies.iter().any(|(_, name)| name == new) {
            vault.write_meta(ItemMeta { name: new.clone(), ..vault.meta(old)? })?;
        }
    }

    // Every stamp now says what was decided, so an ordinary sync does the rest.
    sync_over(vault, &token.addresses, token.port, &token.device_public)?;
    let members: Vec<DeviceRecord> =
        vault.devices()?.into_iter().filter(|d| !d.removed && d.id != vault.device_id()).collect();
    let late = vault.missing_wraps(&members, "Share your level 4 secrets with your other devices")?;
    if !late.is_empty() {
        vault.add_wraps(&late)?;
        sync_over(vault, &token.addresses, token.port, &token.device_public)?;
    }
    Ok(())
}

/// Makes the chosen version of a secret the one with the higher stamp.
fn settle(vault: &Vault, mine: &Version, theirs: &Version, choice: &Choice) -> Result<()> {
    match choice {
        Choice::Equal => {
            let newer = if mine.stamp > theirs.stamp { mine } else { theirs };
            let older = if mine.stamp > theirs.stamp { theirs } else { mine };
            let mut meta = newer.meta.clone();
            for note in &older.meta.rotate {
                if !meta.rotate.iter().any(|n| n.who == note.who && n.why == note.why) {
                    meta.rotate.push(note.clone());
                }
            }
            if mine.content.is_some() && meta.rotate != newer.meta.rotate {
                vault.write_meta(meta)?;
            }
            Ok(())
        }
        Choice::Mine if mine.stamp < theirs.stamp => vault.restamp(&mine.meta.id, None),
        Choice::Theirs | Choice::Both if theirs.stamp < mine.stamp => vault.restamp(&theirs.meta.id, Some(&theirs.raw)),
        _ => Ok(()),
    }
}

impl Vault {
    pub(crate) fn path(&self) -> Result<PathBuf> {
        self.conn().path().filter(|p| !p.is_empty()).map(PathBuf::from).ok_or_else(|| Error::Vault("the vault has no file".into()))
    }

    fn version(&self, id: &str, stamp: Stamp, deleted: bool, raw: Raw) -> Result<Version> {
        let meta = self.open_meta(id, stamp.version, &raw.meta)?;
        let content = match (&raw.payload, deleted) {
            (Some(payload), false) => {
                let mut plain = meta.clone();
                plain.rotate.clear();
                Some((payload.clone(), serde_json::to_string(&plain)?))
            }
            _ => None,
        };
        Ok(Version { stamp, content, meta, raw })
    }

    fn versions(&self) -> Result<BTreeMap<String, Version>> {
        self.versions_in("SELECT id, version, author, deleted, meta, payload FROM items WHERE ?1 = ''", "")
            .map(|rows| rows.into_iter().map(|v| (v.meta.id.clone(), v)).collect())
    }

    /// Earlier versions of a secret, newest first.
    fn past_versions(&self, id: &str) -> Result<Vec<Version>> {
        self.versions_in(
            "SELECT item_id, version, author, deleted, meta, payload FROM history WHERE item_id = ?1
             ORDER BY version DESC, author DESC",
            id,
        )
    }

    fn versions_in(&self, query: &str, id: &str) -> Result<Vec<Version>> {
        type Row = (String, Stamp, bool, Raw);
        let rows: Vec<Row> = self
            .conn()
            .prepare(query)?
            .query_map([id], |r| {
                Ok((
                    r.get(0)?,
                    Stamp { version: r.get(1)?, author: r.get(2)? },
                    r.get(3)?,
                    Raw { meta: r.get(4)?, payload: r.get(5)?, wraps: Vec::new() },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        rows.into_iter().map(|(id, stamp, deleted, raw): Row| self.version(&id, stamp, deleted, raw)).collect()
    }

    /// What this device and `device` both held when they last synced.
    fn held_by(&self, device: &str) -> Result<BTreeMap<String, Stamp>> {
        let stored: Option<Vec<u8>> = self
            .conn()
            .query_row("SELECT value FROM local WHERE key = ?1", [format!("holds:{device}")], |r| r.get(0))
            .optional()?;
        Ok(stored.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default())
    }

    /// Gives a secret a new stamp, with the content it has or with `raw`.
    fn restamp(&self, id: &str, raw: Option<&Raw>) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let version = next_version(&tx)?;
        if let Some(raw) = raw {
            Self::archive(&tx, id)?;
            tx.execute(
                "UPDATE items SET meta = ?2, payload = ?3, deleted = ?4 WHERE id = ?1",
                params![id, raw.meta, raw.payload, raw.payload.is_none()],
            )?;
            tx.execute("DELETE FROM wraps WHERE item_id = ?1", [id])?;
            for (recipient, wrapped) in &raw.wraps {
                tx.execute(
                    "INSERT INTO wraps (item_id, recipient, wrapped) VALUES (?1, ?2, ?3)",
                    params![id, recipient, wrapped],
                )?;
            }
        }
        tx.execute("UPDATE items SET version = ?2, author = ?3 WHERE id = ?1", params![id, version, self.device_id])?;
        tx.commit()?;
        Ok(())
    }

    /// Keys of the level 4 secrets this device can open, wrapped for each of
    /// `devices` that has none: (item, device, wrapped). One biometric check,
    /// if any is missing.
    fn missing_wraps(&self, devices: &[DeviceRecord], prompt: &str) -> Result<Vec<(String, String, Vec<u8>)>> {
        let rows: Vec<(String, Vec<u8>)> = self
            .conn()
            .prepare(
                "SELECT w.item_id, w.wrapped FROM wraps w JOIN items i ON i.id = w.item_id
                 WHERE w.recipient = ?1 AND i.deleted = 0",
            )?
            .query_map([&self.device_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let has: HashSet<(String, String)> = self
            .conn()
            .prepare("SELECT item_id, recipient FROM wraps")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let lacks = |item: &str| {
            devices.iter().filter(|d| !has.contains(&(item.to_string(), d.id.clone()))).collect::<Vec<_>>()
        };
        let rows: Vec<_> = rows.into_iter().filter(|(id, _)| !lacks(id).is_empty()).collect();
        let ids: Vec<&str> = rows.iter().map(|(id, _)| id.as_str()).collect();
        let wrapped: Vec<&[u8]> = rows.iter().map(|(_, w)| w.as_slice()).collect();
        let keys: Vec<Zeroizing<Vec<u8>>> = self.unwrap_biometric(&ids, &wrapped, prompt)?;
        let mut out = Vec::new();
        for (id, key) in ids.iter().zip(&keys) {
            for device in lacks(id) {
                out.push((id.to_string(), device.id.clone(), Self::wrap_for(device, id, key)?));
            }
        }
        Ok(out)
    }

    fn add_wraps(&self, wraps: &[(String, String, Vec<u8>)]) -> Result<()> {
        let conn = self.conn();
        for (item, device, wrapped) in wraps {
            conn.execute(
                "INSERT OR IGNORE INTO wraps (item_id, recipient, wrapped) VALUES (?1, ?2, ?3)",
                params![item, device, wrapped],
            )?;
        }
        Ok(())
    }
}
