//! A device that already has a vault joins another device's, over real TCP
//! connections, and keeps its secrets.

use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mayi_core::broker::{Approval, Broker, Notice, Prompt, Ui};
use mayi_core::hardware::SoftwareKeys;
use mayi_core::join::{adopt_joined, PendingJoin};
use mayi_core::model::{Acl, Destination, Level, NewItem};
use mayi_core::policy::Rules;
use mayi_core::server::{join_vault, Server};
use mayi_core::vault::Vault;
use zeroize::Zeroizing;

struct Quiet;

impl Ui for Quiet {
    fn approve(&self, _: &Prompt) -> Approval {
        Approval::Deny
    }
    fn notify(&self, _: &Notice) {}
}

struct Device {
    server: Arc<Server>,
    port: u16,
    keys: Arc<SoftwareKeys>,
    /// Whether the owner gives their fingerprint, and how often it was asked.
    present: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
}

impl Device {
    fn keys() -> (Arc<SoftwareKeys>, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let (present, asked) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
        let (p, a) = (present.clone(), asked.clone());
        let keys = SoftwareKeys::generate(move |_| {
            a.fetch_add(1, Ordering::SeqCst);
            p.load(Ordering::SeqCst)
        });
        (Arc::new(keys), present, asked)
    }

    fn create(path: &Path, name: &str) -> Self {
        let (keys, present, asked) = Self::keys();
        Self::serve(Vault::create(path, keys.clone(), name).unwrap(), keys, present, asked)
    }

    fn joining(path: &Path, name: &str, other: &Device) -> Self {
        let (keys, present, asked) = Self::keys();
        Self::serve(join_vault(path, keys.clone(), name, &other.invite()).unwrap(), keys, present, asked)
    }

    fn serve(vault: Vault, keys: Arc<SoftwareKeys>, present: Arc<AtomicBool>, asked: Arc<AtomicUsize>) -> Self {
        let server = Server::new(Broker::new(vault, Arc::new(Quiet), Rules::default()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        server.announce(port, vec!["127.0.0.1".into()]).unwrap();
        thread::spawn({
            let server = server.clone();
            move || server.serve_tcp(listener)
        });
        Self { server, port, keys, present, asked }
    }

    fn vault(&self) -> &Vault {
        self.server.broker().vault()
    }

    fn invite(&self) -> String {
        self.server.start_enrolment(vec!["127.0.0.1".into()], self.port, 60).unwrap()
    }

    fn put(&self, name: &str, level: Level, value: &str) {
        // Stamps are milliseconds: keep what the tests do in order.
        thread::sleep(Duration::from_millis(3));
        self.vault().put(item(name, level, value)).unwrap();
    }

    fn sync(&self) {
        for (name, outcome) in self.server.sync_all().unwrap() {
            outcome.unwrap_or_else(|e| panic!("sync with {name}: {e}"));
        }
    }

    fn all(&self) -> Vec<(String, String)> {
        all(self.vault())
    }

    fn remove(&self, other: &Device) {
        thread::sleep(Duration::from_millis(3));
        self.vault().remove_device(other.vault().device_id()).unwrap().unwrap();
    }
}

fn item(name: &str, level: Level, value: &str) -> NewItem {
    NewItem {
        name: name.into(),
        level,
        values: [("value".to_string(), Zeroizing::new(value.to_string()))].into_iter().collect(),
        allow: vec![],
        max_grant_secs: 600,
        destination: Destination::Command,
        sites: vec![],
        tags: vec![],
    }
}

/// Every secret with its value, which also shows that each can be opened.
fn all(vault: &Vault) -> Vec<(String, String)> {
    let metas = vault.list().unwrap();
    let values = vault.reveal(&metas.iter().collect::<Vec<_>>(), "p").unwrap();
    metas.into_iter().zip(values).map(|(m, v)| (m.name, v["value"].to_string())).collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
}

fn backups(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|f| f.as_ref().unwrap().file_name().to_string_lossy().starts_with("set-aside-"))
        .count()
}

/// A Mac and a phone with one vault, holding these level 3 secrets, in step.
fn together(dir: &Path, names: &[&str]) -> (Device, Device) {
    let mac = Device::create(&dir.join("mac.db"), "mac");
    for name in names {
        mac.put(name, Level::Approve, "old");
    }
    let phone = Device::joining(&dir.join("phone.db"), "phone", &mac);
    phone.sync();
    mac.sync();
    (mac, phone)
}

fn rejoin(phone: &Device, mac: &Device) -> PendingJoin {
    PendingJoin::prepare(phone.vault(), &mac.invite()).unwrap()
}

#[test]
fn copies_that_parted_merge_what_changed_on_each() {
    let dir = tempfile::tempdir().unwrap();
    let names = ["BOTH", "DEL_THEN_EDIT", "EDIT_THEN_DEL", "GONE_MAC", "GONE_PHONE", "ON_MAC", "ON_PHONE", "SAME"];
    let (mac, phone) = together(dir.path(), &names);

    // Changed on the phone, before the Mac's removal of it touches every
    // secret with a note: the note must not make the Mac's old value win.
    phone.put("ON_PHONE", Level::Approve, "from phone");
    phone.put("BOTH", Level::Approve, "phone's");
    phone.vault().remove("GONE_PHONE").unwrap();
    mac.remove(&phone);
    phone.remove(&mac);
    mac.put("ON_MAC", Level::Approve, "from mac");
    mac.put("BOTH", Level::Approve, "mac's");
    mac.put("NEW_MAC", Level::Log, "nm");
    mac.put("L4_MAC", Level::Biometric, "4m");
    mac.vault().remove("GONE_MAC").unwrap();
    mac.vault().remove("DEL_THEN_EDIT").unwrap();
    phone.put("DEL_THEN_EDIT", Level::Approve, "kept");
    phone.put("EDIT_THEN_DEL", Level::Approve, "edited");
    thread::sleep(Duration::from_millis(3));
    mac.vault().remove("EDIT_THEN_DEL").unwrap();
    phone.put("NEW_PHONE", Level::Log, "np");
    phone.put("L4_PHONE", Level::Biometric, "4p");
    mac.put("CLASH", Level::Log, "mac clash");
    phone.put("CLASH", Level::Log, "phone clash");

    let before = (mac.all(), phone.all());
    let pending = rejoin(&phone, &mac);
    let preview = pending.preview().clone();
    assert!(preview.same_vault);
    assert_eq!(preview.device, "mac");
    assert_eq!(sorted(&preview.gained), ["CLASH", "L4_MAC", "NEW_MAC"]);
    assert_eq!(sorted(&preview.given), ["CLASH-phone", "DEL_THEN_EDIT", "L4_PHONE", "NEW_PHONE"]);
    assert_eq!(preview.updated_here, ["ON_MAC"]);
    assert_eq!(sorted(&preview.deleted_here), ["EDIT_THEN_DEL", "GONE_MAC"]);
    assert_eq!(preview.updated_there, ["ON_PHONE"]);
    assert_eq!(preview.deleted_there, ["GONE_PHONE"]);
    assert_eq!(
        sorted(&preview.renamed.iter().map(|(a, b)| format!("{a}>{b}")).collect::<Vec<_>>()),
        ["BOTH>BOTH-phone", "CLASH>CLASH-phone"]
    );
    assert_eq!((mac.all(), phone.all()), before, "looking changes no secret");

    assert!(!pending.finish(phone.vault()).unwrap(), "merged in place");
    let merged = pairs(&[
        ("BOTH", "mac's"),
        ("BOTH-phone", "phone's"),
        ("CLASH", "mac clash"),
        ("CLASH-phone", "phone clash"),
        ("DEL_THEN_EDIT", "kept"),
        ("L4_MAC", "4m"),
        ("L4_PHONE", "4p"),
        ("NEW_MAC", "nm"),
        ("NEW_PHONE", "np"),
        ("ON_MAC", "from mac"),
        ("ON_PHONE", "from phone"),
        ("SAME", "old"),
    ]);
    assert_eq!(phone.all(), merged);
    assert_eq!(mac.all(), merged);
    assert_eq!(backups(dir.path()), 1);

    // Both warnings on a secret nobody replaced are kept, on both.
    for device in [&mac, &phone] {
        let mut who: Vec<String> = device.vault().meta("SAME").unwrap().rotate.into_iter().map(|n| n.who).collect();
        who.sort();
        assert_eq!(who, ["mac", "phone"]);
        assert!(device.vault().devices().unwrap().iter().all(|d| !d.removed));
    }

    // And they stay in step, whoever calls.
    mac.put("LATER", Level::Biometric, "x");
    mac.sync();
    assert!(phone.all().contains(&("LATER".into(), "x".into())));
    phone.put("LATER", Level::Biometric, "y");
    phone.sync();
    assert_eq!(mac.all(), phone.all());
}

fn sorted<T: Ord + Clone>(items: &[T]) -> Vec<T> {
    let mut items = items.to_vec();
    items.sort();
    items
}

#[test]
fn only_one_side_removed_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let (mac, phone) = together(dir.path(), &["A"]);
    phone.put("A", Level::Approve, "new");
    mac.remove(&phone);
    assert!(phone.server.sync_all().unwrap()[0].1.is_err());
    rejoin(&phone, &mac).finish(phone.vault()).unwrap();
    assert_eq!(mac.all(), pairs(&[("A", "new")]));
    assert_eq!(phone.all(), mac.all());
    // Joining again with nothing to settle changes nothing.
    let again = rejoin(&phone, &mac);
    let nothing = mayi_core::join::JoinPreview { same_vault: true, device: "mac".into(), ..Default::default() };
    assert_eq!(*again.preview(), nothing);
    again.finish(phone.vault()).unwrap();
    assert_eq!(mac.all(), pairs(&[("A", "new")]));
}

#[test]
fn a_merge_the_owner_declines_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (mac, phone) = together(dir.path(), &["A"]);
    mac.remove(&phone);
    phone.remove(&mac);
    phone.put("L4", Level::Biometric, "four");
    let digest = phone.vault().digest().unwrap();
    let pending = rejoin(&phone, &mac);
    phone.present.store(false, Ordering::SeqCst);
    assert!(pending.finish(phone.vault()).is_err());
    assert_eq!(phone.vault().digest().unwrap(), digest);
    assert_eq!(mac.all(), pairs(&[("A", "old")]));
}

#[test]
fn another_vault_takes_the_secrets_in() {
    let dir = tempfile::tempdir().unwrap();
    let mac = Device::create(&dir.path().join("mac.db"), "mac");
    mac.put("TOKEN", Level::Approve, "mac's");
    mac.put("DUP", Level::Log, "same");
    mac.put("L4", Level::Biometric, "mac's four");
    let path = dir.path().join("phone.db");
    let phone = Device::create(&path, "My phone");
    phone.put("TOKEN", Level::Approve, "phone's");
    phone.put("DUP", Level::Log, "same");
    phone.put("L4", Level::Biometric, "phone's four");
    phone.put("OWN", Level::Biometric, "own");
    phone.vault().set_agents_acl(phone.vault().device_id(), Acl { secrets: vec!["TOKEN".into()], ..Acl::default() }).unwrap();
    phone.vault().add_requester("vm", [7u8; 32], Acl::everything()).unwrap();
    let before = phone.all();
    let merged = pairs(&[
        ("DUP", "same"),
        ("L4", "mac's four"),
        ("L4-My-phone", "phone's four"),
        ("OWN", "own"),
        ("TOKEN", "mac's"),
        ("TOKEN-My-phone", "phone's"),
    ]);

    // Looked at and given up; then declined at the fingerprint.
    rejoin(&phone, &mac).cancel();
    let pending = rejoin(&phone, &mac);
    phone.present.store(false, Ordering::SeqCst);
    assert!(pending.finish(phone.vault()).is_err());
    phone.present.store(true, Ordering::SeqCst);
    adopt_joined(&path).unwrap();
    assert_eq!(phone.all(), before);
    assert_eq!(mac.vault().list().unwrap().len(), 3);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "nothing left behind");

    let pending = rejoin(&phone, &mac);
    let preview = pending.preview();
    assert!(!preview.same_vault);
    assert_eq!(preview.device, "mac");
    assert_eq!(preview.gained, ["DUP", "L4", "TOKEN"]);
    assert_eq!(preview.given, ["L4-My-phone", "OWN", "TOKEN-My-phone"]);
    assert_eq!(preview.left_behind, ["vm"]);
    let asked = phone.asked.load(Ordering::SeqCst);
    assert!(pending.finish(phone.vault()).unwrap(), "the app restarts");
    assert_eq!(phone.asked.load(Ordering::SeqCst), asked + 1, "one fingerprint for all of them");
    assert_eq!(mac.all(), merged, "they are on the Mac already");
    assert_eq!(phone.all(), before, "the old vault serves until then");

    adopt_joined(&path).unwrap();
    let joined = Vault::open(&path, phone.keys.clone()).unwrap();
    assert_eq!(all(&joined), merged);
    assert_eq!(joined.agents_acl_here().unwrap().secrets, ["TOKEN-My-phone"], "the agents get no more than before");
    assert_eq!(backups(dir.path()), 1);
    adopt_joined(&path).unwrap();
    assert_eq!(backups(dir.path()), 1, "once");

    // It is a device of that vault, reached and reaching.
    let phone = Device::serve(joined, phone.keys.clone(), phone.present.clone(), phone.asked.clone());
    phone.put("AFTER", Level::Biometric, "z");
    phone.sync();
    mac.sync();
    assert_eq!(mac.all(), phone.all());
}

#[test]
fn only_an_invitation_from_another_device_works() {
    let dir = tempfile::tempdir().unwrap();
    let (mac, _phone) = together(dir.path(), &[]);
    let own = PendingJoin::prepare(mac.vault(), &mac.invite()).map(|_| ()).unwrap_err();
    assert!(own.to_string().contains("own invitation"), "{own}");
    let machine = mac.server.start_pairing(vec!["127.0.0.1".into()], mac.port, 60, Acl::everything()).unwrap();
    assert!(PendingJoin::prepare(mac.vault(), &machine).is_err());
}
