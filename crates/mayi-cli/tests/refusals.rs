//! How `mayi` ends when it does not run the command: a denial is 77, a
//! request it can fix is 64, a failure that may pass is 69, each with a
//! `mayi:` line saying why, and a refusal from an older device, which says
//! no kind, is still a denial.

use std::os::unix::net::UnixListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use mayi_core::broker::{Approval, Broker, Notice, Prompt, Ui};
use mayi_core::grants::GrantScope;
use mayi_core::hardware::SoftwareKeys;
use mayi_core::model::{Destination, Level, NewItem};
use mayi_core::policy::Rules;
use mayi_core::server::Server;
use mayi_core::vault::Vault;
use mayi_proto::{read_frame, write_frame, ClientMsg, ServerMsg};
use zeroize::Zeroizing;

#[derive(Default)]
struct Owner {
    asked: AtomicUsize,
    allow: AtomicBool,
}

impl Ui for Owner {
    fn approve(&self, _: &Prompt) -> Approval {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.allow.load(Ordering::SeqCst) {
            Approval::Allow(GrantScope::Once)
        } else {
            Approval::Deny
        }
    }
    fn notify(&self, _: &Notice) {}
}

struct Device {
    dir: tempfile::TempDir,
    owner: Arc<Owner>,
    server: Arc<Server>,
}

/// A vault device on this machine's socket, with TOKEN at level 3 and a
/// login, `github`.
fn device() -> Device {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::create(&dir.path().join("v.db"), Arc::new(SoftwareKeys::generate(|_| true)), "dev").unwrap();
    for (name, destination, fields) in [
        ("TOKEN", Destination::Command, vec![("value", "s3cret")]),
        ("github", Destination::Website, vec![("username", "me"), ("password", "pw")]),
    ] {
        vault
            .put(NewItem {
                name: name.into(),
                level: Level::Approve,
                values: fields.into_iter().map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string()))).collect(),
                allow: vec![],
                max_grant_secs: 0,
                destination,
                sites: if name == "github" { vec!["github.com".into()] } else { vec![] },
                tags: vec![],
            })
            .unwrap();
    }
    let owner = Arc::new(Owner::default());
    let server = Server::new(Broker::new(vault, owner.clone(), Rules::default()));
    let listener = Server::bind(&dir.path().join("mayi.sock")).unwrap();
    thread::spawn({
        let server = server.clone();
        move || server.serve(listener)
    });
    Device { dir, owner, server }
}

/// The real CLI, asking only the device on `dir`'s socket.
fn mayi(dir: &std::path::Path, args: &[&str]) -> (Option<i32>, String, String) {
    let Output { status, stdout, stderr } = Command::new(env!("CARGO_BIN_EXE_mayi"))
        .args(args)
        .env("MAYI_SOCKET", dir.join("mayi.sock"))
        .env("MAYI_HOME", dir)
        .env("MAYI_CONFIG", dir.join("requester.json"))
        .env("MAYI_WAIT", "10")
        .env("MAYI_TIMEOUT", "10")
        .env_remove("MAYI_AGENT")
        .env_remove("MAYI_SESSION")
        .output()
        .unwrap();
    (status.code(), String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned())
}

fn run(dir: &std::path::Path, secret: &str, reason: &str) -> (Option<i32>, String, String) {
    mayi(dir, &["run", "-s", secret, "-r", reason, "--", "sh", "-c", "printf ran"])
}

#[test]
fn a_request_that_cannot_work_is_64_and_says_what_to_do() {
    let device = device();
    let dir = device.dir.path();
    let logged = || device.server.broker().vault().audit_tail(100).unwrap().len();

    let (code, out, err) = run(dir, "TOKN", "a test");
    assert_eq!((code, out.as_str()), (Some(64), ""), "{err}");
    assert_eq!(err, "mayi: no secret named TOKN (did you mean TOKEN? see `mayi list`)\n");

    let (code, _, err) = run(dir, "X=TOKEN/nofield", "a test");
    assert_eq!(code, Some(64), "{err}");
    assert_eq!(err, "mayi: secret TOKEN has no field nofield (it has: value)\n");

    let (code, _, err) = run(dir, "P=github/password", "a test");
    assert_eq!(code, Some(64), "{err}");
    assert!(err.starts_with("mayi: github is a login"), "{err}");

    // No reason: refused here, before the device hears of it.
    let before = logged();
    let (code, _, err) = run(dir, "TOKEN", "  ");
    assert_eq!(code, Some(64), "{err}");
    assert!(err.starts_with("mayi: a reason is required"), "{err}");
    assert_eq!(logged(), before, "no device was asked");
    let (code, _, err) = mayi(dir, &["fill", "github", "-r", ""]);
    assert_eq!(code, Some(64), "{err}");
    assert!(err.starts_with("mayi: a reason is required"), "{err}");

    assert_eq!(device.owner.asked.load(Ordering::SeqCst), 0, "nobody was asked");
}

#[test]
fn the_owner_saying_no_is_77_and_said_once() {
    let device = device();
    let (code, out, err) = run(device.dir.path(), "TOKEN", "a test");
    assert_eq!((code, out.as_str()), (Some(77), ""), "{err}");
    assert_eq!(err, "mayi: denied by the user\n");
    assert_eq!(device.server.broker().vault().audit_tail(1).unwrap()[0].outcome, "denied: denied by the user");

    device.owner.allow.store(true, Ordering::SeqCst);
    let (code, out, err) = run(device.dir.path(), "TOKEN", "a test");
    assert_eq!((code, out.as_str(), err.as_str()), (Some(0), "ran", ""));
}

#[test]
fn bad_arguments_are_64_with_a_mayi_line() {
    let device = device();
    let dir = device.dir.path();
    let (code, _, err) = mayi(dir, &["run", "-s", "TOKEN", "-r", "a test", "printf", "hi"]);
    assert_eq!(code, Some(64), "{err}");
    assert!(err.starts_with("mayi: unexpected argument 'printf' found"), "{err}");
    assert!(err.ends_with("mayi: put the command after `--`: mayi run [OPTIONS] -- printf …\n"), "{err}");

    for args in [
        &["run", "-s", "TOKEN", "--", "true"][..],
        &["run", "-s", "TOKEN", "-r", "a test"],
        &["run", "-s", "TOKEN", "-r", "a test", "--wait", "soon", "--", "true"],
        &["nope"],
        &[],
    ] {
        let (code, _, err) = mayi(dir, args);
        assert_eq!(code, Some(64), "{args:?}: {err}");
        assert!(err.lines().any(|l| l.starts_with("mayi: ")), "{args:?}: {err}");
    }
    let (code, out, _) = mayi(dir, &["run", "--help"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("Exit codes:") && out.contains("77   Denied"), "{out}");
    assert_eq!(mayi(dir, &["--version"]).0, Some(0));
    assert_eq!(device.owner.asked.load(Ordering::SeqCst), 0);
}

/// A device that answers every run with `reply`, as written.
fn device_answering(reply: &'static str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("mayi.sock")).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                while let Ok(Some(msg)) = read_frame::<_, ClientMsg>(&mut stream) {
                    match msg {
                        ClientMsg::Peers => {
                            let peers = ServerMsg::Peers { devices: vec![], sender: None, sender_active: false };
                            write_frame(&mut writer, &peers).unwrap();
                        }
                        ClientMsg::Run(_) => {
                            let reply: serde_json::Value = serde_json::from_str(reply).unwrap();
                            write_frame(&mut writer, &reply).unwrap();
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    dir
}

#[test]
fn an_older_device_s_refusal_is_a_denial_as_before() {
    let old = device_answering(r#"{"type":"denied","reason":"no such secret: NOPE"}"#);
    let (code, _, err) = run(old.path(), "NOPE", "a test");
    assert_eq!(code, Some(77), "{err}");
    assert_eq!(err, "mayi: denied: no such secret: NOPE\n");

    let busy = device_answering(r#"{"type":"denied","reason":"could not write the audit log: disk full","kind":"unavailable"}"#);
    let (code, _, err) = run(busy.path(), "TOKEN", "a test");
    assert_eq!(code, Some(69), "{err}");
    assert_eq!(err, "mayi: could not write the audit log: disk full\n");
}
