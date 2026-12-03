//! `mayi run` interrupted while its command runs: the signal is passed on,
//! the command ends (killed if it ignores it), the device hears that it
//! finished, and mayi exits with the command's code. Interrupted while the
//! request waits for an answer, mayi ends at once and the request is
//! withdrawn, as before.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mayi_core::broker::{Approval, Broker, Notice, Prompt, Ui};
use mayi_core::grants::GrantScope;
use mayi_core::hardware::SoftwareKeys;
use mayi_core::model::{Destination, Level, NewItem};
use mayi_core::policy::Rules;
use mayi_core::server::Server;
use mayi_core::vault::Vault;
use zeroize::Zeroizing;

/// Allows each request when told to, else waits until it is withdrawn.
#[derive(Default)]
struct Owner {
    allow: AtomicBool,
    asked: AtomicUsize,
    last_run: AtomicU64,
    withdrawn: Mutex<HashSet<u64>>,
    finished: Mutex<Vec<Option<i32>>>,
}

impl Ui for Owner {
    fn approve(&self, prompt: &Prompt) -> Approval {
        self.last_run.store(prompt.run_id, Ordering::SeqCst);
        self.asked.fetch_add(1, Ordering::SeqCst);
        loop {
            if self.allow.load(Ordering::SeqCst) {
                return Approval::Allow(GrantScope::Once);
            }
            if self.withdrawn.lock().unwrap().contains(&prompt.run_id) {
                return Approval::Deny;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    fn withdraw(&self, run_id: u64) {
        self.withdrawn.lock().unwrap().insert(run_id);
    }
    fn notify(&self, _: &Notice) {}
    fn finished(&self, _: u64, exit: Option<i32>) {
        self.finished.lock().unwrap().push(exit);
    }
}

struct Device {
    dir: tempfile::TempDir,
    owner: Arc<Owner>,
    server: Arc<Server>,
}

/// A vault device on this machine's socket, with TOKEN at level 3.
fn device(allow: bool) -> Device {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::create(&dir.path().join("v.db"), Arc::new(SoftwareKeys::generate(|_| true)), "dev").unwrap();
    vault
        .put(NewItem {
            name: "TOKEN".into(),
            level: Level::Approve,
            values: [("value".to_string(), Zeroizing::new("s3cret".to_string()))].into_iter().collect(),
            allow: vec![],
            max_grant_secs: 0,
            destination: Destination::Command,
            sites: vec![],
            tags: vec![],
        })
        .unwrap();
    let owner = Arc::new(Owner { allow: AtomicBool::new(allow), ..Owner::default() });
    let server = Server::new(Broker::new(vault, owner.clone(), Rules::default()));
    let listener = Server::bind(&dir.path().join("mayi.sock")).unwrap();
    thread::spawn({
        let server = server.clone();
        move || server.serve(listener)
    });
    Device { dir, owner, server }
}

impl Device {
    /// Where the command writes its pid once it runs.
    fn pid_file(&self) -> PathBuf {
        self.dir.path().join("pid")
    }

    /// The real CLI running `script` with TOKEN, its stdin not a terminal.
    /// `$1` in the script is [`Device::pid_file`].
    fn run(&self, script: &str, grace_ms: u64) -> Child {
        self.run_with(script, grace_ms, Stdio::null(), false)
    }

    fn run_with(&self, script: &str, grace_ms: u64, stdin: Stdio, own_group: bool) -> Child {
        use std::os::unix::process::CommandExt;
        let dir = self.dir.path();
        let pid_file = self.pid_file();
        let mut command = Command::new(env!("CARGO_BIN_EXE_mayi"));
        command
            .args(["run", "-s", "TOKEN", "-r", "a test", "--", "sh", "-c", script, "sh"])
            .arg(&pid_file)
            .env("MAYI_SOCKET", dir.join("mayi.sock"))
            .env("MAYI_HOME", dir)
            .env("MAYI_CONFIG", dir.join("requester.json"))
            .env("MAYI_WAIT", "10")
            .env("MAYI_TIMEOUT", "10")
            .env("MAYI_TEST_STOP_GRACE_MS", grace_ms.to_string())
            .env_remove("MAYI_AGENT")
            .env_remove("MAYI_SESSION")
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if own_group {
            command.process_group(0);
        }
        command.spawn().unwrap()
    }

    /// The command's pid, once it runs.
    fn command_pid(&self) -> libc::pid_t {
        let path = self.pid_file();
        eventually("the command runs", Duration::from_secs(10), || {
            std::fs::read_to_string(&path).is_ok_and(|s| s.ends_with('\n'))
        });
        std::fs::read_to_string(&path).unwrap().trim().parse().unwrap()
    }

    /// What the device heard of how the run ended.
    fn finished(&self) -> Option<i32> {
        eventually("the device hears the run ended", Duration::from_secs(5), || {
            !self.owner.finished.lock().unwrap().is_empty()
        });
        self.owner.finished.lock().unwrap()[0]
    }
}

fn eventually(what: &str, within: Duration, check: impl Fn() -> bool) {
    let until = Instant::now() + within;
    while !check() {
        assert!(Instant::now() < until, "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn signal(pid: u32, signal: libc::c_int) {
    // SAFETY: plain syscall.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, signal) }, 0, "{}", std::io::Error::last_os_error());
}

fn alive(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// mayi's exit, within `within`.
fn ends(child: Child, within: Duration) -> (std::process::ExitStatus, String, String) {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(child.wait_with_output().unwrap()));
    let Output { status, stdout, stderr } = rx.recv_timeout(within).expect("mayi ends");
    (status, String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned())
}

const SLEEP: &str = "echo $$ > \"$1\"; exec sleep 300";

#[test]
fn sigterm_stops_the_command_and_mayi_reports_it_ended() {
    let device = device(true);
    let mayi = device.run(SLEEP, 10_000);
    let command = device.command_pid();
    signal(mayi.id(), libc::SIGTERM);
    let (status, _, err) = ends(mayi, Duration::from_secs(5));
    assert_eq!(status.code(), Some(143), "{err}");
    assert!(!alive(command), "the command is gone");
    assert_eq!(device.finished(), Some(143), "the device saw the run end");
}

#[test]
fn sigint_stops_the_command_and_mayi_reports_it_ended() {
    let device = device(true);
    let mayi = device.run(SLEEP, 10_000);
    let command = device.command_pid();
    signal(mayi.id(), libc::SIGINT);
    let (status, _, err) = ends(mayi, Duration::from_secs(5));
    assert_eq!(status.code(), Some(130), "{err}");
    assert!(!alive(command), "the command is gone");
    assert_eq!(device.finished(), Some(130));
}

#[test]
fn a_command_that_ignores_sigterm_is_killed_after_the_grace_period() {
    let device = device(true);
    let mayi = device.run(&format!("trap '' TERM; {SLEEP}"), 1500);
    let command = device.command_pid();
    let sent = Instant::now();
    signal(mayi.id(), libc::SIGTERM);
    thread::sleep(Duration::from_millis(300));
    assert!(alive(command), "not killed before the grace period");
    let (status, _, err) = ends(mayi, Duration::from_secs(10));
    assert!(sent.elapsed() >= Duration::from_millis(1500), "{:?}", sent.elapsed());
    assert_eq!(status.code(), Some(137), "{err}");
    assert!(!alive(command), "the command is gone");
    assert_eq!(device.finished(), Some(137));
}

#[test]
fn a_second_signal_kills_the_command_at_once() {
    let device = device(true);
    let mayi = device.run(&format!("trap '' TERM INT; {SLEEP}"), 60_000);
    let command = device.command_pid();
    signal(mayi.id(), libc::SIGTERM);
    thread::sleep(Duration::from_millis(300));
    assert!(alive(command));
    signal(mayi.id(), libc::SIGINT);
    let (status, _, err) = ends(mayi, Duration::from_secs(5));
    assert_eq!(status.code(), Some(137), "{err}");
    assert!(!alive(command), "the command is gone");
    assert_eq!(device.finished(), Some(137));
}

/// The user's Stop goes the same way: a command that ignores it is killed.
#[test]
fn a_command_that_ignores_stop_is_killed_after_the_grace_period() {
    let device = device(true);
    let mayi = device.run(&format!("trap '' TERM; {SLEEP}"), 500);
    let command = device.command_pid();
    assert!(device.server.stop(device.owner.last_run.load(Ordering::SeqCst)));
    let (status, _, err) = ends(mayi, Duration::from_secs(10));
    assert_eq!(status.code(), Some(137), "{err}");
    assert_eq!(err, "mayi: the command was stopped by the user\n");
    assert!(!alive(command), "the command is gone");
    assert_eq!(device.finished(), Some(137));
}

#[test]
fn a_signal_before_the_answer_ends_mayi_at_once_and_withdraws_the_request() {
    use std::os::unix::process::ExitStatusExt;
    let device = device(false);
    let mayi = device.run(SLEEP, 10_000);
    eventually("the owner is asked", Duration::from_secs(10), || device.owner.asked.load(Ordering::SeqCst) == 1);
    signal(mayi.id(), libc::SIGTERM);
    let (status, _, _) = ends(mayi, Duration::from_secs(2));
    assert_eq!(status.signal(), Some(libc::SIGTERM), "ended by the signal, as before");
    let run = device.owner.last_run.load(Ordering::SeqCst);
    eventually("the request is withdrawn", Duration::from_secs(5), || {
        device.owner.withdrawn.lock().unwrap().contains(&run)
    });
    assert!(!device.pid_file().exists(), "the command never ran");
}

/// At a terminal the command shares mayi's process group, and Ctrl-C reaches
/// both: mayi does not send it again, so a program that counts Ctrl-Cs sees
/// one, and both carry on. SIGTERM, sent to mayi alone, is passed on.
#[test]
fn at_a_terminal_ctrl_c_reaches_the_command_once() {
    let device = device(true);
    let (_master, terminal) = terminal();
    let counted = device.dir.path().join("ints");
    let script = format!("trap 'echo int >> {}' INT; echo $$ > \"$1\"; while :; do sleep 0.1; done", counted.display());
    // mayi leads its own group, as a shell's job does.
    let mut mayi = device.run_with(&script, 10_000, terminal.into(), true);
    let command = device.command_pid();
    // SAFETY: plain syscall, to the group mayi leads, as a terminal does.
    assert_eq!(unsafe { libc::kill(-(mayi.id() as libc::pid_t), libc::SIGINT) }, 0);
    eventually("the command handles Ctrl-C", Duration::from_secs(5), || counted.exists());
    thread::sleep(Duration::from_millis(500));
    assert_eq!(std::fs::read_to_string(&counted).unwrap(), "int\n", "one Ctrl-C, seen once");
    assert!(alive(command) && mayi.try_wait().unwrap().is_none(), "both carry on");

    signal(mayi.id(), libc::SIGTERM);
    let (status, _, err) = ends(mayi, Duration::from_secs(5));
    assert_eq!(status.code(), Some(143), "{err}");
    assert!(!alive(command), "the command is gone");
    assert_eq!(device.finished(), Some(143));
}

/// A pseudo-terminal: its master, to keep open, and its other end.
fn terminal() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    // SAFETY: plain calls on the descriptor opened here; ptsname's buffer is
    // copied before anything else can call it.
    unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(master >= 0, "{}", std::io::Error::last_os_error());
        assert_eq!(libc::grantpt(master), 0);
        assert_eq!(libc::unlockpt(master), 0);
        let name = std::ffi::CStr::from_ptr(libc::ptsname(master)).to_str().unwrap().to_string();
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(Path::new(&name))
            .unwrap();
        (std::fs::File::from_raw_fd(master), other)
    }
}
