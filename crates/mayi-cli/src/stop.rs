//! Stopping the command of `mayi run`, when mayi is interrupted (SIGINT,
//! SIGTERM, SIGHUP) or the user presses Stop on their device.
//!
//! mayi does not die first and leave the command running with the secret:
//! it passes the request on and carries on until the command has ended, so
//! that its output is still masked, the device hears that it finished, and
//! mayi exits with its code. A command still running [`GRACE`] after being
//! asked to stop, or when asked again, is killed.
//!
//! The signal handler only writes the signal's number to a socket; a thread
//! reads it and does the rest.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use std::{mem, ptr, thread};

/// What stops mayi, and so the command.
const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// How long the command has to end once asked to stop, before it is killed.
/// As `docker stop`'s: long enough for a clean exit, and short enough that
/// whoever stopped mayi has usually not given up on it yet and killed it
/// (systemd waits 90 seconds, Kubernetes 30).
const GRACE: Duration = Duration::from_secs(10);

/// On the wake-up socket, the user's Stop; any other byte is a signal.
const STOP: u8 = 0;

/// The sending end of the wake-up socket while signals are caught, else -1.
static WAKE: AtomicI32 = AtomicI32::new(-1);

#[cfg(target_os = "linux")]
use libc::__errno_location as errno_location;
#[cfg(not(target_os = "linux"))]
use libc::__error as errno_location;

extern "C" fn on_signal(signal: libc::c_int) {
    // Async-signal-safe only: one write(2), leaving errno as it was.
    let fd = WAKE.load(Ordering::SeqCst);
    if fd < 0 {
        return;
    }
    let byte = signal as u8;
    // SAFETY: writes one byte from the stack; errno is this thread's own.
    unsafe {
        let errno = *errno_location();
        libc::write(fd, (&byte as *const u8).cast(), 1);
        *errno_location() = errno;
    }
}

/// Whom to signal: the command, or its process group as a negative number.
/// `None` once mayi is about to reap it, so that a signal never reaches a
/// process that took its pid.
type Target = Arc<Mutex<Option<libc::pid_t>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What stops mayi while its command runs, passed on to the command.
pub struct Stopper {
    wake: UnixStream,
    /// The receiving end, until the command starts.
    woken: Option<UnixStream>,
    target: Target,
    pid: libc::pid_t,
    caught: Vec<libc::c_int>,
}

impl Stopper {
    /// From now on SIGINT, SIGTERM and SIGHUP no longer end mayi: they are
    /// kept for the command about to start. Until then, while the request
    /// waits for an answer, they end mayi at once, which withdraws it.
    pub fn catch() -> io::Result<Self> {
        let (wake, woken) = UnixStream::pair()?;
        // The handler must never block.
        wake.set_nonblocking(true)?;
        WAKE.store(wake.as_raw_fd(), Ordering::SeqCst);
        let mut caught = Vec::new();
        for signal in SIGNALS {
            // SAFETY: sigaction reads and fills structs owned here; the
            // handler is async-signal-safe.
            unsafe {
                let mut old: libc::sigaction = mem::zeroed();
                // An ignored signal (`nohup`) stays ignored, by the command too.
                if libc::sigaction(signal, ptr::null(), &mut old) != 0 || old.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let mut action: libc::sigaction = mem::zeroed();
                action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                action.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(signal, &action, ptr::null_mut()) == 0 {
                    caught.push(signal);
                }
            }
        }
        Ok(Self { wake, woken: Some(woken), target: Arc::new(Mutex::new(None)), pid: 0, caught })
    }

    /// Stops the command as the user's Stop does; from any thread.
    pub fn on_stop(&self) -> io::Result<impl Fn() + Send + 'static> {
        let wake = self.wake.try_clone()?;
        Ok(move || {
            let _ = (&wake).write(&[STOP]);
        })
    }

    /// The command started as `pid`, leading its own process group if
    /// `own_group`: from now on what stops mayi stops it.
    ///
    /// In its own group (stdin not a terminal) nothing else reaches the
    /// command, so each signal is passed on, to the whole group: what the
    /// command started gets it too, and a harness that kills mayi's group
    /// does not reach it twice. Sharing mayi's group, at a terminal, Ctrl-C
    /// (SIGINT) and a hangup (SIGHUP) already reach the command from the
    /// terminal; sending them again would count twice in a program that
    /// counts them (one Ctrl-C cancels a line in a REPL, two quit it), so
    /// only SIGTERM, which is sent to mayi alone, is passed on, to the
    /// command alone. The user's Stop is SIGTERM in both cases.
    ///
    /// Once one has been passed on, the next request or [`GRACE`] without
    /// the command ending kills it (the group) with SIGKILL.
    pub fn watch(&mut self, pid: libc::pid_t, own_group: bool) {
        self.pid = pid;
        *lock(&self.target) = Some(if own_group { -pid } else { pid });
        let Some(woken) = self.woken.take() else { return };
        let target = self.target.clone();
        thread::spawn(move || forward(woken, &target, own_group, grace()));
    }

    /// Waits until the command has ended, leaving it to be reaped: until
    /// [`Stopper::done`] its pid and group cannot go to another process, so
    /// what it left running in its group, which may still hold its output
    /// open, can still be stopped.
    pub fn ended(&self) {
        loop {
            // SAFETY: waitid fills `info`, owned here, and reaps nothing.
            let mut info: libc::siginfo_t = unsafe { mem::zeroed() };
            let flags = libc::WEXITED | libc::WNOWAIT;
            if unsafe { libc::waitid(libc::P_PID, self.pid as libc::id_t, &mut info, flags) } == 0 {
                return;
            }
            // Should it fail otherwise, `Child::wait` still waits, after `done`.
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return;
            }
        }
    }

    /// The command has ended and its output is in: nothing more is passed
    /// on, and it can be reaped.
    pub fn done(&self) {
        *lock(&self.target) = None;
    }
}

impl Drop for Stopper {
    /// The signals end mayi at once again.
    fn drop(&mut self) {
        self.done();
        for &signal in &self.caught {
            // SAFETY: restores the default action.
            unsafe { libc::signal(signal, libc::SIG_DFL) };
        }
        WAKE.store(-1, Ordering::SeqCst);
    }
}

/// [`GRACE`], or in a debug build `MAYI_TEST_STOP_GRACE_MS`, for the tests.
fn grace() -> Duration {
    if cfg!(debug_assertions) {
        if let Some(ms) = std::env::var("MAYI_TEST_STOP_GRACE_MS").ok().and_then(|ms| ms.parse().ok()) {
            return Duration::from_millis(ms);
        }
    }
    GRACE
}

/// Passes what `woken` receives on to the command; see [`Stopper::watch`].
fn forward(mut woken: UnixStream, target: &Mutex<Option<libc::pid_t>>, own_group: bool, grace: Duration) {
    // When the command was first asked to stop, until it is killed.
    let mut asked: Option<Instant> = None;
    let mut killed = false;
    let mut byte = [0u8; 1];
    loop {
        let left = asked
            .filter(|_| !killed)
            .map(|at| (at + grace).saturating_duration_since(Instant::now()).max(Duration::from_millis(1)));
        let _ = woken.set_read_timeout(left);
        let signal = match woken.read(&mut byte) {
            Ok(0) => return,
            // Asked again.
            Ok(_) if asked.is_some() => libc::SIGKILL,
            Ok(_) if byte[0] == STOP => libc::SIGTERM,
            Ok(_) => match libc::c_int::from(byte[0]) {
                // From the terminal, which sent it to the command too.
                libc::SIGINT | libc::SIGHUP if !own_group => continue,
                signal => signal,
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // The grace period is over.
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => libc::SIGKILL,
            Err(_) => return,
        };
        if let Some(pid) = *lock(target) {
            // SAFETY: plain syscall. Under the lock the command is not yet
            // reaped, so `pid` is still its own (or its group's).
            unsafe { libc::kill(pid, signal) };
        }
        if signal == libc::SIGKILL {
            killed = true;
        } else {
            asked.get_or_insert_with(Instant::now);
        }
    }
}

/// Has the kernel kill the command if mayi dies without stopping it, as it
/// does when killed with SIGKILL, which cannot be caught. Linux only: other
/// systems have no such thing, and there the command outlives such a mayi.
pub fn die_with_mayi(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let mayi = std::process::id() as libc::pid_t;
        // SAFETY: between fork and exec: prctl and getppid are
        // async-signal-safe, and nothing allocates.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // mayi died before that took effect.
                if libc::getppid() != mayi {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = command;
}
