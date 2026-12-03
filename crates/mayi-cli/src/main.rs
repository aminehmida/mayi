//! `mayi`: the requester. Asks a vault device for secrets and runs a command
//! with them. Stores no secret: only, once paired with a device on another
//! machine, its own tunnel key and where to find that device.

mod aws;
mod browser;
mod cdp;
mod config;
mod fill;
mod mask;
mod program;
mod reach;
mod session;
mod stop;

use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Parser, Subcommand};
use mayi_proto::noise::{self, PairingToken, MODE_PAIRING};
use mayi_proto::{
    read_frame, write_frame, Binding, ClientMsg, RefusalKind, RunRequest, SecretInfo, ServerMsg, DEFAULT_FIELD,
};

use config::{Config, Device};
use mask::Masker;

/// Exit codes for failures of mayi itself, as opposed to the command's own.
/// Each failure prints `mayi: ` and why on stderr (see `main`).
const EXIT_USAGE: u8 = 64;
const EXIT_UNAVAILABLE: u8 = 69;
const EXIT_TIMEOUT: u8 = 75;
const EXIT_DENIED: u8 = 77;

type Failure = (u8, String);

/// For `mayi run --help`: telling mayi's own failures from the command's.
const RUN_EXIT_CODES: &str = "\
Exit codes:
  The command's own, unless mayi itself failed. Then the command did not run, stderr has a line
  starting with `mayi:` that says why, and the code is one of:
    64   Bad arguments, or a request that cannot work: no secret or field of that name (`mayi list`
         shows them), no reason, a login given to `mayi run`. Fix the command.
    69   No device could be reached, or this machine is not paired; or the device could not do it
         now (its audit log, AWS unreachable, an AWS sign-in that ended). The message says what to do.
    75   Nobody answered in time (--timeout).
    77   Denied: by the user, by a failed fingerprint check, or by this machine's ACL. Final.
    127  The program was not found, or could not be started.
  Other `mayi:` lines are not failures. `mayi: asked …`, `mayi: also asked …` and `mayi: waiting for
  your devices …` report progress. `mayi: the command was stopped by the user` comes after a command
  that ran until the user pressed Stop; the code is the command's own (usually 143).
  Interrupted (SIGINT, SIGTERM, SIGHUP) while the command runs, mayi passes the signal on (at a
  terminal, Ctrl-C and hangups reach the command directly), waits for it and exits with its code
  (143 if SIGTERM ended it). A command still running 10s after a signal mayi passed on or Stop, or
  at a second one, is killed (137). Interrupted before, mayi ends at once and the request is
  withdrawn.";

/// For `mayi fill --help`.
const FILL_EXIT_CODES: &str = "\
Exit codes:
    0    Typed and submitted. Look at the page: it may ask for more.
    64   Bad arguments, no login of that name (`mayi list` shows them), no reason, or a secret that
         is not a login.
    65   The page cannot be filled: no sign-in field, another website, a refused form, or the page
         changed.
    69   No browser or no device could be reached; or the device could not do it now.
    75   Nobody answered in time (--timeout).
    77   Denied: by the user, by a failed fingerprint check, or by this machine's ACL; or the user
         pressed Stop.
  Each failure prints a line starting with `mayi:` on stderr that says why.";

#[derive(Parser)]
#[command(name = "mayi", version, about = "Use secrets in commands without seeing them")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command with secrets injected as environment variables
    #[command(after_help = RUN_EXIT_CODES)]
    Run {
        /// Secret to inject: ENV=NAME, ENV=NAME/FIELD, or NAME (same env name)
        #[arg(short, long = "secret", value_name = "ENV=NAME[/FIELD]", required_unless_present = "aws")]
        secrets: Vec<String>,
        /// A profile of an AWS sign-in, as `mayi list` shows it: its role's
        /// credentials go into AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and
        /// AWS_SESSION_TOKEN
        #[arg(long, value_name = "NAME/PROFILE")]
        aws: Option<String>,
        /// Why the secrets are needed; shown to the user and logged
        #[arg(short, long)]
        reason: String,
        /// Name of the requesting agent
        #[arg(long, env = "MAYI_AGENT")]
        agent: Option<String>,
        /// Identifier of the agent session
        #[arg(long, env = "MAYI_SESSION")]
        session: Option<String>,
        /// Seconds to keep trying your devices until one takes the request
        #[arg(long, env = "MAYI_WAIT", default_value_t = 3600)]
        wait: u64,
        /// Seconds to wait for your answer once a device has the request
        #[arg(long, env = "MAYI_TIMEOUT", default_value_t = 900)]
        timeout: u64,
        /// Skip the vault device on this machine and use a paired one
        #[arg(long)]
        remote: bool,
        /// The command to run, after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// List the names and levels of available secrets
    List {
        /// Skip the vault device on this machine and use a paired one
        #[arg(long)]
        remote: bool,
    },
    /// Pair this machine with a vault device on another machine
    Pair {
        /// The pairing token shown by the vault device, or `-` to read it from stdin
        token: String,
        /// What to call this machine on the vault device
        #[arg(long)]
        name: Option<String>,
    },
    /// List the vault devices this machine is paired with
    Devices,
    /// Type a login into the sign-in page open in your browser, then press Enter
    ///
    /// Reads the page's address from the browser over its debugging port,
    /// asks the vault device, and types the username, password or two-factor
    /// code that the page asks for. Nothing typed is printed. Run it again on
    /// each page of a sign-in that asks for more.
    #[command(after_help = FILL_EXIT_CODES)]
    Fill {
        /// The login to use, as `mayi list` shows it
        login: String,
        /// Why you are signing in; shown to the user and logged
        #[arg(short, long)]
        reason: String,
        /// The browser's debugging port or profile folder [default: 127.0.0.1:9222, then known profiles]
        #[arg(long, env = "MAYI_BROWSER")]
        browser: Option<String>,
        /// Fill the tab whose address or title contains this text, rather than
        /// the most recent tab on one of the login's websites
        #[arg(long)]
        tab: Option<String>,
        /// Click this element to submit, rather than pressing Enter
        #[arg(long, value_name = "CSS")]
        submit_selector: Option<String>,
        /// CSS selector of the username field, if it is not found
        #[arg(long, value_name = "CSS")]
        username_selector: Option<String>,
        /// CSS selector of the password field, if it is not found
        #[arg(long, value_name = "CSS")]
        password_selector: Option<String>,
        /// CSS selector of the two-factor code field, if it is not found
        #[arg(long, value_name = "CSS")]
        code_selector: Option<String>,
        #[arg(long, env = "MAYI_AGENT")]
        agent: Option<String>,
        #[arg(long, env = "MAYI_SESSION")]
        session: Option<String>,
        /// Seconds to keep trying your devices until one takes the request;
        /// shorter than for `run`, as sign-in pages go stale
        #[arg(long, env = "MAYI_WAIT", default_value_t = 600)]
        wait: u64,
        /// Seconds to wait for your answer once a device has the request
        #[arg(long, env = "MAYI_TIMEOUT", default_value_t = 900)]
        timeout: u64,
        /// Skip the vault device on this machine and use a paired one
        #[arg(long)]
        remote: bool,
    },
    /// AWS sign-ins in Mayi, for the AWS CLI, Terraform and the SDKs
    Aws {
        #[command(subcommand)]
        command: AwsCmd,
    },
    /// Start a Chrome for your agent, with a debugging port mayi fill can use
    Browser {
        /// Debugging port to listen on, on this machine only
        #[arg(long, default_value_t = 9222)]
        port: u16,
        /// Run without a window
        #[arg(long)]
        headless: bool,
    },
}

#[derive(Subcommand)]
enum AwsCmd {
    /// Add an AWS CLI profile for each profile of your AWS sign-ins in Mayi
    ///
    /// Each is named NAME-PROFILE (`aws --profile acme-production-ro`) and
    /// gets its credentials from Mayi, asking according to the profile's
    /// level. Also removes the sign-ins the AWS CLI saved in plain files for
    /// the same portals, which any program could read.
    Setup {
        /// Leave the AWS CLI's saved sign-ins in place
        #[arg(long)]
        keep_cli_sign_ins: bool,
        /// Skip the vault device on this machine and use a paired one
        #[arg(long)]
        remote: bool,
    },
    /// Print the credentials of NAME/PROFILE for the AWS CLI
    /// (`credential_process`, as `mayi aws setup` writes it)
    Credentials {
        /// The profile, as `mayi list` shows it
        target: String,
        #[arg(long, env = "MAYI_WAIT", default_value_t = 3600)]
        wait: u64,
        #[arg(long, env = "MAYI_TIMEOUT", default_value_t = 900)]
        timeout: u64,
        /// Skip the vault device on this machine and use a paired one
        #[arg(long)]
        remote: bool,
    },
}

/// An open conversation with a vault device, local or through a tunnel.
struct Channel {
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
}

fn parse_binding(spec: &str) -> Result<Binding, String> {
    let (env, source) = spec.split_once('=').unwrap_or((spec, spec));
    let (item, field) = source.split_once('/').unwrap_or((source, DEFAULT_FIELD));
    let valid_env = env.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && env.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_env {
        return Err(format!("{spec:?}: {env:?} is not a valid environment variable name"));
    }
    if item.is_empty() || field.is_empty() {
        return Err(format!("{spec:?}: expected ENV=NAME[/FIELD]"));
    }
    Ok(Binding { env: env.into(), item: item.into(), field: field.into() })
}

/// The reason the owner reads before deciding: none is refused here, before
/// any device is asked.
fn check_reason(reason: &str) -> Result<(), Failure> {
    if reason.trim().is_empty() {
        return Err((
            EXIT_USAGE,
            "a reason is required: say with -r, in one sentence, what you are doing and why it needs the secret".into(),
        ));
    }
    Ok(())
}

/// A device's refusal as mayi's exit code and message. Only a denial is
/// final; a device too old to say which kind sends none, read as a denial.
fn refused(kind: RefusalKind, reason: String) -> Failure {
    match kind {
        RefusalKind::Invalid => (EXIT_USAGE, reason),
        RefusalKind::Unavailable => (EXIT_UNAVAILABLE, reason),
        // "denied by the user" says it already.
        RefusalKind::Denied if reason.starts_with("denied") => (EXIT_DENIED, reason),
        RefusalKind::Denied => (EXIT_DENIED, format!("denied: {reason}")),
    }
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for its length and gethostname NUL-terminates
    // within it or fails.
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) } == 0;
    if !ok {
        return String::new();
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(0);
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

/// Copies `from` to `to`, masking secret values on the way.
fn pump(mut from: impl Read, mut to: impl Write, mut masker: Masker) {
    let mut buf = [0u8; 8192];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let out = masker.feed(&buf[..n]);
                if to.write_all(&out).and_then(|()| to.flush()).is_err() {
                    return;
                }
            }
        }
    }
    let _ = to.write_all(&masker.finish());
    let _ = to.flush();
}

/// Reads the device's messages on a thread, so the caller can stop waiting.
fn replies(mut reader: Box<dyn Read + Send>) -> mpsc::Receiver<ServerMsg> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        while let Ok(Some(msg)) = read_frame::<_, ServerMsg>(&mut reader) {
            if tx.send(msg).is_err() {
                break;
            }
        }
    });
    rx
}

/// The agent and session to report, as given or as found: without a session
/// from the agent, its own process is the session (see `session.rs`).
fn requester_identity(agent: Option<String>, session: Option<String>) -> (String, String) {
    let agent = agent.unwrap_or_else(|| {
        if std::env::var_os("CLAUDECODE").is_some() {
            "claude-code".into()
        } else {
            session::default_agent().unwrap_or_else(|| "unknown".into())
        }
    });
    let session = session.unwrap_or_else(session::default_session);
    (agent, session)
}

/// How long to look for a device, and then to wait for an answer.
#[derive(Clone, Copy)]
pub struct Patience {
    pub wait: Duration,
    pub timeout: Duration,
}

impl Patience {
    fn secs(wait: u64, timeout: u64) -> Self {
        Self { wait: Duration::from_secs(wait), timeout: Duration::from_secs(timeout) }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    secrets: Vec<String>,
    aws_profile: Option<String>,
    reason: String,
    agent: Option<String>,
    session: Option<String>,
    patience: Patience,
    remote: bool,
    command: Vec<String>,
) -> Result<u8, Failure> {
    check_reason(&reason)?;
    let mut bindings = secrets
        .iter()
        .map(|s| parse_binding(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| (EXIT_USAGE, e))?;
    if let Some(target) = &aws_profile {
        bindings.extend(aws::bindings(target)?);
    }
    let (agent, session) = requester_identity(agent, session);
    // Looked up here, outside the working folder and temporary folders, and
    // run from exactly this path, which the owner is shown.
    let cwd = std::env::current_dir().map_err(|e| (EXIT_USAGE, format!("cannot read the working folder: {e}")))?;
    let path = program::path_var();
    let dirs = program::search_dirs(path.as_deref(), &cwd);
    let program_path = program::locate(&command[0], &cwd, &dirs, path.as_deref()).map_err(|e| (127, e))?;
    let program_shown = program_path
        .to_str()
        .ok_or_else(|| (127, format!("cannot run {}: its path is not valid UTF-8", program_path.display())))?
        .to_string();
    let request = RunRequest {
        bindings,
        argv: command.clone(),
        cwd: cwd.display().to_string(),
        reason,
        agent,
        session,
        host: hostname(),
        site: None,
        program: Some(program_shown),
    };

    let reach::Answer { reply, replies, mut writer } =
        reach::ask(&request, remote, patience.wait, patience.timeout)?;
    let env = match reply {
        ServerMsg::Released { env, .. } => env,
        ServerMsg::Denied { reason, kind } => return Err(refused(kind, reason)),
        _ => return Err((EXIT_UNAVAILABLE, "unexpected reply from the vault device".into())),
    };

    let mut child_cmd = Command::new(&program_path);
    child_cmd.arg0(&command[0]).args(&command[1..]);
    for (key, _) in std::env::vars_os().filter(|(key, _)| program::dropped(key)) {
        child_cmd.env_remove(key);
    }
    if aws_profile.is_some() {
        for key in aws::OVERRIDING {
            child_cmd.env_remove(key);
        }
    }
    child_cmd
        .env("PATH", program::search_path(&dirs))
        .envs(&env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // With its own process group, Stop reaches the command's children too.
    // An interactive command must stay in the terminal's foreground group.
    let own_group = !io::stdin().is_terminal();
    if own_group {
        child_cmd.process_group(0);
    }
    stop::die_with_mayi(&mut child_cmd);
    let cannot_run = |e: io::Error| (127, format!("cannot run {}: {e}", command[0]));
    // From here SIGINT, SIGTERM and SIGHUP stop the command, as Stop does,
    // rather than end mayi and leave the command running with the secret.
    let mut stopper = stop::Stopper::catch().map_err(cannot_run)?;
    let on_stop = stopper.on_stop().map_err(cannot_run)?;
    let mut child = child_cmd.spawn().map_err(cannot_run)?;
    stopper.watch(child.id() as libc::pid_t, own_group);

    let values = || env.values().map(String::as_str);
    let out = thread::spawn({
        let (from, masker) = (child.stdout.take().expect("piped"), Masker::new(values()));
        move || pump(from, io::stdout(), masker)
    });
    let err = thread::spawn({
        let (from, masker) = (child.stderr.take().expect("piped"), Masker::new(values()));
        move || pump(from, io::stderr(), masker)
    });

    // The connection stays open so the user can stop the command.
    let stopped = Arc::new(AtomicBool::new(false));
    thread::spawn({
        let stopped = stopped.clone();
        move || {
            for msg in replies {
                if matches!(msg, ServerMsg::Stop) {
                    stopped.store(true, Ordering::SeqCst);
                    on_stop();
                }
            }
        }
    });

    stopper.ended();
    let _ = out.join();
    let _ = err.join();
    stopper.done();
    let status = child.wait().map_err(|e| (1, format!("waiting for the command failed: {e}")))?;
    drop(stopper);
    let code = status.code().or_else(|| status.signal().map(|s| 128 + s));
    let _ = write_frame(&mut writer, &ClientMsg::Done { exit: code });
    if stopped.load(Ordering::SeqCst) {
        eprintln!("mayi: the command was stopped by the user");
    }
    Ok(code.unwrap_or(1) as u8)
}

/// The secrets the vault device lists: names, levels, fields, never values.
fn secrets(remote: bool) -> Result<Vec<SecretInfo>, Failure> {
    let Channel { reader, mut writer } = reach::any(remote, Duration::from_secs(10))?;
    write_frame(&mut writer, &ClientMsg::List)
        .map_err(|e| (EXIT_UNAVAILABLE, format!("vault device connection lost: {e}")))?;
    match replies(reader).recv_timeout(Duration::from_secs(10)) {
        Ok(ServerMsg::Secrets { secrets }) => Ok(secrets),
        Ok(ServerMsg::Error { message }) => Err((EXIT_UNAVAILABLE, message)),
        _ => Err((EXIT_UNAVAILABLE, "no usable reply from the vault device".into())),
    }
}

fn list(remote: bool) -> Result<u8, Failure> {
    for s in secrets(remote)? {
        if let Some(aws) = &s.aws {
            // One line per profile: what `mayi run --aws` takes.
            for p in &aws.profiles {
                let account = if p.account_name.is_empty() { p.account_id.clone() } else { format!("{} ({})", p.account_name, p.account_id) };
                println!("{}/{}\tlevel {}\taws role {} in {account}", s.name, p.name, p.level, p.role);
            }
            continue;
        }
        let sites = if s.login { format!("\tlogin for {}", s.sites.join(", ")) } else { String::new() };
        println!("{}\tlevel {}\t{}{sites}", s.name, s.level, s.fields.join(","));
    }
    Ok(0)
}

fn pair(token: String, name: Option<String>) -> Result<u8, Failure> {
    let fail = |e: io::Error| (EXIT_UNAVAILABLE, e.to_string());
    let token = if token == "-" {
        let mut line = String::new();
        io::stdin().read_line(&mut line).map_err(fail)?;
        line
    } else {
        token
    };
    let token = PairingToken::decode(&token).map_err(|e| (EXIT_USAGE, e.to_string()))?;
    let mut config = Config::load().map_err(fail)?;
    let private = config.private_key().map_err(fail)?;
    let name = name.unwrap_or_else(hostname);

    let mut last = "the token lists no address".to_string();
    for address in &token.addresses {
        let attempt = reach::tcp_connect(address, token.port).and_then(|mut stream| {
            stream.set_read_timeout(Some(reach::CONNECT_TIMEOUT))?;
            let transport =
                noise::connect(&mut stream, MODE_PAIRING, &private, &token.device_public, Some(&token.secret))?;
            let (mut reader, mut writer) = noise::split(transport, stream.try_clone()?, stream);
            write_frame(&mut writer, &ClientMsg::Pair { name: name.clone() })?;
            read_frame::<_, ServerMsg>(&mut reader)
        });
        match attempt {
            Ok(Some(ServerMsg::Paired { device })) => {
                config.remember(Device {
                    name: device.clone(),
                    public_key: hex::encode(token.device_public),
                    port: token.port,
                    addresses: token.addresses.clone(),
                    vault: None,
                    reached: Some(format!("{address}:{}", token.port)),
                    seen: None,
                });
                config.save().map_err(fail)?;
                println!("Paired with {device} as {name}.");
                return Ok(0);
            }
            Ok(Some(ServerMsg::Error { message })) => last = format!("{address}: {message}"),
            Ok(_) => last = format!("{address}: unexpected reply"),
            Err(e) => last = format!("{address}: {e}"),
        }
    }
    Err((
        EXIT_UNAVAILABLE,
        format!("pairing failed ({last}). The token may have expired or been used already."),
    ))
}

fn devices() -> Result<u8, Failure> {
    let config = Config::load().map_err(|e| (EXIT_UNAVAILABLE, e.to_string()))?;
    for device in &config.devices {
        let seen = device.seen.map(|t| format!("\tlast reached {}", reach::clock(t))).unwrap_or_default();
        println!("{}\t{}\tport {}{seen}", device.name, device.addresses.join(","), device.port);
    }
    Ok(0)
}

/// The arguments, or how mayi ends without them: help and version exit 0;
/// a usage error is mayi's own failure, so it says `mayi:` and exits 64 as
/// `mayi run --help` documents, rather than clap's 2, which an agent would
/// take for its command's.
fn arguments() -> Result<Cli, ExitCode> {
    let error = match Cli::try_parse() {
        Ok(cli) => return Ok(cli),
        Err(error) => error,
    };
    if !error.use_stderr() {
        let _ = error.print();
        return Err(ExitCode::SUCCESS);
    }
    let text = error.render().to_string();
    match text.strip_prefix("error: ") {
        Some(message) => eprint!("mayi: {message}"),
        // `mayi` or `mayi aws` alone: the help, and what is missing.
        None => eprint!("{text}\nmayi: a command is required, such as one of those above\n"),
    }
    if let Some(hint) = usage_hint(&error) {
        eprintln!("mayi: {hint}");
    }
    Err(ExitCode::from(EXIT_USAGE))
}

/// What to do about the usual mistake with `mayi run`: a command not given
/// after `--`.
fn usage_hint(error: &clap::Error) -> Option<String> {
    if std::env::args().nth(1).as_deref() != Some("run") {
        return None;
    }
    let invalid: Vec<String> = match error.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(arg)) => vec![arg.clone()],
        Some(ContextValue::Strings(args)) => args.clone(),
        _ => vec![],
    };
    match error.kind() {
        // An argument after the options that is not one: the command.
        ErrorKind::UnknownArgument => invalid
            .first()
            .filter(|arg| !arg.starts_with('-'))
            .map(|arg| format!("put the command after `--`: mayi run [OPTIONS] -- {arg} …")),
        ErrorKind::MissingRequiredArgument if invalid.iter().any(|arg| arg.starts_with("<COMMAND>")) => {
            Some("put the command to run after `--`: mayi run -s NAME -r \"why\" -- COMMAND [ARGS…]".into())
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let cli = match arguments() {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    let result = match cli.command {
        Cmd::Run { secrets, aws, reason, agent, session, wait, timeout, remote, command } => {
            run(secrets, aws, reason, agent, session, Patience::secs(wait, timeout), remote, command)
        }
        Cmd::Aws { command: AwsCmd::Setup { keep_cli_sign_ins, remote } } => aws::setup(remote, keep_cli_sign_ins),
        Cmd::Aws { command: AwsCmd::Credentials { target, wait, timeout, remote } } => {
            aws::credentials(&target, Patience::secs(wait, timeout), remote)
        }
        Cmd::List { remote } => list(remote),
        Cmd::Pair { token, name } => pair(token, name),
        Cmd::Devices => devices(),
        Cmd::Fill {
            login,
            reason,
            browser,
            tab,
            submit_selector,
            username_selector,
            password_selector,
            code_selector,
            agent,
            session,
            wait,
            timeout,
            remote,
        } => fill::fill(fill::FillArgs {
            login,
            reason,
            agent,
            session,
            patience: Patience::secs(wait, timeout),
            remote,
            browser,
            tab,
            submit_selector,
            username_selector,
            password_selector,
            code_selector,
        }),
        Cmd::Browser { port, headless } => browser::start(port, headless),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err((code, message)) => {
            eprintln!("mayi: {message}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_forms() {
        let b = |env: &str, item: &str, field: &str| Binding {
            env: env.into(),
            item: item.into(),
            field: field.into(),
        };
        assert_eq!(parse_binding("GH_TOKEN").unwrap(), b("GH_TOKEN", "GH_TOKEN", "value"));
        assert_eq!(parse_binding("TOKEN=github").unwrap(), b("TOKEN", "github", "value"));
        assert_eq!(parse_binding("USER=db/username").unwrap(), b("USER", "db", "username"));
        for bad in ["", "1X=a", "A B=c", "X=", "X=a/", "a-b"] {
            assert!(parse_binding(bad).is_err(), "{bad:?}");
        }
    }
}
