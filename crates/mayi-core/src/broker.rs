//! Handles a run request from start to finish: policy, user interaction,
//! decryption, grants and the audit log.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use mayi_proto::site::{self, Origin};
use mayi_proto::{names, AwsInfo, ProfileInfo, RefusalKind, RunRequest, SecretInfo};
use zeroize::Zeroizing;

use crate::aws::{self, AwsProvider};
use crate::grants::{Grant, GrantScope, GrantStore};
use crate::model::{Acl, AwsProfile, Destination, ItemMeta, Level, SecretValues, Source};
use crate::policy::{self, Ctx, Rules, Verdict, Via};
use crate::provider::{self, Provider, Refusal, Release};
use crate::vault::{AuditEntry, SecretUse, Vault};
use crate::{now_ms, Error};

/// The machine a request came from. Unlike the fields of [`RunRequest`],
/// this is established by the transport, not claimed by the requester.
/// Why a run whose requester stopped waiting was not released: it was
/// answered on another device, or the agent gave up.
pub const WITHDRAWN: &str = "withdrawn: answered on another device, or the agent stopped waiting";

#[derive(Clone, Debug)]
pub struct Requester {
    pub id: String,
    pub remote: bool,
    /// The secrets it may ask for, from its record (or, for the agents on a
    /// vault device's machine, that device's).
    pub acl: Acl,
}

pub struct PromptSecret {
    pub name: String,
    pub level: Level,
    /// The owner is asked about it. At level 4, allowing is followed by the
    /// fingerprint check, which opens it.
    pub needs_approval: bool,
}

/// What the user must see to decide. `request.reason`, `agent`, `session` and
/// `host` are written by the requesting side: show them as claims, and give
/// the command more weight. For a sign-in, `request.site` takes the place of
/// the command; it is also reported by the requesting side.
pub struct Prompt<'a> {
    pub run_id: u64,
    pub request: &'a RunRequest,
    pub requester: &'a Requester,
    pub secrets: Vec<PromptSecret>,
}

impl Prompt<'_> {
    /// Whether allowing leads to the fingerprint check (a level 4 secret
    /// needs it). Such a prompt is answered once: whatever scope the UI
    /// sends, nothing is granted for the session.
    pub fn needs_biometric(&self) -> bool {
        self.secrets.iter().any(|s| s.needs_approval && s.level == Level::Biometric)
    }
}

/// An AWS sign-in a request needs has ended: the owner can sign in again
/// and the request carries on.
pub struct SignInNeeded<'a> {
    pub run_id: u64,
    pub request: &'a RunRequest,
    pub requester: &'a Requester,
    /// The sign-in, by name.
    pub name: &'a str,
    pub start_url: &'a str,
    pub region: &'a str,
}

pub struct Notice<'a> {
    pub run_id: u64,
    pub request: &'a RunRequest,
    pub requester: &'a Requester,
    pub secrets: Vec<String>,
}

pub enum Approval {
    Deny,
    Allow(GrantScope),
}

/// The vault device's user interface.
pub trait Ui: Send + Sync {
    /// Blocks until the user answers, or until [`Ui::withdraw`] is called
    /// for the same run, in which case it should return [`Approval::Deny`].
    /// For a prompt that [needs the fingerprint](Prompt::needs_biometric),
    /// offer one way to allow, once; the check follows the answer.
    fn approve(&self, prompt: &Prompt) -> Approval;

    /// The requester went away while its prompt was showing: take the prompt
    /// down.
    fn withdraw(&self, _run_id: u64) {}

    /// Secrets were released without asking. The UI should offer a way to
    /// call [`Broker::stop`] with `notice.run_id`.
    fn notify(&self, notice: &Notice);

    /// A machine finished pairing and may now send requests.
    fn paired(&self, _name: &str, _id: &str) {}

    /// Another device joined the vault.
    fn device_added(&self, _name: &str) {}

    /// A sync with another device changed `_changed` records here.
    fn synced(&self, _changed: usize) {}

    /// The command of a released run ended, so its notice can go away.
    fn finished(&self, _run_id: u64, _exit: Option<i32>) {}

    /// Whether the owner is using this device right now (screen unlocked,
    /// recent input). Requesters ask the device in use first.
    fn user_active(&self) -> bool {
        false
    }

    /// Another machine just connected. A phone keeps itself awake for a
    /// moment so the request can arrive before it sleeps again.
    fn incoming(&self) {}

    /// An AWS sign-in ended while a request needed it. Blocks while the
    /// owner signs in again (the app saves the new session with
    /// [`Vault::renew_aws`]); returns whether they did. Withdrawing the run
    /// should make it return false.
    fn sign_in(&self, _needed: &SignInNeeded) -> bool {
        false
    }
    /// An entry was added to the audit log, including a request refused
    /// without asking anyone: an Activity view can reload.
    fn logged(&self) {}
}

pub enum Outcome {
    Released {
        run_id: u64,
        env: BTreeMap<String, Zeroizing<String>>,
    },
    Denied(Refused),
}

/// Why a request was not released, sorted where it happens so the requester
/// can tell a denial from a mistake of its own or a failure that may pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub kind: RefusalKind,
    /// What the audit log records, after `denied: `.
    pub reason: String,
    /// What the requester can do about it; only the requester is told.
    pub hint: Option<String>,
}

impl Refused {
    pub fn denied(reason: impl Into<String>) -> Self {
        Self { kind: RefusalKind::Denied, reason: reason.into(), hint: None }
    }

    pub fn invalid(reason: impl Into<String>) -> Self {
        Self { kind: RefusalKind::Invalid, reason: reason.into(), hint: None }
    }

    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self { kind: RefusalKind::Unavailable, reason: reason.into(), hint: None }
    }

    fn with_hint(self, hint: impl Into<String>) -> Self {
        Self { hint: Some(hint.into()), ..self }
    }

    /// The reason and its hint, as the requester is told them.
    pub fn message(&self) -> String {
        match &self.hint {
            Some(hint) => format!("{} ({hint})", self.reason),
            None => self.reason.clone(),
        }
    }
}

pub struct Broker {
    vault: Vault,
    ui: Arc<dyn Ui>,
    rules: Rules,
    aws: AwsProvider,
    grants: Mutex<GrantStore>,
    /// The run whose biometric check is showing, so withdrawing that run
    /// takes the check down too.
    biometric_run: Mutex<Option<u64>>,
    /// Held through a biometric check: one at a time, so two dialogs never
    /// show at once, and [`Self::biometric_run`] names the one showing.
    biometric_turn: Mutex<()>,
    /// Sessions already told that a level 1 secret is used from another
    /// machine: told once per session, not at every use.
    noticed: Mutex<HashSet<(String, String, String)>>,
    /// Released runs whose command has not finished.
    active: Mutex<HashMap<u64, ActiveRun>>,
    /// Runs whose requester went away before a decision.
    withdrawn: Mutex<HashSet<u64>>,
    next_run: AtomicU64,
}

/// A released run whose command (or typing, for a sign-in) has not finished.
#[derive(Clone)]
struct ActiveRun {
    requester: String,
    session: String,
    /// The page's origin, for a sign-in.
    site: String,
}

struct Plan<'a> {
    meta: ItemMeta,
    provider: &'a dyn Provider,
    /// For an AWS sign-in: the profile requested.
    profile: Option<AwsProfile>,
    /// The level before context: the profile's, or the secret's.
    base: Level,
    level: Level,
    verdict: Verdict,
    /// What grants are kept under: the secret, or one profile of a sign-in
    /// at its level, so approving read-only never covers admin.
    grant_key: (String, u64),
    grant: Option<Grant>,
}

impl Plan<'_> {
    /// The secret as the owner knows it: `acme/production-ro` for a
    /// profile.
    fn shown(&self) -> String {
        match &self.profile {
            Some(p) => format!("{}/{}", self.meta.name, p.name),
            None => self.meta.name.clone(),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Broker {
    pub fn new(vault: Vault, ui: Arc<dyn Ui>, rules: Rules) -> Self {
        Self::with_aws(vault, ui, rules, Arc::new(aws::HttpApi::default()))
    }

    /// A broker that reaches AWS through `api`: a stand-in in tests.
    pub fn with_aws(vault: Vault, ui: Arc<dyn Ui>, rules: Rules, api: Arc<dyn aws::Api>) -> Self {
        Self {
            vault,
            ui,
            rules,
            aws: AwsProvider::new(api),
            noticed: Mutex::default(),
            biometric_run: Mutex::default(),
            biometric_turn: Mutex::default(),
            grants: Mutex::default(),
            active: Mutex::default(),
            withdrawn: Mutex::default(),
            next_run: AtomicU64::new(1),
        }
    }

    pub fn ui(&self) -> &dyn Ui {
        self.ui.as_ref()
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Releases AWS sign-ins; also lists a sign-in's accounts for the apps.
    pub fn aws(&self) -> &AwsProvider {
        &self.aws
    }

    /// The accounts and roles an AWS sign-in reaches, to add profiles
    /// without signing in again.
    pub fn aws_accounts(&self, name: &str) -> Result<Vec<aws::Account>, String> {
        let meta = self.vault.meta(name).map_err(|e| e.to_string())?;
        let stored = self.vault.reveal(&[&meta], "").map_err(|e| e.to_string())?.remove(0);
        let (accounts, store) = self.aws.accounts(&meta, &stored).map_err(|e| match e {
            Refusal::SignInNeeded(why) => format!("{why}: sign in again"),
            Refusal::Failed(why) => why,
        })?;
        if let Some(values) = store {
            let _ = self.vault.store_values(&meta, &values);
        }
        Ok(accounts)
    }

    fn provider(&self, meta: &ItemMeta) -> Result<&dyn Provider, String> {
        provider::check_known(meta)?;
        match meta.source {
            Source::AwsSso => Ok(&self.aws),
            _ => provider::stored(&meta.destination).map_err(|e| format!("{}: {e}", meta.name)),
        }
    }

    /// Names, levels and field names of the secrets `requester` may use.
    /// Never values.
    pub fn list(&self, requester: &Requester) -> crate::Result<Vec<SecretInfo>> {
        Ok(self
            .vault
            .list()?
            .into_iter()
            .filter(|m| requester.acl.allows(m))
            .map(|m| SecretInfo {
                name: m.name,
                level: m.level as u8,
                fields: m.fields,
                login: m.destination == Destination::Website,
                sites: m.sites,
                aws: m.aws.map(|a| AwsInfo {
                    start_url: a.start_url,
                    region: a.region,
                    profiles: a
                        .profiles
                        .into_iter()
                        .map(|p| ProfileInfo {
                            name: p.name,
                            level: p.level as u8,
                            account_id: p.account_id,
                            account_name: p.account_name,
                            role: p.role,
                        })
                        .collect(),
                }),
            })
            .collect())
    }

    /// Decides on a request and, if allowed, returns the environment to
    /// inject. Blocks while the user is being asked. Nothing is released
    /// unless the decision was written to the audit log.
    pub fn run(&self, request: &RunRequest, requester: &Requester) -> Outcome {
        self.run_reserved(self.reserve_run(), request, requester)
    }

    /// Allocates a run id ahead of [`Broker::run_reserved`], so the transport
    /// can call [`Broker::withdraw`] while the user is still being asked.
    pub fn reserve_run(&self) -> u64 {
        self.next_run.fetch_add(1, Ordering::Relaxed)
    }

    /// The requester went away before a decision: withdraw its prompt.
    pub fn withdraw(&self, run_id: u64) {
        lock(&self.withdrawn).insert(run_id);
        self.ui.withdraw(run_id);
        // Answered elsewhere: a fingerprint dialog for it must not stay up.
        if *lock(&self.biometric_run) == Some(run_id) {
            self.vault.cancel_biometric();
        }
    }

    /// Runs a biometric check for `run_id`, so that withdrawing the run
    /// takes it down. Checks wait for one another: two level 4 requests
    /// allowed in quick succession are asked one after the other. A run
    /// withdrawn by then is not asked at all.
    fn biometric<T>(&self, run_id: u64, check: impl FnOnce() -> crate::Result<T>) -> Result<T, Refused> {
        let _turn = lock(&self.biometric_turn);
        *lock(&self.biometric_run) = Some(run_id);
        let result = if lock(&self.withdrawn).contains(&run_id) {
            Err(Refused::denied(WITHDRAWN))
        } else {
            check().map_err(|e| match e {
                Error::BiometricDenied => Refused::denied("biometric check failed or was cancelled"),
                // The keys or the vault failed, not the owner's answer.
                other => Refused::unavailable(other.to_string()),
            })
        };
        *lock(&self.biometric_run) = None;
        result
    }

    pub fn run_reserved(&self, run_id: u64, request: &RunRequest, requester: &Requester) -> Outcome {
        let mut entry = AuditEntry {
            ts_ms: now_ms(),
            run_id,
            event: "request".into(),
            requester: requester.id.clone(),
            remote: requester.remote,
            agent: request.agent.clone(),
            session: request.session.clone(),
            host: request.host.clone(),
            cwd: request.cwd.clone(),
            // What ran: the program by its full path when the requester sent it.
            argv: request.shown_argv(),
            site: request.site.clone().unwrap_or_default(),
            reason: request.reason.clone(),
            ..Default::default()
        };
        // Registered before the decision so a Stop pressed on a notice is
        // never too early.
        lock(&self.active).insert(
            run_id,
            ActiveRun {
                requester: requester.id.clone(),
                session: request.session.clone(),
                site: request.site.clone().unwrap_or_default(),
            },
        );
        let mut result = self.decide_and_reveal(run_id, request, requester, &mut entry);
        let withdrawn = lock(&self.withdrawn).remove(&run_id);
        if withdrawn {
            // Even if the user answered in the same instant, nobody is left
            // to receive the secret.
            result = Err(Refused::denied(WITHDRAWN));
        }
        entry.outcome = match &result {
            // Not refused: answered on another device, or no longer waited for.
            _ if withdrawn => "withdrawn".into(),
            Ok(_) => "released".into(),
            Err(refused) => format!("denied: {}", refused.reason),
        };
        if let Err(e) = self.audit(&entry) {
            result = Err(Refused::unavailable(format!("could not write the audit log: {e}")));
        }
        match result {
            Ok(env) => Outcome::Released { run_id, env },
            Err(refused) => {
                lock(&self.active).remove(&run_id);
                Outcome::Denied(refused)
            }
        }
    }

    /// A secret that does not exist, with the one the requester may have
    /// meant among those it may use: never a name its ACL hides.
    fn unknown(&self, name: &str, requester: &Requester) -> Refused {
        let usable: Vec<String> =
            self.vault.list().unwrap_or_default().into_iter().filter(|m| requester.acl.allows(m)).map(|m| m.name).collect();
        let hint = match names::closest(name, usable.iter().map(String::as_str)) {
            Some(near) => format!("did you mean {near}? see `mayi list`"),
            None => "see `mayi list`".into(),
        };
        Refused::invalid(format!("no secret named {name}")).with_hint(hint)
    }

    fn decide_and_reveal(
        &self,
        run_id: u64,
        request: &RunRequest,
        requester: &Requester,
        entry: &mut AuditEntry,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, Refused> {
        // A sign-in types one login into a page; anything else runs a command.
        // A page Mayi does not type into (plain http, say) is refused, as a
        // login's other websites are below.
        let site = request.site.as_deref().map(Origin::parse).transpose().map_err(Refused::denied)?;
        match &site {
            None if request.argv.is_empty() => return Err(Refused::invalid("no command given")),
            Some(_) if !request.argv.is_empty() => return Err(Refused::invalid("a sign-in cannot also run a command")),
            _ => {}
        }
        if request.bindings.is_empty() {
            return Err(Refused::invalid("no secrets requested"));
        }
        if request.reason.trim().is_empty() {
            return Err(Refused::invalid("a reason is required").with_hint("say with -r why the command needs it"));
        }

        // What grants are keyed on and allowlists matched against.
        let command = match &site {
            Some(origin) => format!("sign in to {origin}"),
            None => policy::command_line(&request.shown_argv()),
        };
        let by_name = site.is_none().then(|| policy::command_by_name(request)).flatten();
        let ctx = Ctx { command: &command, by_name: by_name.as_deref(), remote: requester.remote };
        let now = now_ms();
        let fields_of = |item: &str| -> Vec<&str> {
            request.bindings.iter().filter(|b| b.item == item).map(|b| b.field.as_str()).collect()
        };

        let mut plans: Vec<Plan> = Vec::new();
        for binding in &request.bindings {
            if plans.iter().any(|p| p.meta.name == binding.item) {
                continue;
            }
            let meta = self.vault.meta(&binding.item).map_err(|e| match e {
                Error::NotFound(name) => self.unknown(&name, requester),
                other => Refused::unavailable(other.to_string()),
            })?;
            // Settled before anyone is asked: nothing outside the ACL is.
            if !requester.acl.allows(&meta) {
                return Err(Refused::denied(format!("{} is not in this machine's ACL", meta.name)));
            }
            // Refused before anyone is asked: this device could not release
            // it, until it runs a newer Mayi.
            let provider = self.provider(&meta).map_err(Refused::unavailable)?;
            let profile = match meta.source {
                Source::AwsSso => {
                    Some(aws::requested_profile(&meta, &fields_of(&meta.name)).map_err(Refused::invalid)?.clone())
                }
                _ => None,
            };
            let base = profile.as_ref().map_or(meta.level, |p| p.level);
            let grant_key = match &profile {
                // The sign-in's own version changes when AWS replaces a
                // token; the profile's level is part of the key instead.
                Some(p) => (format!("{}#{}#{}#{}", meta.id, p.account_id, p.role, p.level as u8), 0),
                None => (meta.id.clone(), meta.version),
            };
            let grant = lock(&self.grants).find(&grant_key.0, grant_key.1, &requester.id, &request.session, &command, now);
            let (level, verdict) = policy::decide(&meta, base, &ctx, &self.rules, grant.is_some());
            plans.push(Plan { meta, provider, profile, base, level, verdict, grant_key, grant });
        }
        // Where the values may go is settled before anyone is asked: a login
        // never reaches a command, and never a page outside its websites.
        for plan in &plans {
            let name = &plan.meta.name;
            match (&site, &plan.meta.destination) {
                (None, Destination::Website) => {
                    return Err(Refused::invalid(format!(
                        "{name} is a login: it can only be typed into its website, with `mayi fill`"
                    )))
                }
                (Some(_), Destination::Command) => return Err(Refused::invalid(format!("{name} is not a login"))),
                (Some(origin), Destination::Website) if !site::matches_any(&plan.meta.sites, origin) => {
                    return Err(Refused::denied(format!("{name} is for {}, not {origin}", plan.meta.sites.join(", "))))
                }
                _ => {}
            }
        }
        if site.is_some() && plans.len() > 1 {
            return Err(Refused::invalid("a sign-in uses one login"));
        }
        for binding in &request.bindings {
            let plan = plans.iter().find(|p| p.meta.name == binding.item).expect("planned above");
            // An AWS sign-in's fields were checked with its profile.
            if plan.profile.is_none() && !plan.meta.fields.contains(&binding.field) {
                return Err(Refused::invalid(format!("secret {} has no field {}", binding.item, binding.field))
                    .with_hint(format!("it has: {}", plan.meta.fields.join(", "))));
            }
        }
        entry.secrets = plans
            .iter()
            .map(|p| SecretUse {
                name: p.shown(),
                level: p.level as u8,
                via: match p.verdict {
                    Verdict::Release { via: Via::Level, .. } => "level",
                    Verdict::Release { via: Via::Allowlist, .. } => "allowlist",
                    Verdict::Release { via: Via::Grant, .. } => "grant",
                    Verdict::Prompt => "approval",
                    Verdict::Biometric => "biometric",
                }
                .into(),
            })
            .collect();

        // A level 4 secret this device holds no key for is refused before
        // anyone is asked, as opening it would refuse it after.
        let sealed: Vec<&ItemMeta> = plans
            .iter()
            .filter(|p| p.verdict == Verdict::Biometric && p.meta.level == Level::Biometric)
            .map(|p| &p.meta)
            .collect();
        self.vault.check_openable(&sealed).map_err(|e| Refused::unavailable(e.to_string()))?;

        // One prompt covers every secret that needs the owner. Level 4 ones
        // are on it too: the owner reads the command, the requester and the
        // reason there, and the fingerprint is asked only once they allow.
        let biometric_needed = plans.iter().any(|p| p.verdict == Verdict::Biometric);
        let mut scope = GrantScope::Once;
        if biometric_needed || plans.iter().any(|p| p.verdict == Verdict::Prompt) {
            let prompt = Prompt {
                run_id,
                request,
                requester,
                secrets: plans
                    .iter()
                    .map(|p| PromptSecret {
                        name: p.shown(),
                        level: p.level,
                        needs_approval: matches!(p.verdict, Verdict::Prompt | Verdict::Biometric),
                    })
                    .collect(),
            };
            match self.ui.approve(&prompt) {
                // Level 4 needs the owner at every use, so a request with a
                // level 4 secret is allowed once, whatever the UI sent:
                // nothing in it is granted for the session.
                Approval::Allow(_) if biometric_needed => {}
                Approval::Allow(s) => scope = s,
                Approval::Deny => return Err(Refused::denied("denied by the user")),
            }
        }

        // A level 4 AWS profile: the sign-in is not encrypted to the
        // fingerprint (every profile shares it), so the fingerprint is asked
        // through the same hardware key, as proof of presence.
        let presence: Vec<&Plan> = plans
            .iter()
            .filter(|p| p.verdict == Verdict::Biometric && p.meta.level != Level::Biometric)
            .collect();
        if !presence.is_empty() {
            let names: Vec<String> = presence.iter().map(|p| p.shown()).collect();
            let text = biometric_prompt(site.as_ref(), &names);
            self.biometric(run_id, || self.vault.confirm_presence(&text))?;
        }

        // Level 4 secrets not covered by a grant: one biometric check for all.
        // Everything else is readable with the vault key.
        let (biometric, plain): (Vec<&Plan>, Vec<&Plan>) = plans
            .iter()
            .filter(|p| p.grant.as_ref().is_none_or(|g| g.values.is_none()))
            .partition(|p| p.verdict == Verdict::Biometric && p.meta.level == Level::Biometric);
        let mut values: HashMap<&str, SecretValues> = HashMap::new();
        for plan in &plans {
            if let Some(cached) = plan.grant.as_ref().and_then(|g| g.values.clone()) {
                values.insert(&plan.meta.name, cached);
            }
        }
        let biometric_names: Vec<String> = biometric.iter().map(|p| p.shown()).collect();
        for (group, text) in [
            (&biometric, biometric_prompt(site.as_ref(), &biometric_names)),
            (&plain, String::new()),
        ] {
            if group.is_empty() {
                continue;
            }
            let metas: Vec<&ItemMeta> = group.iter().map(|p| &p.meta).collect();
            let revealed = self.biometric(run_id, || self.vault.reveal(&metas, &text))?;
            for (plan, v) in group.iter().zip(revealed) {
                values.insert(&plan.meta.name, v);
            }
        }

        // Each provider makes what is released from what is stored: a
        // login's two-factor key stays here and the page gets the code; an
        // AWS sign-in's session stays here and the command gets one role.
        let now_secs = now_ms() / 1000;
        let mut released: HashMap<String, SecretValues> = HashMap::new();
        for plan in &plans {
            let name = plan.meta.name.as_str();
            let fields = fields_of(name);
            let stored = values.get(name).ok_or_else(|| Refused::unavailable(format!("{name} could not be opened")))?;
            let out = self.release(run_id, request, requester, plan, stored, &fields, now_secs)?;
            released.insert(name.to_string(), out);
        }
        let mut env = BTreeMap::new();
        for binding in &request.bindings {
            let value = released
                .get(binding.item.as_str())
                .and_then(|v| v.get(&binding.field))
                .ok_or_else(|| Refused::invalid(format!("secret {} has no field {}", binding.item, binding.field)))?;
            env.insert(binding.env.clone(), value.clone());
        }

        let mut grants = lock(&self.grants);
        for plan in &plans {
            let (covers_any_command, window_secs, cached) = match plan.verdict {
                Verdict::Prompt if scope != GrantScope::Once => {
                    (scope == GrantScope::SessionAny, plan.meta.max_grant_secs, None)
                }
                // One approval covers the next pages of the same sign-in.
                Verdict::Prompt if site.is_some() => {
                    (false, plan.meta.max_grant_secs.min(self.rules.sign_in_window_secs), None)
                }
                Verdict::Biometric => (
                    false,
                    plan.meta.max_grant_secs.min(self.rules.biometric_window_secs),
                    // Values kept only where they were encrypted to the
                    // fingerprint; an AWS profile fetches again.
                    (plan.meta.level == Level::Biometric).then(|| values.get(plan.meta.name.as_str()).cloned()).flatten(),
                ),
                _ => continue,
            };
            if window_secs == 0 {
                continue;
            }
            grants.add(Grant {
                id: 0,
                item_id: plan.grant_key.0.clone(),
                item_version: plan.grant_key.1,
                requester: requester.id.clone(),
                session: request.session.clone(),
                command: (!covers_any_command).then(|| command.clone()),
                expires_at_ms: now_ms() + window_secs * 1000,
                values: cached,
            });
        }
        drop(grants);

        let mut noticed = lock(&self.noticed);
        let notified: Vec<String> = plans
            .iter()
            .filter(|p| matches!(p.verdict, Verdict::Release { notify: true, .. }))
            .filter(|p| {
                // Level 1, raised only because the request is remote: once
                // per session, not at every `aws` call.
                let raised = p.base == Level::Log && requester.remote;
                !raised || noticed.insert((requester.id.clone(), request.session.clone(), p.grant_key.0.clone()))
            })
            .map(|p| p.shown())
            .collect();
        drop(noticed);
        if !notified.is_empty() {
            self.ui.notify(&Notice { run_id, request, requester, secrets: notified });
        }
        Ok(env)
    }

    /// Asks a plan's provider for its values. An AWS sign-in that ended is
    /// signed in again through the app, if the owner wants, and asked once
    /// more; a refresh token AWS replaced is kept. A provider that fails
    /// (AWS unreachable, its session ended) makes the request unavailable,
    /// not denied: it may work later.
    #[allow(clippy::too_many_arguments)]
    fn release(
        &self,
        run_id: u64,
        request: &RunRequest,
        requester: &Requester,
        plan: &Plan,
        stored: &SecretValues,
        fields: &[&str],
        now_secs: u64,
    ) -> Result<SecretValues, Refused> {
        let shown = plan.shown();
        let mut meta = plan.meta.clone();
        let mut stored = stored.clone();
        let mut signed_in_again = false;
        loop {
            let asked = Release { meta: &meta, stored: &stored, fields, now_secs };
            match plan.provider.release(&asked) {
                Ok(out) => {
                    if let Some(values) = out.store {
                        // Kept in memory regardless; storing lets the other
                        // devices and the next start use the new token.
                        let _ = self.vault.store_values(&meta, &values);
                    }
                    return Ok(out.values);
                }
                Err(Refusal::SignInNeeded(why)) if !signed_in_again => {
                    let aws = meta.aws.clone().unwrap_or_default();
                    let needed = SignInNeeded {
                        run_id,
                        request,
                        requester,
                        name: &meta.name,
                        start_url: &aws.start_url,
                        region: &aws.region,
                    };
                    if lock(&self.withdrawn).contains(&run_id) || !self.ui.sign_in(&needed) {
                        return Err(Refused::unavailable(format!("{shown}: {why}. Sign in again in Mayi, then retry")));
                    }
                    signed_in_again = true;
                    self.aws.forget(&meta.id);
                    meta = self.vault.meta(&meta.name).map_err(|e| Refused::unavailable(e.to_string()))?;
                    stored = self.vault.reveal(&[&meta], "").map_err(|e| Refused::unavailable(e.to_string()))?.remove(0);
                }
                Err(e) => return Err(Refused::unavailable(format!("{shown}: {e}"))),
            }
        }
    }

    fn audit(&self, entry: &AuditEntry) -> crate::Result<()> {
        self.vault.audit(entry)?;
        self.ui.logged();
        Ok(())
    }

    /// The user pressed Stop on a released run: revoke every grant of that
    /// session. The caller is responsible for telling the requester to kill
    /// the command. Returns false if the run is unknown or already finished.
    pub fn stop(&self, run_id: u64) -> bool {
        let Some(ActiveRun { requester, session, site }) = lock(&self.active).get(&run_id).cloned() else {
            return false;
        };
        let revoked = lock(&self.grants).revoke_session(&requester, &session);
        let _ = self.audit(&AuditEntry {
            ts_ms: now_ms(),
            run_id,
            event: "stop".into(),
            outcome: format!("stopped by the user, {revoked} grant(s) revoked"),
            requester,
            session,
            site,
            ..Default::default()
        });
        true
    }

    /// The command of a released run ended (`exit` is `None` if the requester
    /// went away without reporting).
    pub fn finished(&self, run_id: u64, exit: Option<i32>) {
        let Some(ActiveRun { requester, session, site }) = lock(&self.active).remove(&run_id) else {
            return;
        };
        self.ui.finished(run_id, exit);
        let _ = self.audit(&AuditEntry {
            ts_ms: now_ms(),
            run_id,
            event: "exit".into(),
            outcome: match exit {
                Some(code) => format!("exit {code}"),
                None => "requester disconnected".into(),
            },
            requester,
            session,
            site,
            ..Default::default()
        });
    }
}

/// What the system's fingerprint sheet says. Short, as it is asked only
/// after the owner allowed the request on Mayi's own prompt, which showed it
/// in full.
fn biometric_prompt(site: Option<&Origin>, names: &[String]) -> String {
    match site {
        Some(origin) => format!("Sign in to {origin} with {}", names.join(", ")),
        None => format!("Unlock {} for the command you allowed", names.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::fake::FakeAws;
    use crate::hardware::SoftwareKeys;
    use crate::model::{AwsSignIn, NewItem, Source};
    use mayi_proto::Binding;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    #[derive(Default)]
    struct FakeUi {
        answer: Mutex<Option<GrantScope>>,
        prompts: AtomicUsize,
        notices: AtomicUsize,
        sign_ins: AtomicUsize,
        /// When set, "signing in again" brings this AWS session back.
        revive: Mutex<Option<Arc<FakeAws>>>,
        /// Prompts and fingerprint checks in the order they came, shared
        /// with the fixture's keys.
        events: Arc<Mutex<Vec<String>>>,
    }

    impl Ui for FakeUi {
        fn approve(&self, prompt: &Prompt) -> Approval {
            self.prompts.fetch_add(1, Ordering::SeqCst);
            let asked: Vec<&str> =
                prompt.secrets.iter().filter(|s| s.needs_approval).map(|s| s.name.as_str()).collect();
            let then = if prompt.needs_biometric() { ", then the fingerprint" } else { "" };
            lock(&self.events).push(format!("ask about {}{then}", asked.join(" ")));
            match *lock(&self.answer) {
                Some(scope) => Approval::Allow(scope),
                None => Approval::Deny,
            }
        }

        fn notify(&self, _: &Notice) {
            self.notices.fetch_add(1, Ordering::SeqCst);
        }

        fn sign_in(&self, needed: &SignInNeeded) -> bool {
            assert_eq!(needed.start_url, "https://acme.awsapps.com/start");
            self.sign_ins.fetch_add(1, Ordering::SeqCst);
            match &*lock(&self.revive) {
                Some(api) => {
                    api.session_alive.store(true, Ordering::SeqCst);
                    true
                }
                None => false,
            }
        }
    }

    struct Fixture {
        broker: Broker,
        ui: Arc<FakeUi>,
        biometric_ok: Arc<AtomicBool>,
        biometric_checks: Arc<AtomicUsize>,
        _dir: tempfile::TempDir,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let biometric_ok = Arc::new(AtomicBool::new(true));
        let biometric_checks = Arc::new(AtomicUsize::new(0));
        let ui = Arc::new(FakeUi::default());
        let (ok, checks, events) = (biometric_ok.clone(), biometric_checks.clone(), ui.events.clone());
        let keys = SoftwareKeys::generate(move |prompt| {
            checks.fetch_add(1, Ordering::SeqCst);
            lock(&events).push(format!("fingerprint: {prompt}"));
            ok.load(Ordering::SeqCst)
        });
        let vault = Vault::create(&dir.path().join("v.db"), Arc::new(keys), "test").unwrap();
        for (name, level, allow) in [
            ("L1", Level::Log, vec![]),
            ("L2", Level::Notify, vec![]),
            ("L3", Level::Approve, vec![]),
            ("L3_MAKE", Level::Approve, vec!["make *".to_string()]),
            ("L4", Level::Biometric, vec![]),
        ] {
            vault
                .put(NewItem {
                    name: name.into(),
                    level,
                    values: [("value".to_string(), Zeroizing::new(format!("{name}-secret")))]
                        .into_iter()
                        .collect(),
                    allow,
                    max_grant_secs: 600,
                    destination: Destination::Command,
                    sites: vec![],
                    tags: vec![],
                })
                .unwrap();
        }
        for (name, level) in [("GH", Level::Approve), ("GH4", Level::Biometric)] {
            vault
                .put(NewItem {
                    name: name.into(),
                    level,
                    values: [("username", "amine"), ("password", "hunter2"), ("totp", TOTP_KEY)]
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
                        .collect(),
                    allow: vec![],
                    max_grant_secs: 600,
                    destination: Destination::Website,
                    sites: vec!["github.com".into(), "*.github.com".into()],
                    tags: vec![],
                })
                .unwrap();
        }
        let broker = Broker::new(vault, ui.clone(), Rules::default());
        Fixture { broker, ui, biometric_ok, biometric_checks, _dir: dir }
    }

    /// A vault with the AWS sign-in `acme`: `production-ro` at level 1,
    /// `development-admin` at 3, `production-admin` at 4. `access_lifetime`
    /// is how long AWS's access tokens last.
    fn aws_fixture(access_lifetime: u64) -> (Fixture, Arc<FakeAws>) {
        let f = fixture();
        let api = Arc::new(FakeAws::default());
        *api.access_lifetime.lock().unwrap() = access_lifetime;
        let sign_in = aws::SignIn::start(api.as_ref(), "https://acme.awsapps.com/start", "eu-west-3").unwrap();
        let session = sign_in.wait(api.as_ref(), &std::sync::atomic::AtomicBool::new(false)).unwrap();
        let profiles = aws::suggest_profiles(&session.accounts(api.as_ref()).unwrap());
        let aws = AwsSignIn { start_url: session.start_url.clone(), region: session.region.clone(), profiles };
        let Fixture { broker, ui, biometric_ok, biometric_checks, _dir } = f;
        let vault = broker.vault;
        vault.put_aws("acme", aws, session.values(), vec![]).unwrap();
        let broker = Broker::with_aws(vault, ui.clone(), Rules::default(), api.clone());
        (Fixture { broker, ui, biometric_ok, biometric_checks, _dir }, api)
    }

    fn aws_request(profile: &str, command: &str, session: &str) -> RunRequest {
        RunRequest {
            bindings: [("AWS_ACCESS_KEY_ID", "access_key_id"), ("AWS_SECRET_ACCESS_KEY", "secret_access_key")]
                .iter()
                .map(|(env, field)| Binding { env: env.to_string(), item: "acme".into(), field: format!("{profile}/{field}") })
                .collect(),
            argv: command.split(' ').map(String::from).collect(),
            reason: "testing".into(),
            session: session.into(),
            ..Default::default()
        }
    }

    /// Keys whose fingerprint check stays up until it is cancelled, as a
    /// real dialog does while nobody touches the sensor.
    struct WaitingKeys {
        inner: SoftwareKeys,
        showing: Arc<AtomicBool>,
        cancelled: Arc<(Mutex<bool>, std::sync::Condvar)>,
        /// How many checks were started.
        asked: Arc<AtomicUsize>,
    }

    impl crate::hardware::HardwareKeys for WaitingKeys {
        fn device_public(&self) -> Vec<u8> {
            self.inner.device_public()
        }
        fn biometric_public(&self) -> Vec<u8> {
            self.inner.biometric_public()
        }
        fn device_ecdh(&self, peer: &[u8]) -> crate::Result<crate::crypto::Key> {
            self.inner.device_ecdh(peer)
        }
        fn biometric_ecdh(&self, _peers: &[&[u8]], _prompt: &str) -> crate::Result<Vec<crate::crypto::Key>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.showing.store(true, Ordering::SeqCst);
            let (done, wake) = &*self.cancelled;
            let mut cancelled = lock(done);
            while !*cancelled {
                cancelled = wake.wait(cancelled).unwrap();
            }
            Err(Error::BiometricDenied)
        }
        fn cancel_biometric(&self) {
            let (done, wake) = &*self.cancelled;
            *lock(done) = true;
            wake.notify_all();
        }
    }

    /// A broker with a level 4 secret `L4`, whose fingerprint checks stay up
    /// until cancelled, and whose approval prompts are answered at once.
    fn waiting_broker(showing: &Arc<AtomicBool>, asked: &Arc<AtomicUsize>) -> (Arc<Broker>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let keys = WaitingKeys {
            inner: SoftwareKeys::generate(|_| true),
            showing: showing.clone(),
            cancelled: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
            asked: asked.clone(),
        };
        let vault = Vault::create(&dir.path().join("v.db"), Arc::new(keys), "test").unwrap();
        vault
            .put(NewItem {
                name: "L4".into(),
                level: Level::Biometric,
                values: [("value".to_string(), Zeroizing::new("four".to_string()))].into_iter().collect(),
                allow: vec![],
                max_grant_secs: 600,
                destination: Destination::Command,
                sites: vec![],
                tags: vec![],
            })
            .unwrap();
        let ui = Arc::new(FakeUi::default());
        *lock(&ui.answer) = Some(GrantScope::Once);
        (Arc::new(Broker::new(vault, ui, Rules::default())), dir)
    }

    /// Starts a level 4 run of `command` on another thread.
    fn start_level_4(broker: &Arc<Broker>, command: &str) -> (u64, std::thread::JoinHandle<Outcome>) {
        let run_id = broker.reserve_run();
        let broker = broker.clone();
        let command = command.to_string();
        (run_id, std::thread::spawn(move || broker.run_reserved(run_id, &request(&["L4"], &command, "s"), &local())))
    }

    #[test]
    fn answering_elsewhere_takes_the_fingerprint_dialog_down() {
        let (showing, asked) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let (broker, _dir) = waiting_broker(&showing, &asked);
        let (run_id, asking) = start_level_4(&broker, "deploy");
        while !showing.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        broker.withdraw(run_id);
        assert_eq!(denied(asking.join().unwrap()), WITHDRAWN);
        assert_eq!(broker.vault().audit_tail(1).unwrap()[0].outcome, "withdrawn");
    }

    #[test]
    fn one_fingerprint_check_shows_at_a_time() {
        let (showing, asked) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let (broker, _dir) = waiting_broker(&showing, &asked);
        let (first, first_asking) = start_level_4(&broker, "deploy");
        while !showing.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Allowed while the first check shows: it waits its turn.
        let (second, second_asking) = start_level_4(&broker, "migrate");
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // Withdrawing the one waiting leaves the first dialog up.
        broker.withdraw(second);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!first_asking.is_finished());
        broker.withdraw(first);
        assert_eq!(denied(first_asking.join().unwrap()), WITHDRAWN);
        assert_eq!(denied(second_asking.join().unwrap()), WITHDRAWN);
        assert_eq!(asked.load(Ordering::SeqCst), 1, "the withdrawn one was never asked");
    }

    #[test]
    fn aws_profiles_have_their_own_levels() {
        let (f, _api) = aws_fixture(3600);
        let checks = || f.biometric_checks.load(Ordering::SeqCst);
        let before = checks();

        // Read-only: silent, logged under the profile's name.
        let env = released(f.broker.run(&aws_request("production-ro", "aws s3 ls", "s"), &local()));
        assert!(env["AWS_ACCESS_KEY_ID"].contains("123456789012ro"));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0);
        assert_eq!(f.broker.vault().audit_tail(1).unwrap()[0].secrets[0].name, "acme/production-ro");

        // Level 3: asked; an approval for the session covers the same command.
        assert_eq!(denied(f.broker.run(&aws_request("development-admin", "aws s3 rm x", "s"), &local())), "denied by the user");
        *lock(&f.ui.answer) = Some(GrantScope::SessionAny);
        released(f.broker.run(&aws_request("development-admin", "aws s3 rm x", "s"), &local()));
        released(f.broker.run(&aws_request("development-admin", "aws s3 rm y", "s"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 2);

        // Level 4: asked about, then the fingerprint, whatever was approved
        // for other profiles.
        assert_eq!(checks(), before);
        let env = released(f.broker.run(&aws_request("production-admin", "aws s3 rm x", "s"), &local()));
        assert!(env["AWS_ACCESS_KEY_ID"].contains("123456789012admin"));
        assert_eq!((f.ui.prompts.load(Ordering::SeqCst), checks()), (3, before + 1));
        released(f.broker.run(&aws_request("production-admin", "aws s3 rm x", "s"), &local()));
        assert_eq!((f.ui.prompts.load(Ordering::SeqCst), checks()), (3, before + 1), "the same command again within minutes");
        f.biometric_ok.store(false, Ordering::SeqCst);
        assert_eq!(
            denied(f.broker.run(&aws_request("production-admin", "aws s3 rm z", "s"), &local())),
            "biometric check failed or was cancelled"
        );
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 4);

        // A profile the sign-in does not offer, or two at once, are refused.
        assert!(denied(f.broker.run(&aws_request("staging-admin", "aws s3 ls", "s"), &local())).contains("no profile"));
        let mut two = aws_request("production-ro", "aws s3 ls", "s");
        two.bindings[1].field = "production-admin/secret_access_key".into();
        assert!(denied(f.broker.run(&two, &local())).contains("one profile"));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 4, "refused before anyone is asked");
    }

    #[test]
    fn an_ended_aws_session_is_signed_in_again_while_the_request_waits() {
        let (f, api) = aws_fixture(0);
        api.session_alive.store(false, Ordering::SeqCst);
        let refused = refused(f.broker.run(&aws_request("production-ro", "aws s3 ls", "s"), &local()));
        assert!(refused.reason.contains("Sign in again in Mayi"), "{refused:?}");
        assert_eq!(refused.kind, RefusalKind::Unavailable, "not a denial: it works once signed in");
        assert_eq!(f.ui.sign_ins.load(Ordering::SeqCst), 1);

        *lock(&f.ui.revive) = Some(api.clone());
        released(f.broker.run(&aws_request("production-ro", "aws s3 ls", "s"), &local()));
        assert_eq!(f.ui.sign_ins.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_replaced_aws_refresh_token_is_kept_in_the_vault() {
        let (f, api) = aws_fixture(0);
        api.rotate.store(true, Ordering::SeqCst);
        let before = f.broker.vault().meta("acme").unwrap();
        let stored = |m: &ItemMeta| f.broker.vault().reveal(&[m], "").unwrap().remove(0);
        let old = stored(&before);
        released(f.broker.run(&aws_request("production-ro", "aws s3 ls", "s"), &local()));
        let after = f.broker.vault().meta("acme").unwrap();
        assert!(after.version > before.version);
        assert_ne!(stored(&after)["refresh_token"], old["refresh_token"]);
        assert_eq!(after.aws, before.aws, "profiles untouched");
    }

    #[test]
    fn a_level_1_profile_used_remotely_notifies_once_per_session() {
        let (f, _api) = aws_fixture(3600);
        let vm = Requester { id: "build-mac".into(), remote: true, acl: Acl::everything() };
        for _ in 0..3 {
            released(f.broker.run(&aws_request("production-ro", "aws s3 ls", "claude-1"), &vm));
        }
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 1);
        released(f.broker.run(&aws_request("production-ro", "aws s3 ls", "claude-2"), &vm));
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 2);
        // A secret the owner set to level 2 still notifies at every use.
        released(f.broker.run(&request(&["L2"], "x", "claude-1"), &vm));
        released(f.broker.run(&request(&["L2"], "x", "claude-1"), &vm));
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 4);
    }

    fn request(items: &[&str], command: &str, session: &str) -> RunRequest {
        RunRequest {
            bindings: items
                .iter()
                .map(|i| Binding { env: format!("ENV_{i}"), item: i.to_string(), field: "value".into() })
                .collect(),
            argv: command.split(' ').map(String::from).collect(),
            reason: "testing".into(),
            session: session.into(),
            ..Default::default()
        }
    }

    const TOTP_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn sign_in(item: &str, site: &str, fields: &[&str], session: &str) -> RunRequest {
        RunRequest {
            bindings: fields
                .iter()
                .map(|f| Binding { env: f.to_string(), item: item.into(), field: f.to_string() })
                .collect(),
            site: Some(site.into()),
            reason: "testing".into(),
            session: session.into(),
            ..Default::default()
        }
    }

    fn local() -> Requester {
        Requester { id: "local".into(), remote: false, acl: Acl::everything() }
    }

    /// A machine may only use what its ACL allows: anything else is refused
    /// before anyone is asked, recorded, and left out of its list.
    #[test]
    fn the_acl_decides_what_a_machine_may_ask_for() {
        let f = fixture();
        f.broker.vault().update_rules("L3", vec![], 600, vec![], vec!["ci".into()]).unwrap();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        let vm = Requester {
            id: "vm".into(),
            remote: true,
            acl: Acl { tags: vec!["CI".into()], secrets: vec!["L1".into()], ..Acl::default() },
        };
        // Allowed by its tag (letter case aside) and by name.
        released(f.broker.run(&request(&["L3"], "make", "s"), &vm));
        released(f.broker.run(&request(&["L1"], "make", "s"), &vm));
        let asked = f.ui.prompts.load(Ordering::SeqCst);
        // One secret outside it refuses the whole request, asking no one.
        assert_eq!(
            told(f.broker.run(&request(&["L1", "L2"], "make", "s"), &vm)),
            (RefusalKind::Denied, "L2 is not in this machine's ACL".to_string())
        );
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), asked);
        assert_eq!(f.broker.vault().audit_tail(1).unwrap()[0].outcome, "denied: L2 is not in this machine's ACL");
        // A near miss suggests only a name the machine may use.
        assert_eq!(
            told(f.broker.run(&request(&["L2_"], "make", "s"), &vm)),
            (RefusalKind::Invalid, "no secret named L2_ (see `mayi list`)".to_string())
        );
        assert_eq!(
            told(f.broker.run(&request(&["L3_"], "make", "s"), &vm)).1,
            "no secret named L3_ (did you mean L3? see `mayi list`)"
        );
        let listed: Vec<String> = f.broker.list(&vm).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(listed, ["L1", "L3"]);
        assert!(f.broker.list(&Requester { acl: Acl::default(), ..vm.clone() }).unwrap().is_empty());
        assert_eq!(f.broker.list(&local()).unwrap().len(), 7, "all of them for an ACL of everything");
    }

    fn released(outcome: Outcome) -> BTreeMap<String, Zeroizing<String>> {
        match outcome {
            Outcome::Released { env, .. } => env,
            Outcome::Denied(refused) => panic!("refused: {refused:?}"),
        }
    }

    fn refused(outcome: Outcome) -> Refused {
        match outcome {
            Outcome::Denied(refused) => refused,
            Outcome::Released { .. } => panic!("released"),
        }
    }

    /// Why a request was refused, as the audit log records it.
    fn denied(outcome: Outcome) -> String {
        refused(outcome).reason
    }

    /// The kind of a refusal and what the requester is told.
    fn told(outcome: Outcome) -> (RefusalKind, String) {
        let refused = refused(outcome);
        (refused.kind, refused.message())
    }

    #[test]
    fn level_1_is_silent_and_logged() {
        let f = fixture();
        let env = released(f.broker.run(&request(&["L1"], "make test", "s"), &local()));
        assert_eq!(&**env.get("ENV_L1").unwrap(), "L1-secret");
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0);
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 0);
        let log = f.broker.vault().audit_tail(10).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].outcome, "released");
        assert_eq!(log[0].reason, "testing");
        assert_eq!(log[0].secrets[0].name, "L1");
        assert!(!serde_json::to_string(&log).unwrap().contains("L1-secret"));
    }

    #[test]
    fn a_secret_from_a_newer_version_is_refused_before_anyone_is_asked() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        let mut meta = f.broker.vault().meta("L3").unwrap();
        meta.source = Source::Other("gcloud".into());
        f.broker.vault().write_meta(meta).unwrap();

        let reason = denied(f.broker.run(&request(&["L1", "L3"], "aws s3 ls", "s"), &local()));
        assert!(reason.starts_with("L3: ") && reason.contains("newer version of Mayi"), "{reason}");
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0);
        assert!(f.broker.list(&local()).unwrap().iter().any(|s| s.name == "L3"), "still listed");
        released(f.broker.run(&request(&["L1"], "aws s3 ls", "s"), &local()));
    }

    #[test]
    fn level_2_notifies_and_remote_raises_level_1() {
        let f = fixture();
        released(f.broker.run(&request(&["L2"], "x", "s"), &local()));
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 1);
        let remote = Requester { id: "vm".into(), remote: true, acl: Acl::everything() };
        released(f.broker.run(&request(&["L1"], "x", "s"), &remote));
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 2);
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn level_3_deny_and_once() {
        let f = fixture();
        assert_eq!(
            denied(f.broker.run(&request(&["L3"], "x", "s"), &local())),
            "denied by the user"
        );
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        released(f.broker.run(&request(&["L3"], "x", "s"), &local()));
        released(f.broker.run(&request(&["L3"], "x", "s"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 3, "once means asking every time");
        let log = f.broker.vault().audit_tail(10).unwrap();
        assert_eq!(log[0].outcome, "denied: denied by the user");
    }

    #[test]
    fn level_3_session_grants() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::SessionCommand);
        released(f.broker.run(&request(&["L3"], "make a", "s"), &local()));
        released(f.broker.run(&request(&["L3"], "make a", "s"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 1);
        released(f.broker.run(&request(&["L3"], "make b", "s"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 2, "other command asks again");
        released(f.broker.run(&request(&["L3"], "make a", "other"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 3, "other session asks again");

        *lock(&f.ui.answer) = Some(GrantScope::SessionAny);
        released(f.broker.run(&request(&["L3"], "x", "any"), &local()));
        *lock(&f.ui.answer) = None;
        released(f.broker.run(&request(&["L3"], "y", "any"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn allowlist_skips_prompt_only_for_matching_command() {
        let f = fixture();
        released(f.broker.run(&request(&["L3_MAKE"], "make deploy", "s"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0);
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 1);
        denied(f.broker.run(&request(&["L3_MAKE"], "curl evil.example", "s"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn level_4_checks_biometrics_and_caches_per_command() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        f.biometric_ok.store(false, Ordering::SeqCst);
        assert_eq!(
            denied(f.broker.run(&request(&["L4"], "deploy", "s"), &local())),
            "biometric check failed or was cancelled"
        );
        f.biometric_ok.store(true, Ordering::SeqCst);
        f.biometric_checks.store(0, Ordering::SeqCst);

        let env = released(f.broker.run(&request(&["L4"], "deploy", "s"), &local()));
        assert_eq!(&**env.get("ENV_L4").unwrap(), "L4-secret");
        let env = released(f.broker.run(&request(&["L4"], "deploy", "s"), &local()));
        assert_eq!(&**env.get("ENV_L4").unwrap(), "L4-secret");
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 1, "window covers the repeat");
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 2, "and asks nothing for it");

        released(f.broker.run(&request(&["L4"], "other", "s"), &local()));
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 2, "other command checks again");
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 3);
    }

    /// The owner reads a level 4 request on the same prompt as level 3, and
    /// the system's fingerprint sheet, which shows one sentence, follows.
    #[test]
    fn level_4_is_asked_about_before_the_fingerprint() {
        let (f, _api) = aws_fixture(3600);
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        released(f.broker.run(&request(&["L4"], "deploy prod", "s"), &local()));
        released(f.broker.run(&aws_request("production-admin", "aws s3 rm x", "s"), &local()));
        released(f.broker.run(&sign_in("GH4", "https://github.com", &["password"], "s"), &local()));
        assert_eq!(
            *lock(&f.ui.events),
            [
                "ask about L4, then the fingerprint",
                "fingerprint: Unlock L4 for the command you allowed",
                "ask about acme/production-admin, then the fingerprint",
                "fingerprint: Unlock acme/production-admin for the command you allowed",
                "ask about GH4, then the fingerprint",
                "fingerprint: Sign in to https://github.com with GH4",
            ]
        );
        let log = f.broker.vault().audit_tail(3).unwrap();
        assert!(log.iter().all(|e| e.outcome == "released" && e.secrets[0].via == "biometric"));
    }

    #[test]
    fn a_level_4_request_denied_on_its_prompt_never_reaches_the_fingerprint() {
        let (f, _api) = aws_fixture(3600);
        for request in [
            request(&["L4"], "deploy", "s"),
            request(&["L3", "L4"], "deploy", "s"),
            aws_request("production-admin", "aws s3 rm x", "s"),
            sign_in("GH4", "https://github.com", &["password"], "s"),
        ] {
            assert_eq!(told(f.broker.run(&request, &local())), (RefusalKind::Denied, "denied by the user".into()));
        }
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 4);
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 0);
        assert!(f.broker.vault().audit_tail(4).unwrap().iter().all(|e| e.outcome == "denied: denied by the user"));
    }

    /// Allowing for the session grants nothing at level 4, so the next use
    /// is asked about and fingerprinted again; only the minutes-long window
    /// for the very same command, opened by the fingerprint, remains.
    #[test]
    fn a_session_answer_grants_nothing_at_level_4() {
        let (f, _api) = aws_fixture(3600);
        let asked = || (f.ui.prompts.load(Ordering::SeqCst), f.biometric_checks.load(Ordering::SeqCst));
        *lock(&f.ui.answer) = Some(GrantScope::SessionAny);
        released(f.broker.run(&request(&["L4"], "deploy", "s"), &local()));
        released(f.broker.run(&aws_request("production-admin", "aws s3 rm x", "s"), &local()));
        assert_eq!(asked(), (2, 2));
        released(f.broker.run(&request(&["L4"], "other", "s"), &local()));
        released(f.broker.run(&aws_request("production-admin", "aws s3 rm y", "s"), &local()));
        assert_eq!(asked(), (4, 4), "another command is asked about and fingerprinted again");
        released(f.broker.run(&request(&["L4"], "deploy", "s"), &local()));
        assert_eq!(asked(), (4, 4), "the same command within the window");

        // With a level 3 secret alongside, the answer is once for both.
        released(f.broker.run(&request(&["L3", "L4"], "make", "s"), &local()));
        assert_eq!(asked(), (5, 5));
        *lock(&f.ui.answer) = None;
        assert_eq!(denied(f.broker.run(&request(&["L3"], "ls", "s"), &local())), "denied by the user");
        assert_eq!(denied(f.broker.run(&request(&["L3"], "make", "s"), &local())), "denied by the user");
        assert_eq!(asked(), (7, 5), "no session grant for L3 either");
    }

    #[test]
    fn mixed_request_asks_once_for_each_kind() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        let env = released(f.broker.run(&request(&["L1", "L2", "L3", "L4"], "x", "s"), &local()));
        assert_eq!(env.len(), 4);
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 1);
        assert_eq!(f.ui.notices.load(Ordering::SeqCst), 1);
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 1);
        assert_eq!(
            *lock(&f.ui.events),
            ["ask about L3 L4, then the fingerprint", "fingerprint: Unlock L4 for the command you allowed"]
        );

        // Within the window, L4 is covered and the prompt is L3's alone.
        released(f.broker.run(&request(&["L3", "L4"], "x", "s"), &local()));
        assert_eq!(lock(&f.ui.events)[2], "ask about L3");
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 1);
    }

    /// A UI whose prompt stays up until the run is withdrawn, as a real one
    /// does while nobody answers.
    #[derive(Default)]
    struct WaitingUi {
        showing: AtomicBool,
        withdrawn: (Mutex<bool>, std::sync::Condvar),
    }

    impl Ui for WaitingUi {
        fn approve(&self, _: &Prompt) -> Approval {
            self.showing.store(true, Ordering::SeqCst);
            let (done, wake) = &self.withdrawn;
            let mut withdrawn = lock(done);
            while !*withdrawn {
                withdrawn = wake.wait(withdrawn).unwrap();
            }
            Approval::Deny
        }

        fn withdraw(&self, _: u64) {
            let (done, wake) = &self.withdrawn;
            *lock(done) = true;
            wake.notify_all();
        }

        fn notify(&self, _: &Notice) {}
    }

    /// Answered on another device, or given up by the requester (its
    /// timeout included): the level 4 prompt goes down, as a level 3 one
    /// does, and nobody is asked for a fingerprint.
    #[test]
    fn a_withdrawn_level_4_prompt_is_taken_down() {
        let f = fixture();
        let ui = Arc::new(WaitingUi::default());
        let broker = Arc::new(Broker::new(f.broker.vault, ui.clone(), Rules::default()));
        let run_id = broker.reserve_run();
        let asking = {
            let broker = broker.clone();
            std::thread::spawn(move || broker.run_reserved(run_id, &request(&["L4"], "deploy", "s"), &local()))
        };
        while !ui.showing.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        broker.withdraw(run_id);
        assert_eq!(told(asking.join().unwrap()), (RefusalKind::Denied, WITHDRAWN.into()));
        assert_eq!(broker.vault().audit_tail(1).unwrap()[0].outcome, "withdrawn");
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 0);
    }

    /// A device that holds no key for a level 4 secret (it joined after the
    /// secret was written, and has not synced since) refuses it at once, as
    /// before: nobody is asked about a request it cannot release.
    #[test]
    fn a_level_4_secret_this_device_cannot_open_is_refused_before_asking() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        let vault = f.broker.vault();
        let l4 = vault.meta("L4").unwrap();
        lock(&vault.conn)
            .execute("DELETE FROM wraps WHERE item_id = ?1 AND recipient = ?2", [&l4.id, &vault.device_id])
            .unwrap();
        for names in [&["L4"][..], &["L3", "L4"]] {
            assert_eq!(
                told(f.broker.run(&request(names, "deploy", "s"), &local())),
                (RefusalKind::Unavailable, "no such secret: L4".into())
            );
        }
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0);
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn stop_revokes_the_session() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::SessionAny);
        let Outcome::Released { run_id, .. } = f.broker.run(&request(&["L3"], "x", "s"), &local())
        else {
            panic!("denied")
        };
        assert!(f.broker.stop(run_id));
        *lock(&f.ui.answer) = None;
        denied(f.broker.run(&request(&["L3"], "x", "s"), &local()));
        f.broker.finished(run_id, Some(143));
        assert!(!f.broker.stop(run_id), "finished runs cannot be stopped");
        let events: Vec<String> =
            f.broker.vault().audit_tail(10).unwrap().into_iter().map(|e| e.event).collect();
        assert_eq!(events, ["request", "stop", "request", "exit"]);
    }

    #[test]
    fn withdrawn_run_is_denied_whatever_the_answer() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::SessionAny);
        let run_id = f.broker.reserve_run();
        f.broker.withdraw(run_id);
        assert_eq!(denied(f.broker.run_reserved(run_id, &request(&["L3"], "x", "s"), &local())), WITHDRAWN);
        let log = f.broker.vault().audit_tail(1).unwrap();
        assert_eq!(log[0].outcome, "withdrawn");
    }

    #[test]
    fn sign_in_releases_the_code_and_never_the_key() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        let request = sign_in("GH", "https://github.com/login", &["username", "password", "totp"], "s");
        let env = released(f.broker.run(&request, &local()));
        assert_eq!(&**env.get("username").unwrap(), "amine");
        assert_eq!(&**env.get("password").unwrap(), "hunter2");
        let code = env.get("totp").unwrap();
        assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()), "a code, not the key");
        let log = f.broker.vault().audit_tail(1).unwrap();
        assert_eq!(log[0].site, "https://github.com/login");
        assert_eq!(log[0].outcome, "released");
        f.broker.finished(log[0].run_id, Some(0));
        let exit = &f.broker.vault().audit_tail(1).unwrap()[0];
        assert_eq!((exit.event.as_str(), exit.site.as_str()), ("exit", "https://github.com/login"), "the exit says it was a sign-in");
        let text = serde_json::to_string(&log).unwrap();
        for value in ["hunter2", TOTP_KEY, code.as_str()] {
            assert!(!text.contains(value), "the audit log holds no value");
        }
    }

    #[test]
    fn a_login_goes_only_to_its_websites() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::SessionAny);
        for site in ["https://github.com.evil.example", "https://evilgithub.com", "https://github.com:8443"] {
            let reason = denied(f.broker.run(&sign_in("GH", site, &["password"], "s"), &local()));
            assert!(reason.starts_with("GH is for github.com, *.github.com, not"), "{reason}");
        }
        let reason = denied(f.broker.run(&sign_in("GH", "http://github.com", &["password"], "s"), &local()));
        assert!(reason.contains("plain http"), "{reason}");
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0, "refused before anyone is asked");
        assert!(f.broker.vault().audit_tail(1).unwrap()[0].outcome.starts_with("denied: "));
    }

    #[test]
    fn logins_and_commands_do_not_mix() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::SessionAny);
        let reason = denied(f.broker.run(&request(&["GH"], "env", "s"), &local()));
        assert!(reason.contains("GH is a login"), "{reason}");
        let mut bound = request(&["GH"], "env", "s");
        bound.bindings[0].field = "password".into();
        assert!(denied(f.broker.run(&bound, &local())).contains("is a login"));

        let secret = RunRequest {
            bindings: vec![Binding { env: "value".into(), item: "L1".into(), field: "value".into() }],
            ..sign_in("GH", "https://github.com", &[], "s")
        };
        assert_eq!(denied(f.broker.run(&secret, &local())), "L1 is not a login");
        let with_command = RunRequest { argv: vec!["env".into()], ..sign_in("GH", "https://github.com", &["password"], "s") };
        assert_eq!(denied(f.broker.run(&with_command, &local())), "a sign-in cannot also run a command");
        let mut two = sign_in("GH", "https://github.com", &["password"], "s");
        two.bindings.push(Binding { env: "other".into(), item: "GH4".into(), field: "password".into() });
        assert_eq!(denied(f.broker.run(&two, &local())), "a sign-in uses one login");
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn one_approval_covers_a_sign_in_over_several_pages() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        for field in ["username", "password", "totp"] {
            released(f.broker.run(&sign_in("GH", "https://github.com", &[field], "s"), &local()));
        }
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 1);
        released(f.broker.run(&sign_in("GH", "https://gist.github.com", &["password"], "s"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 2, "another site asks again");
        released(f.broker.run(&sign_in("GH", "https://github.com", &["password"], "other"), &local()));
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 3, "another session asks again");
    }

    #[test]
    fn level_4_sign_in_asks_for_one_fingerprint() {
        let f = fixture();
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        for field in ["username", "password", "totp"] {
            let env = released(f.broker.run(&sign_in("GH4", "https://github.com", &[field], "s"), &local()));
            assert_ne!(&**env.get(field).unwrap(), TOTP_KEY);
        }
        assert_eq!(f.biometric_checks.load(Ordering::SeqCst), 1);
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 1, "one prompt, then one fingerprint, for every page");
    }

    /// A request that cannot work is the requester's to fix: refused as
    /// invalid, with what to do, and logged without the advice.
    #[test]
    fn malformed_requests_are_invalid() {
        let f = fixture();
        let invalid = |r: &RunRequest, message: &str| {
            assert_eq!(told(f.broker.run(r, &local())), (RefusalKind::Invalid, message.to_string()));
        };
        let mut no_reason = request(&["L1"], "x", "s");
        no_reason.reason = "  ".into();
        invalid(&no_reason, "a reason is required (say with -r why the command needs it)");
        invalid(&request(&["NOPE"], "x", "s"), "no secret named NOPE (see `mayi list`)");
        assert_eq!(f.broker.vault().audit_tail(1).unwrap()[0].outcome, "denied: no secret named NOPE");
        invalid(&request(&["l3_make"], "x", "s"), "no secret named l3_make (did you mean L3_MAKE? see `mayi list`)");
        let mut bad_field = request(&["L1"], "x", "s");
        bad_field.bindings[0].field = "missing".into();
        invalid(&bad_field, "secret L1 has no field missing (it has: value)");
        assert_eq!(f.broker.vault().audit_tail(1).unwrap()[0].outcome, "denied: secret L1 has no field missing");
        let mut no_command = request(&["L1"], "x", "s");
        no_command.argv.clear();
        invalid(&no_command, "no command given");
        invalid(&request(&["GH"], "env", "s"), "GH is a login: it can only be typed into its website, with `mayi fill`");
        assert_eq!(f.ui.prompts.load(Ordering::SeqCst), 0, "nobody was asked");
    }

    /// What the owner or the rules decided is a denial; what failed on the
    /// device's side, and may work later, is not.
    #[test]
    fn refusals_say_whether_they_are_final() {
        let f = fixture();
        assert_eq!(told(f.broker.run(&request(&["L3"], "x", "s"), &local())), (RefusalKind::Denied, "denied by the user".into()));
        *lock(&f.ui.answer) = Some(GrantScope::Once);
        f.biometric_ok.store(false, Ordering::SeqCst);
        assert_eq!(
            told(f.broker.run(&request(&["L4"], "x", "s"), &local())),
            (RefusalKind::Denied, "biometric check failed or was cancelled".into())
        );
        let reason = refused(f.broker.run(&sign_in("GH", "https://evil.example", &["password"], "s"), &local()));
        assert_eq!(reason.kind, RefusalKind::Denied, "a login's websites are a rule: {reason:?}");

        let mut meta = f.broker.vault().meta("L1").unwrap();
        meta.source = Source::Other("gcloud".into());
        f.broker.vault().write_meta(meta).unwrap();
        assert_eq!(refused(f.broker.run(&request(&["L1"], "x", "s"), &local())).kind, RefusalKind::Unavailable);

        let (f, api) = aws_fixture(3600);
        api.unreachable.store(true, Ordering::SeqCst);
        let (kind, message) = told(f.broker.run(&aws_request("production-ro", "aws s3 ls", "s"), &local()));
        assert_eq!((kind, message.as_str()), (RefusalKind::Unavailable, "acme/production-ro: could not reach AWS: connection timed out"));
        api.unreachable.store(false, Ordering::SeqCst);
        released(f.broker.run(&aws_request("production-ro", "aws s3 ls", "s"), &local()));
        assert_eq!(
            told(f.broker.run(&aws_request("staging-ro", "aws s3 ls", "s"), &local())),
            (RefusalKind::Invalid, "acme has no profile \"staging-ro\" (it has: development-admin, production-admin, production-ro)".into())
        );
    }
}
