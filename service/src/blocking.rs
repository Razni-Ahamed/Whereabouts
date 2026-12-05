//! Blocking rules in the engine (v0.2, design spec §5.6).
//!
//! Rules are saved in the encrypted store and applied as Windows Filtering
//! Platform filters (`win-firewall`). This module keeps the two in step:
//!
//! - **At start-up** it makes the firewall match the saved rules: it adds
//!   what is missing and removes what no rule asks for, so rules survive
//!   restarts and upgrades (uninstalling removes all filters).
//! - **Domain rules** are blocked by address: when the Windows DNS service
//!   confirms that a blocked domain (or a subdomain) resolved to an address,
//!   that address is blocked for the rule's program, or for every program.
//!   Only *confirmed* answers count, so an app cannot fake a lookup to get
//!   an innocent address blocked for everyone. Learned addresses expire a
//!   day after they were learned unless the domain resolves to them again,
//!   because shared cloud addresses get reused by other sites.
//! - **Pause** removes every filter but keeps the rules; resuming re-applies
//!   them. The paused state is saved.

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::service_rules::{self, ServiceSource};
use whereabouts_core::text::display_safe;
use whereabouts_ipc::{MAX_RULE_PATH, MAX_RULES, Response, RuleSpec, RuleView};
use whereabouts_store::{RuleTarget, Store, StoredRule};
use whereabouts_win_capture::identity::same_file;
use whereabouts_win_capture::service::RunningService;
use whereabouts_win_firewall::{Block, BlockError, Firewall, check_guard, normalize_path};

/// The saved setting for "blocking is paused".
const PAUSED_SETTING: &str = "blocking_paused";

/// How long a learned address stays blocked without being seen again.
const LEARNED_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// After this long, a learned address seen again is re-added with a fresh
/// time (so it does not expire while the domain still uses it).
const REFRESH_AFTER: Duration = Duration::from_secs(12 * 60 * 60);

/// Most learned addresses kept per domain rule; the oldest go first.
const MAX_LEARNED_PER_RULE: usize = 256;

/// Longest domain name accepted (DNS limit).
const MAX_DOMAIN: usize = 253;

/// Most addresses remembered as used by unblocked domains.
const MAX_SHARED: usize = 4096;

/// Checks a rule from a client and puts it in its one saved spelling:
/// program paths must exist and are normalised, domains are cleaned, and
/// what Whereabouts never blocks (core Windows programs, DNS servers, the
/// local network...) is refused before anything is saved.
pub fn checked_target(spec: RuleSpec, services: &dyn ServiceSource) -> Result<RuleTarget, String> {
    let program = |path: &str| -> Result<String, String> {
        if path.chars().count() > MAX_RULE_PATH {
            return Err(format!(
                "the program path is longer than {MAX_RULE_PATH} characters"
            ));
        }
        let normal =
            normalize_path(Path::new(path)).map_err(|e| format!("{}: {e}", display_safe(path)))?;
        if !is_program(&normal) {
            return Err(format!(
                "{} is not a program, so it cannot be blocked",
                display_safe(path)
            ));
        }
        check_guard(&Block::App {
            path: normal.clone(),
        })
        .map_err(|refusal| format!("not blocked: {refusal}"))?;
        normal
            .into_os_string()
            .into_string()
            .map_err(|_| String::from("the program path is not valid text"))
    };
    match spec {
        RuleSpec::App { path } => Ok(RuleTarget::App {
            path: program(&path)?,
        }),
        RuleSpec::Domain { name, app } => Ok(RuleTarget::Domain {
            name: clean_domain(&name)?,
            app: app.as_deref().map(program).transpose()?,
        }),
        RuleSpec::Address { ip, app } => {
            let ip = ip.to_canonical();
            let app = app.as_deref().map(program).transpose()?;
            check_guard(&Block::Address {
                ip,
                app: None,
                via: None,
                learned: 0,
            })
            .map_err(|refusal| format!("not blocked: {refusal}"))?;
            Ok(RuleTarget::Address { ip, app })
        }
        RuleSpec::Service { name } => {
            service_rules::plan(&name, services)
                .map_err(|refusal| format!("not blocked: {refusal}"))?;
            Ok(RuleTarget::Service {
                name: name.to_lowercase(),
            })
        }
    }
}

/// A saved rule as clients see it.
fn view(state: &RuleState) -> RuleView {
    RuleView {
        id: state.rule.id,
        rule: match &state.rule.target {
            RuleTarget::App { path } => RuleSpec::App { path: path.clone() },
            RuleTarget::Domain { name, app } => RuleSpec::Domain {
                name: name.clone(),
                app: app.clone(),
            },
            RuleTarget::Address { ip, app } => RuleSpec::Address {
                ip: *ip,
                app: app.clone(),
            },
            RuleTarget::Service { name } => RuleSpec::Service { name: name.clone() },
        },
        created_secs: unix_secs(state.rule.created),
        blocked_addresses: u64::try_from(state.learned).unwrap_or(u64::MAX),
        label: state.label.clone(),
        lifted: state.lifted.clone(),
    }
}

/// What a client asked the engine to do with the rules.
#[derive(Debug)]
pub enum RuleCommand {
    List,
    Add(RuleSpec),
    Remove(i64),
    SetPaused(bool),
}

/// The engine's blocking: started when the first rule exists, so the
/// firewall is not touched until the user blocks something.
pub struct Blocking<F: Firewalls> {
    blocker: Option<Blocker<F>>,
    open: fn() -> io::Result<F>,
    /// The SHA-256 each app rule's program had when the rule was made, by
    /// lower-case path (also saved, see [`PIN_SETTING`]).
    pins: HashMap<String, String>,
    /// When copies of blocked programs were blocked lately (for the limit).
    auto_added: Vec<SystemTime>,
    services: Services,
}

/// Where Windows services are looked up.
type Services = Arc<dyn ServiceSource + Send + Sync>;

/// Saved setting holding an app rule's pinned SHA-256, followed by the
/// lower-case program path.
const PIN_SETTING: &str = "app_rule_sha256:";

/// The pin of a program whose file could not be read: never matches.
const NO_PIN: &str = "-";

/// Saved setting marking an app rule as one Whereabouts added for a copy:
/// followed by the copy's lower-case path, it holds the blocked program the
/// copy was found to match.
const COPY_SETTING: &str = "app_rule_copy_of:";

/// Copies are blocked only while this many rule slots stay free, so that
/// copies can never use up the user's own rules.
const COPY_HEADROOM: usize = 64;

/// At most this many copies are blocked per hour.
const COPIES_PER_HOUR: usize = 5;

impl<F: Firewalls> std::fmt::Debug for Blocking<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blocking")
            .field("blocker", &self.blocker)
            .finish_non_exhaustive()
    }
}

impl<F: Firewalls> Blocking<F> {
    /// Starts blocking if rules are saved; otherwise waits for the first
    /// rule. Problems are reported, not fatal: capture carries on.
    pub fn start(open: fn() -> io::Result<F>, store: Option<&Store>, now: SystemTime) -> Self {
        let mut blocking = Self {
            blocker: None,
            open,
            pins: HashMap::new(),
            auto_added: Vec::new(),
            services: Arc::new(service_rules::Windows),
        };
        if let Some(store) = store {
            match store.rules() {
                Ok(rules) if rules.is_empty() => {}
                Ok(_) => {
                    if let Err(error) = blocking.ensure(store, now) {
                        report!("warning: blocking rules are not applied: {error}");
                    }
                }
                Err(error) => report!("warning: could not read the blocking rules: {error}"),
            }
        }
        blocking
    }

    /// The running blocker, started if needed.
    fn ensure(&mut self, store: &Store, now: SystemTime) -> Result<&mut Blocker<F>, String> {
        if self.blocker.is_none() {
            let firewall =
                (self.open)().map_err(|e| format!("could not open the firewall: {e}"))?;
            let (blocker, warnings) =
                Blocker::start_with(firewall, Arc::clone(&self.services), store, now)?;
            for warning in warnings {
                report!("warning: blocking: {warning}");
            }
            self.blocker = Some(blocker);
        }
        self.blocker
            .as_mut()
            .ok_or_else(|| String::from("blocking did not start"))
    }

    /// Called for each answer the Windows DNS service confirmed.
    pub fn on_confirmed_answer(
        &mut self,
        name: &str,
        aliases: &[String],
        addresses: &[IpAddr],
        now: SystemTime,
    ) {
        if let Some(blocker) = self.blocker.as_mut() {
            blocker.on_confirmed_chain(name, aliases, addresses, now);
        }
    }

    /// Called with each new list of Windows services (see
    /// [`Blocker::recheck_services`]).
    pub fn recheck_services(&mut self, running: &[RunningService], now: SystemTime) -> Vec<String> {
        self.blocker
            .as_mut()
            .map_or_else(Vec::new, |blocker| blocker.recheck_services(running, now))
    }

    /// If the program at `path`, whose file's SHA-256 is `sha256`, is a
    /// byte-identical copy (or a link) of a program an app rule blocks, and
    /// may be blocked now, the blocked program's path. App rules match a
    /// path, so a copy elsewhere was not blocked (a blocked app could even
    /// copy itself).
    ///
    /// A blocked program is compared by the SHA-256 it had when its rule was
    /// made (pinned), never by the file now at its path: that file may be in
    /// a folder any program of the user can write to, and swapping in
    /// another program's file must not get that other program blocked.
    /// Copies are blocked only while [`COPY_HEADROOM`] rule slots stay free
    /// and at most [`COPIES_PER_HOUR`] an hour, so programs cannot use up the
    /// rules. `None` while paused, or if `path` itself is blocked.
    pub fn copy_of(
        &mut self,
        store: &mut Store,
        path: &str,
        sha256: &str,
        now: SystemTime,
    ) -> Option<String> {
        let blocker = self.blocker.as_ref()?;
        if blocker.paused || blocker.rules.len() + COPY_HEADROOM > MAX_RULES {
            return None;
        }
        let hour_ago = now.checked_sub(Duration::from_secs(60 * 60))?;
        self.auto_added.retain(|&at| at > hour_ago);
        if self.auto_added.len() >= COPIES_PER_HOUR {
            return None;
        }
        let blocked: Vec<String> = blocker
            .rules
            .iter()
            .filter_map(|rule| match &rule.target {
                RuleTarget::App { path } => Some(path.clone()),
                _ => None,
            })
            .collect();
        if blocked
            .iter()
            .any(|program| same_path(Path::new(program), Path::new(path)))
        {
            return None;
        }
        // A copy that Windows or an administrator put there, and that only
        // they can change, is not a way around a block: it is, for example,
        // Windows' own curl.exe, of which the user blocked a copy. Checked by
        // owner and permissions, not by folder (normal accounts can write to
        // some folders under Windows). A hard link of a blocked program is
        // the very same file, with the same owner, so it is never exempt.
        let link_of_blocked = blocked
            .iter()
            .any(|program| same_file(Path::new(program), Path::new(path)));
        if !link_of_blocked
            && whereabouts_win_secrets::installed_by_administrators(Path::new(path))
                .unwrap_or(false)
        {
            return None;
        }
        // Only programs the user blocked count, never copies Whereabouts
        // added, so that one copy cannot lead to the next.
        let original = blocked.into_iter().find(|program| {
            !is_copy_rule(store, program) && self.pinned(store, program).as_deref() == Some(sha256)
        })?;
        self.auto_added.push(now);
        Some(original)
    }

    /// Blocks `copy`, a copy of the blocked program `original`, with a rule
    /// of its own that is removed again with the original's rule.
    pub fn block_copy(
        &mut self,
        store: &mut Store,
        copy: &str,
        original: &str,
        now: SystemTime,
    ) -> Response {
        let answer = self.answer(
            Some(store),
            RuleCommand::Add(RuleSpec::App {
                path: copy.to_owned(),
            }),
            now,
        );
        if let Response::RuleAdded { already: false, id } = answer {
            // The rule's own spelling of the path (checked_target).
            let saved = self.blocker.as_ref().and_then(|blocker| {
                blocker
                    .rules
                    .iter()
                    .find(|r| r.id == id)
                    .and_then(|r| match &r.target {
                        RuleTarget::App { path } => Some(path.clone()),
                        _ => None,
                    })
            });
            if let Some(saved) = saved {
                let key = format!("{COPY_SETTING}{}", saved.to_lowercase());
                if let Err(error) = store.set_setting(&key, original) {
                    report!("warning: could not save that {saved} is a copy: {error}");
                }
            }
        }
        answer
    }

    /// Pins (and saves) the SHA-256 of the file now at `program`: called
    /// when its rule is made, the moment the user chose to block it. A file
    /// that cannot be read is pinned as [`NO_PIN`], which never matches, so
    /// no later file at that path can be pinned in its place.
    fn pin(&mut self, store: &mut Store, program: &str) {
        let key = program.to_lowercase();
        let hash = hash_file(program).unwrap_or_else(|| String::from(NO_PIN));
        if let Err(error) = store.set_setting(&format!("{PIN_SETTING}{key}"), &hash) {
            report!("warning: could not save the fingerprint of {program}: {error}");
        }
        self.pins.insert(key, hash);
    }

    /// Forgets the fingerprint of a program whose rule was removed.
    fn unpin(&mut self, store: &mut Store, program: &str) {
        let key = program.to_lowercase();
        self.pins.remove(&key);
        if let Err(error) = store.remove_setting(&format!("{PIN_SETTING}{key}")) {
            report!("warning: could not forget the fingerprint of {program}: {error}");
        }
    }

    /// The pinned SHA-256 of an app rule's program, if it has one. Never
    /// pinned here, from whatever file is at the path when a copy shows up:
    /// rules without a pin get no copy matching.
    fn pinned(&mut self, store: &Store, program: &str) -> Option<String> {
        let key = program.to_lowercase();
        let hash = match self.pins.get(&key) {
            Some(hash) => hash.clone(),
            None => {
                let hash = store.setting(&format!("{PIN_SETTING}{key}")).ok()??;
                self.pins.insert(key, hash.clone());
                hash
            }
        };
        (hash != NO_PIN).then_some(hash)
    }

    /// Removes the rules Whereabouts added for copies of `original`, whose
    /// own rule was just removed: lifting a block lifts it for its copies.
    fn remove_copies_of(&mut self, store: &mut Store, original: &str, now: SystemTime) {
        let Some(blocker) = self.blocker.as_ref() else {
            return;
        };
        let copies: Vec<(i64, String)> = blocker
            .rules
            .iter()
            .filter_map(|rule| match &rule.target {
                RuleTarget::App { path } => Some((rule.id, path.clone())),
                _ => None,
            })
            .filter(|(_, path)| {
                let key = format!("{COPY_SETTING}{}", path.to_lowercase());
                store
                    .setting(&key)
                    .ok()
                    .flatten()
                    .is_some_and(|of| same_path(Path::new(&of), Path::new(original)))
            })
            .collect();
        for (id, path) in copies {
            if let Some(blocker) = self.blocker.as_mut()
                && let Err(error) = blocker.remove(store, id, now)
            {
                report!("warning: could not lift the block of {path}, a copy: {error}");
                continue;
            }
            self.unpin(store, &path);
            let _ = store.remove_setting(&format!("{COPY_SETTING}{}", path.to_lowercase()));
        }
    }

    /// Pins the app rules saved before fingerprints existed, once, when the
    /// service starts (after an update), rather than whenever a copy shows
    /// up, a moment another program could choose.
    pub fn pin_existing(&mut self, store: Option<&mut Store>) {
        let (Some(store), Some(blocker)) = (store, self.blocker.as_ref()) else {
            return;
        };
        let unpinned: Vec<String> = blocker
            .rules
            .iter()
            .filter_map(|rule| match &rule.target {
                RuleTarget::App { path } => Some(path.clone()),
                _ => None,
            })
            .filter(|path| {
                let key = format!("{PIN_SETTING}{}", path.to_lowercase());
                matches!(store.setting(&key), Ok(None))
            })
            .collect();
        for program in unpinned {
            self.pin(store, &program);
        }
    }

    /// Called on each refresh.
    pub fn expire(&mut self, now: SystemTime) {
        if let Some(blocker) = self.blocker.as_mut() {
            blocker.expire(now);
        }
    }

    /// How many rules are saved, and whether blocking is paused (for the
    /// status).
    pub fn summary(&self) -> (u64, bool) {
        self.blocker.as_ref().map_or((0, false), |b| {
            (u64::try_from(b.rules.len()).unwrap_or(u64::MAX), b.paused)
        })
    }

    /// Answers a client's rule command.
    pub fn answer(
        &mut self,
        store: Option<&mut Store>,
        command: RuleCommand,
        now: SystemTime,
    ) -> Response {
        let error = |message: String| Response::Error { message };
        let Some(store) = store else {
            return error(String::from(
                "blocking rules need the saved data, which is not available",
            ));
        };
        let services = Arc::clone(&self.services);
        let listed = |blocker: Option<&Blocker<F>>, store: &Store| -> Response {
            match blocker {
                Some(blocker) => Response::Rules {
                    rules: blocker.states().iter().map(view).collect(),
                    paused: blocker.paused,
                },
                // Not started: no rules were saved yet (or applying them
                // failed); list what is saved.
                None => match (store.rules(), store.setting(PAUSED_SETTING)) {
                    (Ok(rules), Ok(paused)) => Response::Rules {
                        rules: rules
                            .into_iter()
                            .map(|rule| {
                                view(&RuleState {
                                    label: rule_label(&rule, &*services),
                                    rule,
                                    learned: 0,
                                    lifted: None,
                                })
                            })
                            .collect(),
                        paused: paused.as_deref() == Some("true"),
                    },
                    (Err(e), _) | (_, Err(e)) => Response::Error {
                        message: format!("could not read the rules: {e}"),
                    },
                },
            }
        };
        match command {
            RuleCommand::List => listed(self.blocker.as_ref(), store),
            RuleCommand::Add(spec) => {
                let target = match checked_target(spec, &*self.services) {
                    Ok(target) => target,
                    Err(message) => return error(message),
                };
                let program = match &target {
                    RuleTarget::App { path } => Some(path.clone()),
                    _ => None,
                };
                match self
                    .ensure(store, now)
                    .and_then(|blocker| blocker.add(store, target, now))
                {
                    Ok((id, already)) => {
                        // What the user blocked is this file as it is now.
                        if let (Some(program), false) = (program, already) {
                            self.pin(store, &program);
                        }
                        Response::RuleAdded { id, already }
                    }
                    Err(message) => error(message),
                }
            }
            RuleCommand::Remove(id) => {
                let program = self.blocker.as_ref().and_then(|blocker| {
                    blocker
                        .rules
                        .iter()
                        .find(|r| r.id == id)
                        .and_then(|r| match &r.target {
                            RuleTarget::App { path } => Some(path.clone()),
                            _ => None,
                        })
                });
                match self
                    .ensure(store, now)
                    .and_then(|blocker| blocker.remove(store, id, now))
                {
                    Ok(true) => {
                        if let Some(program) = program {
                            self.unpin(store, &program);
                            let _ = store.remove_setting(&format!(
                                "{COPY_SETTING}{}",
                                program.to_lowercase()
                            ));
                            self.remove_copies_of(store, &program, now);
                        }
                        listed(self.blocker.as_ref(), store)
                    }
                    Ok(false) => error(format!("there is no rule {id}")),
                    Err(message) => error(message),
                }
            }
            RuleCommand::SetPaused(paused) => {
                match self
                    .ensure(store, now)
                    .and_then(|blocker| blocker.set_paused(store, paused, now))
                {
                    Ok(warnings) => {
                        for warning in warnings {
                            report!("warning: blocking: {warning}");
                        }
                        listed(self.blocker.as_ref(), store)
                    }
                    Err(message) => error(message),
                }
            }
        }
    }
}

/// The firewall operations the blocker needs (the real firewall, or a fake
/// in tests).
pub trait Firewalls {
    fn block(&mut self, block: &Block) -> Result<(), BlockError>;
    fn block_service(&mut self, key: &str, sid: &str) -> Result<(), BlockError>;
    fn unblock(&mut self, block: &Block) -> io::Result<bool>;
    fn current(&self) -> io::Result<Vec<Block>>;
    fn remove_all(&mut self) -> io::Result<usize>;
}

impl Firewalls for Firewall {
    fn block(&mut self, block: &Block) -> Result<(), BlockError> {
        Firewall::block(self, block)
    }
    fn block_service(&mut self, key: &str, sid: &str) -> Result<(), BlockError> {
        Firewall::block_service(self, key, sid)
    }
    fn unblock(&mut self, block: &Block) -> io::Result<bool> {
        Firewall::unblock(self, block)
    }
    fn current(&self) -> io::Result<Vec<Block>> {
        self.rules()
    }
    fn remove_all(&mut self) -> io::Result<usize> {
        Firewall::remove_all(self)
    }
}

/// An address learned for a domain rule and currently blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Learned {
    rule: i64,
    ip: IpAddr,
    app: Option<PathBuf>,
    domain: String,
    learned: u64,
}

impl Learned {
    fn block(&self) -> Block {
        Block::learned_address(self.ip, self.app.clone(), &self.domain, self.learned)
    }
}

/// A rule and what is blocked for it right now, for clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleState {
    pub rule: StoredRule,
    /// Addresses currently blocked for a domain rule.
    pub learned: usize,
    /// A service rule's name for people.
    pub label: Option<String>,
    /// Why the rule's block is lifted for now.
    pub lifted: Option<String>,
}

/// What the service rules ask for.
#[derive(Debug, Default)]
struct ServiceWants {
    /// The services to block.
    keys: BTreeSet<String>,
    /// Rules that ask for less than they say, by ID, and why.
    why: HashMap<i64, String>,
}

/// A service rule's name for people; `None` for other rules.
fn rule_label(rule: &StoredRule, services: &dyn ServiceSource) -> Option<String> {
    match &rule.target {
        RuleTarget::Service { name } => Some(service_rules::label(name, services)),
        _ => None,
    }
}

/// The engine's blocking rules.
pub struct Blocker<F: Firewalls> {
    firewall: F,
    services: Services,
    /// Service rules not (fully) applied for now, by rule ID, and why.
    lifted: HashMap<i64, String>,
    /// The services now blocked in the firewall, as far as is known.
    applied: BTreeSet<String>,
    rules: Vec<StoredRule>,
    paused: bool,
    learned: Vec<Learned>,
    /// Addresses the DNS service confirmed for domains no "every app"
    /// domain rule covers, and when. "Every app" domain rules never block
    /// these: the address is shared (a CDN), or the blocked domain's owner
    /// pointed it at someone else's server.
    shared: HashMap<IpAddr, SystemTime>,
}

impl<F: Firewalls> std::fmt::Debug for Blocker<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blocker")
            .field("rules", &self.rules.len())
            .field("paused", &self.paused)
            .field("learned", &self.learned.len())
            .finish()
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A domain name in its one accepted spelling: lowercase ASCII letters,
/// digits, `-`, `_` and dots, with at least one dot and no empty labels.
/// Whether the file at `path` is a Windows program: it starts with the
/// executable header `MZ`. A document or a key file is not something that
/// connects, and checking it would only tell whether it exists.
fn is_program(path: &Path) -> bool {
    use std::io::Read;
    let mut header = [0u8; 2];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok_and(|()| &header == b"MZ")
}

pub fn clean_domain(name: &str) -> Result<String, String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= MAX_DOMAIN
        && name.contains('.')
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && name
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63);
    if !valid {
        return Err(format!(
            "{name:?} is not a domain name like tracker.example.com"
        ));
    }
    // `co.uk` or `github.io` is shared by countless unrelated sites (a
    // public suffix): blocking it would block all of them.
    if whereabouts_enrich::registrable_domain(&name).is_none() {
        return Err(format!(
            "{name} is shared by many unrelated sites, so it cannot be blocked as one; block \
             one site under it instead, like example.{name}"
        ));
    }
    Ok(name)
}

/// Whether `name` is `domain` or one of its subdomains.
fn covers(domain: &str, name: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

impl<F: Firewalls> Blocker<F> {
    /// [`Blocker::start_with`] this computer's services.
    #[cfg(test)]
    pub fn start(
        firewall: F,
        store: &Store,
        now: SystemTime,
    ) -> Result<(Self, Vec<String>), String> {
        Self::start_with(firewall, Arc::new(service_rules::Windows), store, now)
    }

    /// Loads the saved rules and makes the firewall match them.
    pub fn start_with(
        firewall: F,
        services: Services,
        store: &Store,
        now: SystemTime,
    ) -> Result<(Self, Vec<String>), String> {
        let rules = store.rules().map_err(|e| e.to_string())?;
        let paused = store
            .setting(PAUSED_SETTING)
            .map_err(|e| e.to_string())?
            .as_deref()
            == Some("true");
        let mut blocker = Self {
            firewall,
            services,
            lifted: HashMap::new(),
            applied: BTreeSet::new(),
            rules,
            paused,
            learned: Vec::new(),
            shared: HashMap::new(),
        };
        let warnings = blocker.reconcile(now);
        Ok((blocker, warnings))
    }

    /// Makes the firewall match the rules: keeps what is wanted (including
    /// fresh learned addresses of domain rules), adds what is missing and
    /// removes everything else. Returns warnings for rules that could not
    /// be applied.
    pub fn reconcile(&mut self, now: SystemTime) -> Vec<String> {
        let has_services = self
            .rules
            .iter()
            .any(|rule| matches!(rule.target, RuleTarget::Service { .. }));
        let running = if has_services && !self.paused {
            self.services.running().ok()
        } else {
            None
        };
        self.reconcile_with(running.as_deref(), now)
    }

    /// [`Blocker::reconcile`] with these running services (`None`: Windows'
    /// list can't be read).
    fn reconcile_with(
        &mut self,
        running: Option<&[RunningService]>,
        now: SystemTime,
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        let current = match self.firewall.current() {
            Ok(current) => current,
            Err(error) => return vec![format!("could not read the firewall rules: {error}")],
        };
        self.applied = current
            .iter()
            .filter_map(|block| match block {
                Block::Service { key } => Some(key.clone()),
                _ => None,
            })
            .collect();
        // Learned addresses still backed by a domain rule and still fresh.
        self.learned.clear();
        if !self.paused {
            for block in &current {
                if let Block::Address {
                    ip,
                    app,
                    via: Some(domain),
                    learned,
                } = block
                    && let Some(rule) = self.domain_rule_for(domain, app.as_deref())
                    && now
                        .duration_since(UNIX_EPOCH + Duration::from_secs(*learned))
                        .is_ok_and(|age| age < LEARNED_FOR)
                {
                    self.learned.push(Learned {
                        rule,
                        ip: *ip,
                        app: app.clone(),
                        domain: domain.clone(),
                        learned: *learned,
                    });
                }
            }
        }
        let wanted: Vec<Block> = if self.paused {
            self.lifted.clear();
            Vec::new()
        } else {
            let services = self.service_wants(running);
            self.lifted = services.why;
            let services = services.keys.iter().map(|key| Block::service(key));
            let services: Vec<Block> = services.collect();
            self.static_blocks(&mut warnings)
                .into_iter()
                .chain(services)
                .chain(self.learned.iter().map(Learned::block))
                .collect()
        };
        // Remove what is not wanted (compared by identity, not by the
        // domain or time stored with it).
        for block in &current {
            if wanted.iter().any(|w| same_rule(w, block)) {
                continue;
            }
            match (self.firewall.unblock(block), block) {
                (Ok(_), Block::Service { key }) => {
                    self.applied.remove(key);
                }
                (Ok(_), _) => {}
                (Err(error), _) => {
                    warnings.push(format!("could not remove {}: {error}", block.describe()));
                }
            }
        }
        for block in &wanted {
            // App blocks are always added again (harmless when complete):
            // those made by 0.2.0 have no filters for incoming connections,
            // and listing finds them by their outgoing ones.
            let missing =
                matches!(block, Block::App { .. }) || !current.iter().any(|c| same_rule(c, block));
            if !missing {
                continue;
            }
            let result = match block {
                Block::Service { key } => {
                    let result = self.block_service(key);
                    if let Err(error) = &result {
                        self.note_failed(key, error);
                    }
                    result
                }
                _ => self.firewall.block(block).map_err(|e| e.to_string()),
            };
            // A service's problem is in its rule's note (see below).
            if let Err(error) = result
                && !matches!(block, Block::Service { .. })
            {
                warnings.push(format!("could not block {}: {error}", block.describe()));
            }
        }
        warnings.extend(self.rules.iter().filter_map(|rule| {
            let why = self.lifted.get(&rule.id)?;
            let label = rule_label(rule, &*self.services).unwrap_or_default();
            why.starts_with("Not applied")
                .then(|| format!("rule {} ({label}): {why}", rule.id))
        }));
        warnings
    }

    /// Adds the block of one Windows service.
    fn block_service(&mut self, key: &str) -> Result<(), String> {
        let sid = self
            .services
            .sid(key)
            .map_err(|e| format!("Windows gave no ID for this service: {e}"))?;
        self.firewall
            .block_service(key, &sid)
            .map_err(|e| e.to_string())?;
        self.applied.insert(key.to_owned());
        Ok(())
    }

    /// Marks the rules that block `key` as not applied.
    fn note_failed(&mut self, key: &str, error: &str) {
        for rule in &self.rules {
            if let RuleTarget::Service { name } = &rule.target
                && service_rules::members(name)
                    .iter()
                    .any(|member| member == key)
            {
                self.lifted
                    .entry(rule.id)
                    .or_insert_with(|| format!("Not applied: {error}. It will be tried again."));
            }
        }
    }

    /// Called with each new list of services: lifts service blocks that
    /// became unsafe, and (again) applies those that can be applied. Returns
    /// what changed, for the log.
    pub fn recheck_services(&mut self, running: &[RunningService], now: SystemTime) -> Vec<String> {
        if self.paused {
            return Vec::new();
        }
        let wants = self.service_wants(Some(running));
        if wants.why == self.lifted && wants.keys == self.applied {
            return Vec::new();
        }
        let before = self.lifted.clone();
        let _ = self.reconcile_with(Some(running), now);
        self.rules
            .iter()
            .filter_map(|rule| {
                let label = || rule_label(rule, &*self.services).unwrap_or_default();
                match (before.get(&rule.id), self.lifted.get(&rule.id)) {
                    (old, Some(why)) if old != Some(why) => Some(why.clone()),
                    (Some(old), None) if old.starts_with("Lifted") => {
                        Some(format!("Blocking {} again: it is safe now.", label()))
                    }
                    (Some(_), None) => Some(format!("Blocking {} again.", label())),
                    _ => None,
                }
            })
            .collect()
    }

    /// What the service rules ask for with these services running (`None`:
    /// the list can't be read). A rule that is not safe, or would be refused
    /// today, asks for nothing. What can't be found out leaves the service as
    /// it is: whether a new block would be safe is not known.
    fn service_wants(&self, running: Option<&[RunningService]>) -> ServiceWants {
        const UNREADABLE: &str = "Not applied: Windows' list of services can't be read, so it is \
                                  not known whether this is safe. It will be tried again.";
        let mut wants = ServiceWants::default();
        for rule in &self.rules {
            let RuleTarget::Service { name } = &rule.target else {
                continue;
            };
            let members = service_rules::members(name);
            if let Some(running) = running
                && let Some((blocked, needed)) = service_rules::unsafe_with(&members, running)
            {
                let why = format!(
                    "Lifted: {} now shares a process with {}, which Windows needs.",
                    blocked.name, needed.name
                );
                wants.why.insert(rule.id, why);
                continue;
            }
            let mut keys = Vec::new();
            let mut problem = None;
            let mut refused = false;
            for key in members {
                if let Err(refusal) = check_guard(&Block::service(&key)) {
                    problem = Some(format!("Not applied: {refusal}."));
                    refused = true;
                    break;
                }
                let known = match (self.services.config(&key), running) {
                    // One of a set's services may not be on this computer.
                    (Ok(None), _) if name == service_rules::UPDATE_RULE => continue,
                    (Ok(None), _) => {
                        problem = Some(String::from(
                            "Not applied: this Windows service is not on this computer.",
                        ));
                        continue;
                    }
                    (Ok(Some(config)), Some(running)) => {
                        service_rules::check(&key, &config, running, &*self.services).map(|()| true)
                    }
                    (Ok(Some(_)) | Err(_), _) => Ok(false),
                };
                match known {
                    Ok(true) => keys.push(key),
                    Ok(false) if self.applied.contains(&key) => keys.push(key),
                    Ok(false) => problem = Some(String::from(UNREADABLE)),
                    Err(refusal) => {
                        problem = Some(format!("Not applied: {refusal}."));
                        refused = true;
                        break;
                    }
                }
            }
            if let Some(problem) = problem {
                wants.why.insert(rule.id, problem);
            }
            if !refused {
                wants.keys.extend(keys);
            }
        }
        wants
    }

    /// The firewall blocks for app and address rules.
    fn static_blocks(&self, warnings: &mut Vec<String>) -> Vec<Block> {
        let mut blocks = Vec::new();
        for rule in &self.rules {
            let block = match &rule.target {
                RuleTarget::App { path } => Block::app(Path::new(path)),
                RuleTarget::Address { ip, app } => {
                    Block::address(*ip, app.as_deref().map(Path::new))
                }
                RuleTarget::Domain { .. } | RuleTarget::Service { .. } => continue,
            };
            match block {
                Ok(block) => blocks.push(block),
                // The program is gone (uninstalled or moved): nothing to block.
                Err(error) => warnings.push(format!("rule {} skipped: {error}", rule.id)),
            }
        }
        blocks
    }

    /// The domain rule that covers `name` for `app`, if any.
    fn domain_rule_for(&self, name: &str, app: Option<&Path>) -> Option<i64> {
        self.rules.iter().find_map(|rule| match &rule.target {
            RuleTarget::Domain {
                name: domain,
                app: rule_app,
            } if covers(domain, name) && same_app(rule_app.as_deref(), app) => Some(rule.id),
            _ => None,
        })
    }

    /// Called for each answer the Windows DNS service confirmed: blocks the
    /// addresses of blocked domains.
    #[cfg(test)]
    pub fn on_confirmed_answer(&mut self, name: &str, addresses: &[IpAddr], now: SystemTime) {
        self.on_confirmed_chain(name, &[], addresses, now);
    }

    /// Like [`Blocker::on_confirmed_answer`], with the name's CNAME aliases:
    /// a blocked domain is also blocked when another name points to it (a
    /// tracker hidden behind a site's own name).
    pub fn on_confirmed_chain(
        &mut self,
        name: &str,
        aliases: &[String],
        addresses: &[IpAddr],
        now: SystemTime,
    ) {
        if self.paused {
            return;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut chain = vec![name.clone()];
        chain.extend(
            aliases
                .iter()
                .map(|a| a.trim_end_matches('.').to_ascii_lowercase()),
        );
        // The name in the chain a domain covers, if any.
        let covered = |domain: &str| chain.iter().find(|n| covers(domain, n)).cloned();
        // Only names no domain rule covers (for any app) show that an
        // address is used elsewhere.
        let blocked_name = self.rules.iter().any(|rule| {
            matches!(&rule.target, RuleTarget::Domain { name: domain, .. } if covered(domain).is_some())
        });
        if !blocked_name {
            for ip in addresses {
                self.note_shared(ip.to_canonical(), now);
            }
        }
        // Each matching rule, with the name it matched (kept with learned
        // addresses, so they still match the rule after a restart).
        let matching: Vec<(i64, Option<String>, String)> = self
            .rules
            .iter()
            .filter_map(|rule| match &rule.target {
                RuleTarget::Domain { name: domain, app } => {
                    covered(domain).map(|matched| (rule.id, app.clone(), matched))
                }
                _ => None,
            })
            .collect();
        for (rule, app, matched) in matching {
            let app = match app.map(|a| normalize_path(Path::new(&a))).transpose() {
                Ok(app) => app,
                Err(_) => continue,
            };
            for ip in addresses {
                self.learn(rule, *ip, app.clone(), &matched, now);
            }
        }
    }

    /// Remembers that an unblocked domain uses `ip`, and lifts "every app"
    /// blocks learned for it.
    fn note_shared(&mut self, ip: IpAddr, now: SystemTime) {
        if self.shared.len() >= MAX_SHARED
            && !self.shared.contains_key(&ip)
            && let Some(oldest) = self
                .shared
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(ip, _)| *ip)
        {
            self.shared.remove(&oldest);
        }
        self.shared.insert(ip, now);
        let (lifted, kept): (Vec<Learned>, Vec<Learned>) = std::mem::take(&mut self.learned)
            .into_iter()
            .partition(|l| l.ip == ip && l.app.is_none());
        self.learned = kept;
        for old in &lifted {
            self.release(old);
        }
    }

    /// Whether an unblocked domain was seen using `ip` recently.
    fn is_shared(&self, ip: IpAddr, now: SystemTime) -> bool {
        self.shared.get(&ip).is_some_and(|seen| {
            now.duration_since(*seen)
                .map_or(true, |age| age < LEARNED_FOR)
        })
    }

    /// Whether an address rule blocks `ip` for `app` itself (its filter is
    /// the same as a learned one's would be).
    fn address_rule_covers(&self, ip: IpAddr, app: Option<&Path>) -> bool {
        self.rules.iter().any(|rule| match &rule.target {
            RuleTarget::Address {
                ip: rule_ip,
                app: rule_app,
            } => *rule_ip == ip && same_app_path(rule_app.as_deref().map(Path::new), app),
            _ => false,
        })
    }

    fn learn(
        &mut self,
        rule: i64,
        ip: IpAddr,
        app: Option<PathBuf>,
        domain: &str,
        now: SystemTime,
    ) {
        let ip = ip.to_canonical();
        // An address rule already blocks it; never touch that filter.
        if self.address_rule_covers(ip, app.as_deref()) {
            return;
        }
        if app.is_none() && self.is_shared(ip, now) {
            return;
        }
        let now_secs = unix_secs(now);
        if let Some(index) = self
            .learned
            .iter()
            .position(|l| l.rule == rule && l.ip == ip && l.app == app)
        {
            let age = now_secs.saturating_sub(self.learned[index].learned);
            if Duration::from_secs(age) < REFRESH_AFTER {
                return;
            }
            // Re-add with a fresh time: the stored time is part of the
            // filter's data, so the filter is replaced.
            let old = self.learned.remove(index);
            let _ = self.firewall.unblock(&old.block());
        }
        let learned = Learned {
            rule,
            ip,
            app,
            domain: domain.to_owned(),
            learned: now_secs,
        };
        // Refused addresses (local network, DNS servers...) are not kept.
        if self.firewall.block(&learned.block()).is_ok() {
            self.learned.push(learned);
            self.limit(rule);
        }
    }

    /// Keeps at most [`MAX_LEARNED_PER_RULE`] addresses per rule.
    fn limit(&mut self, rule: i64) {
        loop {
            let of_rule: Vec<usize> = (0..self.learned.len())
                .filter(|&i| self.learned[i].rule == rule)
                .collect();
            if of_rule.len() <= MAX_LEARNED_PER_RULE {
                return;
            }
            let oldest = of_rule
                .into_iter()
                .min_by_key(|&i| self.learned[i].learned)
                .unwrap_or(0);
            let old = self.learned.remove(oldest);
            self.release(&old);
        }
    }

    /// Removes a learned address's filter, unless another rule still
    /// learned the same address for the same program.
    fn release(&mut self, old: &Learned) {
        let still_wanted = self
            .learned
            .iter()
            .any(|l| l.ip == old.ip && l.app == old.app)
            || self.address_rule_covers(old.ip, old.app.as_deref());
        if !still_wanted {
            let _ = self.firewall.unblock(&old.block());
        }
    }

    /// Unblocks learned addresses that were not seen for a day.
    pub fn expire(&mut self, now: SystemTime) {
        let now_secs = unix_secs(now);
        let (expired, kept): (Vec<Learned>, Vec<Learned>) = std::mem::take(&mut self.learned)
            .into_iter()
            .partition(|l| Duration::from_secs(now_secs.saturating_sub(l.learned)) >= LEARNED_FOR);
        self.learned = kept;
        for old in &expired {
            self.release(old);
        }
    }

    /// Saves and applies a new rule (checked with [`checked_target`]).
    /// Returns its ID.
    pub fn add(
        &mut self,
        store: &mut Store,
        target: RuleTarget,
        now: SystemTime,
    ) -> Result<(i64, bool), String> {
        // Saved rules are in their one spelling (checked_target), so equal
        // targets are the same rule.
        let already = self.rules.iter().any(|r| r.target == target);
        if self.rules.len() >= MAX_RULES && !already {
            return Err(format!(
                "there are already {MAX_RULES} rules; remove some first"
            ));
        }
        let block = match &target {
            RuleTarget::App { path } => Some(Block::App {
                path: PathBuf::from(path),
            }),
            RuleTarget::Address { ip, app } => Some(Block::Address {
                ip: *ip,
                app: app.as_ref().map(PathBuf::from),
                via: None,
                learned: 0,
            }),
            RuleTarget::Domain { .. } | RuleTarget::Service { .. } => None,
        };
        if let Some(block) = &block
            && !self.paused
        {
            self.firewall.block(block).map_err(|e| e.to_string())?;
        }
        if let RuleTarget::Service { name } = &target {
            // Checked again right before blocking: what shares a process
            // may have changed.
            let plan = service_rules::plan(name, &*self.services)?;
            let blocked = if self.paused {
                Ok(())
            } else {
                plan.keys.iter().try_for_each(|key| self.block_service(key))
            };
            if let Err(error) = blocked {
                // All or nothing: take back what this rule added.
                let _ = self.reconcile(now);
                return Err(error);
            }
        }
        let id = match store.add_rule(&target, now) {
            Ok(id) => id,
            Err(error) => {
                // Not saved, so not kept: make the firewall match the rules.
                let _ = self.reconcile(now);
                return Err(error.to_string());
            }
        };
        if !self.rules.iter().any(|r| r.id == id) {
            self.rules.push(StoredRule {
                id,
                target,
                created: now,
            });
        }
        Ok((id, already))
    }

    /// Deletes a rule and unblocks what it blocked. `false` if there was no
    /// such rule.
    pub fn remove(&mut self, store: &mut Store, id: i64, now: SystemTime) -> Result<bool, String> {
        if !store.remove_rule(id).map_err(|e| e.to_string())? {
            return Ok(false);
        }
        self.rules.retain(|r| r.id != id);
        let (gone, kept): (Vec<Learned>, Vec<Learned>) = std::mem::take(&mut self.learned)
            .into_iter()
            .partition(|l| l.rule == id);
        self.learned = kept;
        for old in &gone {
            self.release(old);
        }
        // App and address rules: make the firewall match the remaining
        // rules (another rule may still block the same thing).
        let _ = self.reconcile(now);
        Ok(true)
    }

    /// Pauses (removes every filter, keeps the rules) or resumes blocking,
    /// and saves the choice.
    pub fn set_paused(
        &mut self,
        store: &mut Store,
        paused: bool,
        now: SystemTime,
    ) -> Result<Vec<String>, String> {
        store
            .set_setting(PAUSED_SETTING, if paused { "true" } else { "false" })
            .map_err(|e| e.to_string())?;
        self.paused = paused;
        if paused {
            self.learned.clear();
            self.lifted.clear();
            self.applied.clear();
            self.firewall.remove_all().map_err(|e| e.to_string())?;
            Ok(Vec::new())
        } else {
            Ok(self.reconcile(now))
        }
    }

    /// Whether blocking is paused.
    #[cfg(test)]
    fn paused(&self) -> bool {
        self.paused
    }

    /// The rules, with how many addresses each domain rule blocks now.
    pub fn states(&self) -> Vec<RuleState> {
        self.rules
            .iter()
            .map(|rule| RuleState {
                rule: rule.clone(),
                learned: self.learned.iter().filter(|l| l.rule == rule.id).count(),
                label: rule_label(rule, &*self.services),
                lifted: self.lifted.get(&rule.id).cloned(),
            })
            .collect()
    }
}

/// Whether two blocks are the same rule (ignoring the domain and time a
/// learned address carries).
fn same_rule(a: &Block, b: &Block) -> bool {
    match (a, b) {
        (Block::App { path: x }, Block::App { path: y }) => same_path(x, y),
        (Block::Service { key: x }, Block::Service { key: y }) => x == y,
        (
            Block::Address {
                ip: ip1, app: app1, ..
            },
            Block::Address {
                ip: ip2, app: app2, ..
            },
        ) => ip1 == ip2 && same_app_path(app1.as_deref(), app2.as_deref()),
        _ => false,
    }
}

/// Whether the app rule for `program` is one Whereabouts added for a copy.
fn is_copy_rule(store: &Store, program: &str) -> bool {
    let key = format!("{COPY_SETTING}{}", program.to_lowercase());
    matches!(store.setting(&key), Ok(Some(_)))
}

/// The SHA-256 of the file at `path`; `None` if it cannot be read or is too
/// large to hash (as for program identities).
fn hash_file(path: &str) -> Option<String> {
    use whereabouts_win_capture::identity::{MAX_HASH_SIZE, sha256_of};
    if std::fs::metadata(path).ok()?.len() > MAX_HASH_SIZE {
        return None;
    }
    sha256_of(&std::fs::File::open(path).ok()?).ok()
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

fn same_app_path(a: Option<&Path>, b: Option<&Path>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => same_path(a, b),
        _ => false,
    }
}

/// Whether a rule's program (as saved) is `app` (normalised).
fn same_app(rule_app: Option<&str>, app: Option<&Path>) -> bool {
    match (rule_app, app) {
        (None, None) => true,
        (Some(rule_app), Some(app)) => {
            normalize_path(Path::new(rule_app)).is_ok_and(|rule_app| same_path(&rule_app, app))
        }
        _ => false,
    }
}

/// `--unblock-all`: the emergency switch. Removes every Whereabouts block
/// from the firewall directly (so it works even if the service is stuck or
/// stopped) and pauses blocking, keeping the rules.
pub fn unblock_all() -> std::process::ExitCode {
    // Ask a running service to pause first, so it does not block again.
    let service_paused = whereabouts_client::Client::connect(whereabouts_ipc::PIPE_NAME)
        .ok()
        .and_then(|mut client| {
            client
                .ask(&whereabouts_ipc::Request::SetBlockingPaused { paused: true })
                .ok()
        })
        .is_some_and(|answer| matches!(answer, Response::Rules { .. }));
    match Firewall::open().and_then(|firewall| firewall.remove_all()) {
        Ok(removed) => println!("Removed {removed} Whereabouts blocks from the Windows firewall."),
        Err(error) => {
            eprintln!("error: could not remove the blocks ({error}); run as administrator");
            return std::process::ExitCode::FAILURE;
        }
    }
    if !service_paused {
        // Save "paused" so the rules are not applied again at the next start.
        let saved = crate::storage::open().and_then(|mut store| {
            store
                .set_setting(PAUSED_SETTING, "true")
                .map_err(|e| e.to_string())
        });
        if let Err(error) = saved {
            println!(
                "warning: could not save that blocking is paused ({error}); the service will \
                 apply the rules again when it starts"
            );
        }
    }
    println!("Blocking is paused; your rules are kept. Resume with --resume-blocking.");
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use whereabouts_store::Key;

    /// A firewall that only remembers what it was told.
    #[derive(Default)]
    struct Fake {
        blocks: Vec<Block>,
        /// Blocking this service fails.
        fails: Option<&'static str>,
        /// How often the firewall was read.
        reads: std::cell::Cell<usize>,
    }

    impl Firewalls for Fake {
        fn block(&mut self, block: &Block) -> Result<(), BlockError> {
            if let Block::Address { ip, .. } = block
                && ip.is_loopback()
            {
                return Err(BlockError::Refused(whereabouts_win_firewall::Refusal(
                    String::from("loopback"),
                )));
            }
            if !self.blocks.iter().any(|b| same_rule(b, block)) {
                self.blocks.push(block.clone());
            }
            Ok(())
        }
        fn block_service(&mut self, key: &str, sid: &str) -> Result<(), BlockError> {
            assert!(sid.starts_with("S-1-5-80-"), "{sid}");
            if self.fails == Some(key) {
                return Err(BlockError::Io(io::Error::other("the firewall failed")));
            }
            let block = Block::service(key);
            if !self.blocks.contains(&block) {
                self.blocks.push(block);
            }
            Ok(())
        }
        fn unblock(&mut self, block: &Block) -> io::Result<bool> {
            let before = self.blocks.len();
            self.blocks.retain(|b| !same_rule(b, block));
            Ok(self.blocks.len() < before)
        }
        fn current(&self) -> io::Result<Vec<Block>> {
            self.reads.set(self.reads.get() + 1);
            Ok(self.blocks.clone())
        }
        fn remove_all(&mut self) -> io::Result<usize> {
            let n = self.blocks.len();
            self.blocks.clear();
            Ok(n)
        }
    }

    fn store(name: &str) -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "whereabouts-blocking-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("t.db"), &Key::from_bytes([3; 32])).unwrap();
        (store, dir)
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn this_exe() -> String {
        std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    const T0: u64 = 1_800_000_000;

    #[test]
    fn domain_names_are_checked_and_cleaned() {
        assert_eq!(
            clean_domain(" Tracker.Example.COM. ").unwrap(),
            "tracker.example.com"
        );
        // Public suffixes are shared by countless sites.
        for shared in ["co.uk", "github.io", "com.au", "blogspot.com"] {
            let error = clean_domain(shared).unwrap_err();
            assert!(error.contains("shared by many"), "{shared}: {error}");
        }
        assert_eq!(clean_domain("bbc.co.uk").unwrap(), "bbc.co.uk");
        assert_eq!(clean_domain("me.github.io").unwrap(), "me.github.io");
        for bad in ["", "localhost", "a..b", "exa mple.com", "bad/x.com", ".com"] {
            assert!(clean_domain(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn domains_cover_their_subdomains_only() {
        assert!(covers("example.com", "example.com"));
        assert!(covers("example.com", "ads.example.com"));
        assert!(!covers("example.com", "badexample.com"));
        assert!(!covers("ads.example.com", "example.com"));
    }

    use crate::service_rules::UPDATE_RULE;
    use crate::service_rules::tests::Fake as Services;

    fn service(name: &str) -> RuleTarget {
        RuleTarget::Service {
            name: name.to_owned(),
        }
    }

    /// A blocker with these services.
    fn with_services(fake: Fake, services: Services, store: &Store) -> Blocker<Fake> {
        Blocker::start_with(fake, Arc::new(services), store, at(T0))
            .unwrap()
            .0
    }

    /// The services blocked now, by name.
    fn blocked(blocker: &Blocker<Fake>) -> Vec<String> {
        let mut keys: Vec<String> = blocker
            .firewall
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::Service { key } => Some(key.clone()),
                _ => None,
            })
            .collect();
        keys.sort();
        keys
    }

    const ALL_FIVE: [&str; 5] = ["bits", "dosvc", "usosvc", "waasmedicsvc", "wuauserv"];

    #[test]
    fn a_refused_service_is_never_saved() {
        let (mut store, dir) = store("service-refused");
        let services = Services::updates().with("Dnscache", 10, "networkservice");
        assert!(
            checked_target(
                RuleSpec::Service {
                    name: String::from("Dnscache")
                },
                &services
            )
            .is_err()
        );
        assert_eq!(
            checked_target(
                RuleSpec::Service {
                    name: String::from("BITS")
                },
                &services
            ),
            Ok(service("bits")),
            "saved in one spelling"
        );
        // Also when the checks are passed by (the state changed meanwhile).
        let mut blocker = with_services(Fake::default(), services, &store);
        assert!(
            blocker
                .add(&mut store, service("dnscache"), at(T0))
                .is_err()
        );
        assert!(store.rules().unwrap().is_empty());
        assert!(blocker.firewall.blocks.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_update_button_is_one_rule_with_five_blocks() {
        let (mut store, dir) = store("service-update");
        let mut blocker = with_services(Fake::default(), Services::updates(), &store);
        let (id, already) = blocker
            .add(&mut store, service(UPDATE_RULE), at(T0))
            .unwrap();
        assert!(!already);
        assert_eq!(blocked(&blocker), ALL_FIVE);
        assert_eq!(store.rules().unwrap().len(), 1);
        let state = &blocker.states()[0];
        assert_eq!(
            state.label.as_deref(),
            Some("Windows Update and its helpers")
        );
        assert_eq!(state.lifted, None);
        assert!(
            blocker
                .add(&mut store, service(UPDATE_RULE), at(T0))
                .unwrap()
                .1
        );
        assert!(blocker.remove(&mut store, id, at(T0)).unwrap());
        assert!(blocked(&blocker).is_empty());
        assert!(store.rules().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failed_block_takes_back_the_rest() {
        let (mut store, dir) = store("service-fails");
        let fake = Fake {
            fails: Some("waasmedicsvc"),
            ..Fake::default()
        };
        let mut blocker = with_services(fake, Services::updates(), &store);
        blocker.add(&mut store, service("bits"), at(T0)).unwrap();
        assert!(
            blocker
                .add(&mut store, service(UPDATE_RULE), at(T0))
                .is_err()
        );
        assert_eq!(blocked(&blocker), ["bits"], "its own rule keeps it");
        assert_eq!(store.rules().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn removing_one_of_two_overlapping_rules_keeps_the_block() {
        for remove_button in [true, false] {
            let (mut store, dir) = store(&format!("service-overlap-{remove_button}"));
            let mut blocker = with_services(Fake::default(), Services::updates(), &store);
            let (single, _) = blocker.add(&mut store, service("bits"), at(T0)).unwrap();
            let (button, _) = blocker
                .add(&mut store, service(UPDATE_RULE), at(T0))
                .unwrap();
            if remove_button {
                assert!(blocker.remove(&mut store, button, at(T0)).unwrap());
                assert_eq!(blocked(&blocker), ["bits"]);
            } else {
                assert!(blocker.remove(&mut store, single, at(T0)).unwrap());
                assert_eq!(blocked(&blocker), ALL_FIVE);
            }
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn service_rules_are_applied_at_start_up() {
        let (mut store, dir) = store("service-start");
        store.add_rule(&service("bits"), at(T0)).unwrap();
        let mut fake = Fake::default();
        // Left by a rule that is gone.
        fake.blocks.push(Block::service("dosvc"));
        let blocker = with_services(fake, Services::updates(), &store);
        assert_eq!(blocked(&blocker), ["bits"]);
        assert_eq!(blocker.states()[0].label.as_deref(), Some("BITS name"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pausing_lifts_service_blocks_and_resuming_brings_them_back() {
        let (mut store, dir) = store("service-pause");
        let mut blocker = with_services(Fake::default(), Services::updates(), &store);
        blocker
            .add(&mut store, service(UPDATE_RULE), at(T0))
            .unwrap();
        blocker.set_paused(&mut store, true, at(T0)).unwrap();
        assert!(blocked(&blocker).is_empty());
        blocker.add(&mut store, service("bits"), at(T0)).unwrap();
        assert!(
            blocked(&blocker).is_empty(),
            "nothing is blocked while paused"
        );
        blocker.set_paused(&mut store, false, at(T0)).unwrap();
        assert_eq!(blocked(&blocker), ALL_FIVE);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_service_does_not_stop_other_rules() {
        let (mut store, dir) = store("service-missing");
        store.add_rule(&service("gone"), at(T0)).unwrap();
        store.add_rule(&service(UPDATE_RULE), at(T0)).unwrap();
        let mut services = Services::updates();
        services.remove("WaaSMedicSvc");
        let (mut blocker, warnings) =
            Blocker::start_with(Fake::default(), Arc::new(services), &store, at(T0)).unwrap();
        assert_eq!(blocked(&blocker), ["bits", "dosvc", "usosvc", "wuauserv"]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("gone"), "{warnings:?}");
        let states = blocker.states();
        assert_eq!(states[0].label.as_deref(), Some("gone"));
        assert!(
            blocker
                .remove(&mut store, states[0].rule.id, at(T0))
                .unwrap()
        );
        assert_eq!(store.rules().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_unreadable_list_changes_no_service_blocks() {
        let (mut store, dir) = store("service-unreadable");
        store.add_rule(&service("bits"), at(T0)).unwrap();
        store.add_rule(&service("dosvc"), at(T0)).unwrap();
        let mut services = Services::updates();
        services.unreadable = true;
        let mut fake = Fake::default();
        fake.blocks.push(Block::service("bits"));
        // Nobody's rule: always taken away.
        fake.blocks.push(Block::service("usosvc"));
        let (blocker, warnings) =
            Blocker::start_with(fake, Arc::new(services), &store, at(T0)).unwrap();
        assert_eq!(blocked(&blocker), ["bits"], "kept, and none added");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("list of services"), "{warnings:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_service_that_became_needed_is_not_blocked_at_start_up() {
        // Saved by an older version with a shorter list.
        let (mut store, dir) = store("service-now-needed");
        store.add_rule(&service("dnscache"), at(T0)).unwrap();
        let services = Services::updates().with("Dnscache", 10, "networkservice");
        let mut fake = Fake::default();
        fake.blocks.push(Block::service("dnscache"));
        let (blocker, warnings) =
            Blocker::start_with(fake, Arc::new(services), &store, at(T0)).unwrap();
        assert!(blocked(&blocker).is_empty());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    use std::sync::Mutex;

    /// A blocker whose services the test can change, with these rules.
    fn changing(
        name: &str,
        rules: &[&str],
    ) -> (Blocker<Fake>, Arc<Mutex<Services>>, Store, PathBuf) {
        let (mut store, dir) = store(name);
        for rule in rules {
            store.add_rule(&service(rule), at(T0)).unwrap();
        }
        let services = Arc::new(Mutex::new(Services::updates()));
        let shared: Arc<Mutex<Services>> = Arc::clone(&services);
        let (blocker, warnings) =
            Blocker::start_with(Fake::default(), shared, &store, at(T0)).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        (blocker, services, store, dir)
    }

    /// Windows puts DNS in this service's process.
    fn join_dns(services: &Mutex<Services>, pid: u32) {
        services
            .lock()
            .unwrap()
            .set("Dnscache", pid, "networkservice", true, true);
    }

    fn recheck(blocker: &mut Blocker<Fake>, services: &Mutex<Services>) -> Vec<String> {
        let running = services.running().unwrap();
        blocker.recheck_services(&running, at(T0 + 60))
    }

    /// The process `Services::updates` gives BITS and DoSvc.
    const BITS_PID: u32 = 103;
    const DOSVC_PID: u32 = 104;

    #[test]
    fn a_block_is_lifted_when_a_needed_service_joins() {
        for rule in ["bits", UPDATE_RULE] {
            let (mut blocker, services, store, dir) = changing("lift", &[rule]);
            assert!(recheck(&mut blocker, &services).is_empty());
            join_dns(&services, BITS_PID);
            let messages = recheck(&mut blocker, &services);
            assert_eq!(
                messages,
                ["Lifted: BITS name now shares a process with Dnscache name, which Windows needs."]
            );
            assert!(blocked(&blocker).is_empty(), "{rule}: the whole rule");
            assert_eq!(
                blocker.states()[0].lifted.as_deref(),
                Some(messages[0].as_str())
            );
            assert_eq!(store.rules().unwrap().len(), 1, "the rule stays");
            assert!(recheck(&mut blocker, &services).is_empty(), "said once");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn it_returns_when_safe_again() {
        let (mut blocker, services, _store, dir) = changing("lift-back", &["bits"]);
        join_dns(&services, BITS_PID);
        recheck(&mut blocker, &services);
        join_dns(&services, 900);
        let messages = recheck(&mut blocker, &services);
        assert_eq!(messages, ["Blocking BITS name again: it is safe now."]);
        assert_eq!(blocked(&blocker), ["bits"]);
        assert_eq!(blocker.states()[0].lifted, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resuming_keeps_an_unsafe_block_lifted() {
        let (mut blocker, services, mut store, dir) = changing("lift-resume", &["bits"]);
        blocker.set_paused(&mut store, true, at(T0)).unwrap();
        join_dns(&services, BITS_PID);
        assert!(
            recheck(&mut blocker, &services).is_empty(),
            "nothing to lift while paused"
        );
        blocker.set_paused(&mut store, false, at(T0)).unwrap();
        assert!(blocked(&blocker).is_empty());
        assert!(blocker.states()[0].lifted.is_some());
        // Pausing shows the rule as any other paused one.
        blocker.set_paused(&mut store, true, at(T0)).unwrap();
        assert_eq!(blocker.states()[0].lifted, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn start_up_does_not_apply_an_unsafe_block() {
        let (mut store, dir) = store("lift-start");
        store.add_rule(&service("bits"), at(T0)).unwrap();
        let mut services = Services::updates();
        services.set("Dnscache", BITS_PID, "networkservice", true, true);
        let mut fake = Fake::default();
        // It was in force when the computer was switched off.
        fake.blocks.push(Block::service("bits"));
        let blocker = with_services(fake, services, &store);
        assert!(blocked(&blocker).is_empty());
        assert!(blocker.states()[0].lifted.is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn two_rules_one_unsafe_lifts_only_that_rule() {
        let (mut blocker, services, _store, dir) =
            changing("lift-two", &["bits", UPDATE_RULE, "dosvc"]);
        join_dns(&services, DOSVC_PID);
        let messages = recheck(&mut blocker, &services);
        assert_eq!(messages.len(), 2, "{messages:?}");
        assert_eq!(blocked(&blocker), ["bits"]);
        let lifted: Vec<bool> = blocker
            .states()
            .iter()
            .map(|s| s.lifted.is_some())
            .collect();
        assert_eq!(lifted, [false, true, true]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unreadable_settings_keep_existing_blocks_and_are_tried_again() {
        let (mut store, dir) = store("settings-unreadable");
        store.add_rule(&service("bits"), at(T0)).unwrap();
        store.add_rule(&service("dosvc"), at(T0)).unwrap();
        let mut broken = Services::updates();
        broken.unreadable = true;
        broken.unreadable_settings = ALL_FIVE.map(String::from).to_vec();
        let services = Arc::new(Mutex::new(broken));
        let shared: Arc<Mutex<Services>> = Arc::clone(&services);
        let mut fake = Fake::default();
        fake.blocks.push(Block::service("bits"));
        let (mut blocker, warnings) = Blocker::start_with(fake, shared, &store, at(T0)).unwrap();
        assert_eq!(blocked(&blocker), ["bits"], "kept, and none added");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let shown: Vec<Option<String>> = blocker.states().into_iter().map(|s| s.lifted).collect();
        assert_eq!(shown[0], None);
        assert!(
            shown[1].as_deref().unwrap().starts_with("Not applied:"),
            "{shown:?}"
        );
        // Windows answers again: no restart needed.
        *services.lock().unwrap() = Services::updates();
        let messages = recheck(&mut blocker, &services);
        assert_eq!(blocked(&blocker), ["bits", "dosvc"]);
        assert_eq!(messages, ["Blocking DoSvc name again."]);
        assert!(blocker.states().iter().all(|s| s.lifted.is_none()));
        assert!(recheck(&mut blocker, &services).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resuming_while_the_list_is_unreadable_is_tried_again() {
        let (mut blocker, services, mut store, dir) = changing("resume-unreadable", &["bits"]);
        blocker.set_paused(&mut store, true, at(T0)).unwrap();
        services.lock().unwrap().unreadable = true;
        blocker.set_paused(&mut store, false, at(T0)).unwrap();
        assert!(blocked(&blocker).is_empty());
        assert!(blocker.states()[0].lifted.is_some(), "the app says so");
        services.lock().unwrap().unreadable = false;
        recheck(&mut blocker, &services);
        assert_eq!(blocked(&blocker), ["bits"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_service_installed_again_is_blocked_again() {
        let (mut blocker, services, _store, dir) = changing("reinstalled", &["bits"]);
        services.lock().unwrap().remove("BITS");
        recheck(&mut blocker, &services);
        assert!(
            blocker.states()[0]
                .lifted
                .as_deref()
                .unwrap()
                .contains("not on this computer")
        );
        services
            .lock()
            .unwrap()
            .set("BITS", 0, "netsvcs", true, true);
        recheck(&mut blocker, &services);
        assert_eq!(blocked(&blocker), ["bits"]);
        assert_eq!(blocker.states()[0].lifted, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failed_block_is_shown_and_tried_again() {
        let (mut store, dir) = store("retry-block");
        store.add_rule(&service("bits"), at(T0)).unwrap();
        let fake = Fake {
            fails: Some("bits"),
            ..Fake::default()
        };
        let services = Services::updates();
        let mut blocker = with_services(fake, services.clone(), &store);
        assert!(
            blocker.states()[0]
                .lifted
                .as_deref()
                .unwrap()
                .contains("the firewall failed")
        );
        let running = services.running().unwrap();
        assert!(
            blocker.recheck_services(&running, at(T0 + 60)).is_empty(),
            "still failing: said once"
        );
        blocker.firewall.fails = None;
        blocker.recheck_services(&running, at(T0 + 120));
        assert_eq!(blocked(&blocker), ["bits"]);
        assert_eq!(blocker.states()[0].lifted, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_rule_that_would_be_refused_today_is_not_applied() {
        // More services stay together than when the rule was made (memory
        // was taken out of the computer).
        for paused_first in [false, true] {
            let (mut store, dir) = store(&format!("now-together-{paused_first}"));
            store.add_rule(&service("dosvc"), at(T0)).unwrap();
            let mut services = Services::updates();
            services.set("DoSvc", 0, "networkservice", true, true);
            services.set("Dnscache", 10, "networkservice", true, true);
            services.together = vec![String::from("dosvc"), String::from("dnscache")];
            let mut fake = Fake::default();
            fake.blocks.push(Block::service("dosvc"));
            let mut blocker = with_services(fake, services, &store);
            if paused_first {
                blocker.set_paused(&mut store, true, at(T0)).unwrap();
                blocker.set_paused(&mut store, false, at(T0)).unwrap();
            }
            assert!(blocked(&blocker).is_empty());
            assert!(
                blocker.states()[0]
                    .lifted
                    .as_deref()
                    .unwrap()
                    .contains("Dnscache name")
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn removing_a_lifted_rule_leaves_nothing_behind() {
        let (mut blocker, services, mut store, dir) = changing("lift-remove", &["bits"]);
        join_dns(&services, BITS_PID);
        recheck(&mut blocker, &services);
        let id = blocker.states()[0].rule.id;
        assert!(blocker.remove(&mut store, id, at(T0)).unwrap());
        assert!(blocker.lifted.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rechecking_touches_the_firewall_only_when_something_changed() {
        let (mut blocker, services, mut store, dir) = changing("lift-quiet", &[]);
        blocker
            .add(&mut store, RuleTarget::App { path: this_exe() }, at(T0))
            .unwrap();
        let reads = blocker.firewall.reads.get();
        join_dns(&services, BITS_PID);
        assert!(recheck(&mut blocker, &services).is_empty());
        assert_eq!(blocker.firewall.reads.get(), reads, "no service rules");
        let (mut blocker, services, _store, dir2) = changing("lift-quiet2", &["bits"]);
        let reads = blocker.firewall.reads.get();
        recheck(&mut blocker, &services);
        assert_eq!(blocker.firewall.reads.get(), reads, "nothing changed");
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn app_rules_are_applied_saved_and_removed() {
        let (mut store, dir) = store("app");
        let (mut blocker, warnings) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        assert!(warnings.is_empty());
        let (id, already) = blocker
            .add(&mut store, RuleTarget::App { path: this_exe() }, at(T0))
            .unwrap();
        assert!(!already);
        assert_eq!(blocker.firewall.blocks.len(), 1);
        assert_eq!(store.rules().unwrap().len(), 1);
        // Blocking it again is the same rule, reported as already there, so
        // the app offers no Undo that would remove the original.
        let again = blocker
            .add(&mut store, RuleTarget::App { path: this_exe() }, at(T0))
            .unwrap();
        assert_eq!(again, (id, true));
        assert_eq!(store.rules().unwrap().len(), 1);
        assert!(blocker.remove(&mut store, id, at(T0)).unwrap());
        assert!(blocker.firewall.blocks.is_empty());
        assert!(!blocker.remove(&mut store, id, at(T0)).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn open_fake() -> io::Result<Fake> {
        Ok(Fake::default())
    }

    #[test]
    fn copies_of_a_blocked_program_are_recognised_by_their_content() {
        use whereabouts_win_capture::identity::sha256_of;
        let (mut store, dir) = store("copies");
        let mut blocking = Blocking::start(open_fake, Some(&store), at(T0));
        // A blocked program in a folder its user can write to, as uTorrent
        // Web's is.
        let blocked = dir.join("blocked.exe");
        std::fs::copy(this_exe(), &blocked).unwrap();
        let blocked = normalize_path(&blocked)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let added = blocking.answer(
            Some(&mut store),
            RuleCommand::Add(RuleSpec::App {
                path: blocked.clone(),
            }),
            at(T0),
        );
        assert!(matches!(added, Response::RuleAdded { .. }), "{added:?}");
        let hash = |path: &Path| sha256_of(&std::fs::File::open(path).unwrap()).unwrap();
        let copy = dir.join("renamed.exe");
        std::fs::copy(&blocked, &copy).unwrap();
        let (copy_path, copy_hash) = (copy.to_string_lossy().into_owned(), hash(&copy));
        assert_eq!(
            blocking.copy_of(&mut store, &copy_path, &copy_hash, at(T0)),
            Some(blocked.clone()),
            "the copy is recognised"
        );
        let other = dir.join("other.exe");
        std::fs::write(&other, b"not the same program").unwrap();
        let other_hash = hash(&other);
        assert_eq!(
            blocking.copy_of(&mut store, &other.to_string_lossy(), &other_hash, at(T0)),
            None,
            "a different program is not"
        );
        assert_eq!(
            blocking.copy_of(&mut store, &blocked.to_uppercase(), &copy_hash, at(T0)),
            None,
            "the blocked program itself is not a copy"
        );
        // Someone swaps another program's file in at the blocked path: that
        // other program must not now count as a copy. The rule's fingerprint
        // is the one from when it was made, also after a restart.
        std::fs::copy(&other, &blocked).unwrap();
        assert_eq!(
            blocking.copy_of(&mut store, &other.to_string_lossy(), &other_hash, at(T0)),
            None,
            "a swapped-in file is not what was blocked"
        );
        let mut restarted = Blocking::start(open_fake, Some(&store), at(T0));
        assert_eq!(
            restarted.copy_of(&mut store, &other.to_string_lossy(), &other_hash, at(T0)),
            None,
            "the fingerprint was saved"
        );
        // At most a few copies an hour.
        let mut blocking = restarted;
        for _ in 0..COPIES_PER_HOUR {
            assert!(
                blocking
                    .copy_of(&mut store, &copy_path, &copy_hash, at(T0 + 1))
                    .is_some()
            );
        }
        assert_eq!(
            blocking.copy_of(&mut store, &copy_path, &copy_hash, at(T0 + 2)),
            None,
            "the hourly limit"
        );
        assert!(
            blocking
                .copy_of(&mut store, &copy_path, &copy_hash, at(T0 + 3700))
                .is_some(),
            "an hour later"
        );
        // Copies never take the last free rule slots.
        for i in 0..(MAX_RULES - COPY_HEADROOM) {
            let ip = IpAddr::from([203, 0, 113, u8::try_from(i % 250).unwrap()]);
            let ip = if i < 250 {
                ip
            } else {
                IpAddr::from([198, 51, 100, 1])
            };
            let _ = blocking.answer(
                Some(&mut store),
                // (The test binary: blocked.exe now holds the swapped-in
                // non-program, which app rules refuse.)
                RuleCommand::Add(RuleSpec::Address {
                    ip,
                    app: Some(this_exe()),
                }),
                at(T0 + 7400),
            );
        }
        assert_eq!(
            blocking.copy_of(&mut store, &copy_path, &copy_hash, at(T0 + 7400)),
            None,
            "rule slots are kept free"
        );
        blocking.answer(Some(&mut store), RuleCommand::SetPaused(true), at(T0));
        assert_eq!(
            blocking.copy_of(&mut store, &copy_path, &copy_hash, at(T0 + 7400)),
            None,
            "nothing is added while blocking is paused"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn copies_stay_tied_to_what_the_user_blocked() {
        use whereabouts_win_capture::identity::sha256_of;
        let (mut store, dir) = store("copy-links");
        let mut blocking = Blocking::start(open_fake, Some(&store), at(T0));
        // The user blocks a copy of Windows' curl, as the end-to-end test does.
        let system_curl = PathBuf::from(std::env::var("SystemRoot").unwrap())
            .join(r"System32\curl.exe")
            .to_string_lossy()
            .into_owned();
        let blocked = dir.join("blocked-curl.exe");
        std::fs::copy(&system_curl, &blocked).unwrap();
        let blocked = normalize_path(&blocked)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let hash = sha256_of(&std::fs::File::open(&blocked).unwrap()).unwrap();
        let added = blocking.answer(
            Some(&mut store),
            RuleCommand::Add(RuleSpec::App {
                path: blocked.clone(),
            }),
            at(T0),
        );
        let Response::RuleAdded { id, .. } = added else {
            panic!("{added:?}");
        };
        // Windows' own curl is the same file, but only administrators can
        // put it there: it is not a way around the block.
        assert_eq!(
            blocking.copy_of(&mut store, &system_curl, &hash, at(T0)),
            None
        );
        // A copy elsewhere is blocked, tied to the user's rule.
        let copy = dir.join("elsewhere.exe");
        std::fs::copy(&blocked, &copy).unwrap();
        let copy = copy.to_string_lossy().into_owned();
        let original = blocking.copy_of(&mut store, &copy, &hash, at(T0)).unwrap();
        assert_eq!(original, blocked);
        assert!(matches!(
            blocking.block_copy(&mut store, &copy, &original, at(T0)),
            Response::RuleAdded { already: false, .. }
        ));
        // A further copy still matches the user's rule, never the copy's.
        let further = dir.join("further.exe");
        std::fs::copy(&blocked, &further).unwrap();
        assert_eq!(
            blocking
                .copy_of(&mut store, &further.to_string_lossy(), &hash, at(T0))
                .as_deref(),
            Some(blocked.as_str())
        );
        // A hard link of the blocked program is the same file: a copy.
        let link = dir.join("link.exe");
        std::fs::hard_link(&blocked, &link).unwrap();
        assert_eq!(
            blocking
                .copy_of(&mut store, &link.to_string_lossy(), &hash, at(T0))
                .as_deref(),
            Some(blocked.as_str())
        );
        // Lifting the user's block lifts it for the copy too.
        blocking.answer(Some(&mut store), RuleCommand::Remove(id), at(T0));
        assert!(store.rules().unwrap().is_empty(), "{:?}", store.rules());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fingerprints_are_taken_only_when_a_rule_is_made_and_go_with_it() {
        use whereabouts_win_capture::identity::sha256_of;
        let (mut store, dir) = store("pins");
        let blocked = dir.join("old.exe");
        std::fs::copy(this_exe(), &blocked).unwrap();
        let blocked = normalize_path(&blocked)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // A rule saved by a version without fingerprints.
        store
            .add_rule(
                &RuleTarget::App {
                    path: blocked.clone(),
                },
                at(T0),
            )
            .unwrap();
        let hash = |path: &Path| sha256_of(&std::fs::File::open(path).unwrap()).unwrap();
        let copy = dir.join("copy.exe");
        std::fs::copy(&blocked, &copy).unwrap();
        let (copy_path, copy_hash) = (copy.to_string_lossy().into_owned(), hash(&copy));
        let mut blocking = Blocking::start(open_fake, Some(&store), at(T0));
        assert_eq!(
            blocking.copy_of(&mut store, &copy_path, &copy_hash, at(T0)),
            None,
            "no fingerprint yet: never taken when a copy shows up"
        );
        // Pinned once at start-up instead.
        blocking.pin_existing(Some(&mut store));
        assert_eq!(
            blocking.copy_of(&mut store, &copy_path, &copy_hash, at(T0)),
            Some(blocked.clone())
        );
        // Removing the rule forgets its fingerprint, also in the store.
        let id = store.rules().unwrap()[0].id;
        blocking.answer(Some(&mut store), RuleCommand::Remove(id), at(T0));
        let key = format!("{PIN_SETTING}{}", blocked.to_lowercase());
        assert_eq!(store.setting(&key).unwrap(), None);
        // A file that cannot be read gets a pin that never matches, so a
        // later file at that path cannot be pinned in its place.
        let mut blocking = Blocking::start(open_fake, Some(&store), at(T0));
        let _ = blocking.answer(
            Some(&mut store),
            RuleCommand::Add(RuleSpec::App {
                path: blocked.clone(),
            }),
            at(T0),
        );
        blocking.pin(&mut store, &dir.join("missing.exe").to_string_lossy());
        assert_eq!(
            store
                .setting(&format!(
                    "{PIN_SETTING}{}",
                    dir.join("missing.exe").to_string_lossy().to_lowercase()
                ))
                .unwrap()
                .as_deref(),
            Some(NO_PIN)
        );
        assert_eq!(
            blocking.pinned(&store, &dir.join("missing.exe").to_string_lossy()),
            None
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn client_rules_are_checked_before_anything_is_saved() {
        let (mut store, dir) = store("checked");
        let mut blocking = Blocking::start(open_fake, Some(&store), at(T0));
        assert!(
            blocking.blocker.is_none(),
            "no rules: the firewall is not opened"
        );
        let system32 = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32");
        let refused = [
            RuleSpec::App {
                path: String::from(r"C:\nowhere\nothing.exe"),
            },
            RuleSpec::App {
                path: system32.join("svchost.exe").to_string_lossy().into_owned(),
            },
            RuleSpec::Address {
                ip: "192.168.1.1".parse().unwrap(),
                app: None,
            },
            RuleSpec::Domain {
                name: String::from("localhost"),
                app: None,
            },
            RuleSpec::App {
                path: "x".repeat(MAX_RULE_PATH + 1),
            },
            // Not a program (a text file Windows ships).
            RuleSpec::App {
                path: system32
                    .join(r"drivers\etc\hosts")
                    .to_string_lossy()
                    .into_owned(),
            },
            RuleSpec::Domain {
                name: String::from("co.uk"),
                app: None,
            },
        ];
        for spec in refused {
            let answer = blocking.answer(Some(&mut store), RuleCommand::Add(spec.clone()), at(T0));
            assert!(
                matches!(answer, Response::Error { .. }),
                "{spec:?}: {answer:?}"
            );
        }
        assert!(store.rules().unwrap().is_empty(), "nothing saved");
        assert!(blocking.blocker.is_none());

        let added = blocking.answer(
            Some(&mut store),
            RuleCommand::Add(RuleSpec::Domain {
                name: String::from("Tracker.Example.com."),
                app: None,
            }),
            at(T0),
        );
        assert!(matches!(added, Response::RuleAdded { .. }), "{added:?}");
        match blocking.answer(Some(&mut store), RuleCommand::List, at(T0)) {
            Response::Rules { rules, paused } => {
                assert!(!paused);
                assert_eq!(
                    rules[0].rule,
                    RuleSpec::Domain {
                        name: String::from("tracker.example.com"),
                        app: None
                    }
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(blocking.summary(), (1, false));
        assert!(matches!(
            blocking.answer(None, RuleCommand::List, at(T0)),
            Response::Error { .. }
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn saved_rules_are_applied_at_start_up() {
        let (mut store, dir) = store("startup");
        store
            .add_rule(&RuleTarget::App { path: this_exe() }, at(T0))
            .unwrap();
        let blocking = Blocking::start(open_fake, Some(&store), at(T0));
        let blocker = blocking.blocker.as_ref().unwrap();
        assert_eq!(blocker.firewall.blocks.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn domain_rules_block_confirmed_addresses_and_they_expire() {
        let (mut store, dir) = store("domain");
        let (mut blocker, _) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        let (id, _) = blocker
            .add(
                &mut store,
                RuleTarget::Domain {
                    name: String::from("tracker.example.com"),
                    app: None,
                },
                at(T0),
            )
            .unwrap();
        assert!(blocker.firewall.blocks.is_empty(), "nothing to block yet");
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let b: IpAddr = "2001:db8::5".parse().unwrap();
        blocker.on_confirmed_answer("cdn.tracker.example.com", &[a, b], at(T0 + 10));
        blocker.on_confirmed_answer(
            "unrelated.example.org",
            &["198.51.100.1".parse().unwrap()],
            at(T0 + 10),
        );
        // A refused address (here: loopback) is not kept.
        blocker.on_confirmed_answer(
            "tracker.example.com",
            &["127.0.0.1".parse().unwrap()],
            at(T0 + 10),
        );
        assert_eq!(blocker.firewall.blocks.len(), 2);
        assert_eq!(blocker.states()[0].learned, 2);

        // Seen again after 13 hours: refreshed, so still blocked at 30 h.
        blocker.on_confirmed_answer("tracker.example.com", &[a], at(T0 + 13 * 3600));
        blocker.expire(at(T0 + 30 * 3600));
        assert_eq!(
            blocker.firewall.blocks.len(),
            1,
            "b expired, a was refreshed"
        );
        // Removing the rule unblocks what it learned.
        assert!(blocker.remove(&mut store, id, at(T0 + 30 * 3600)).unwrap());
        assert!(blocker.firewall.blocks.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn every_app_domain_rules_skip_addresses_other_domains_use() {
        let (mut store, dir) = store("shared");
        let (mut blocker, _) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        blocker
            .add(
                &mut store,
                RuleTarget::Domain {
                    name: String::from("tracker.example.com"),
                    app: None,
                },
                at(T0),
            )
            .unwrap();
        let bank: IpAddr = "198.51.100.7".parse().unwrap();
        let cdn: IpAddr = "203.0.113.9".parse().unwrap();
        // The blocked domain points at the bank's address: blocked at first...
        blocker.on_confirmed_answer("tracker.example.com", &[bank], at(T0 + 1));
        assert_eq!(blocker.firewall.blocks.len(), 1);
        // ...until the bank's own name is seen using it: lifted, and not
        // blocked again while it is in use.
        blocker.on_confirmed_answer("www.bank.example", &[bank], at(T0 + 2));
        assert!(blocker.firewall.blocks.is_empty());
        blocker.on_confirmed_answer("tracker.example.com", &[bank], at(T0 + 3));
        assert!(blocker.firewall.blocks.is_empty());
        // A CDN address an unblocked site used first is never blocked.
        blocker.on_confirmed_answer("site.example.org", &[cdn], at(T0 + 4));
        blocker.on_confirmed_answer("tracker.example.com", &[cdn], at(T0 + 5));
        assert!(blocker.firewall.blocks.is_empty());
        // A name covered by a per-app rule does not count as elsewhere.
        blocker
            .add(
                &mut store,
                RuleTarget::Domain {
                    name: String::from("ads.example.net"),
                    app: Some(this_exe()),
                },
                at(T0 + 4),
            )
            .unwrap();
        let other: IpAddr = "203.0.113.10".parse().unwrap();
        blocker.on_confirmed_answer("ads.example.net", &[other], at(T0 + 4));
        blocker.on_confirmed_answer("tracker.example.com", &[other], at(T0 + 4));
        assert!(
            blocker
                .firewall
                .blocks
                .iter()
                .any(|b| matches!(b, Block::Address { ip, app: None, .. } if *ip == other)),
            "{:?}",
            blocker.firewall.blocks
        );
        blocker
            .firewall
            .blocks
            .retain(|b| !matches!(b, Block::Address { ip, .. } if *ip == other));
        blocker.learned.retain(|l| l.ip != other);
        // After a day without being seen elsewhere, it can be blocked again.
        blocker.on_confirmed_answer("tracker.example.com", &[cdn], at(T0 + 5 + 86_400));
        assert_eq!(blocker.firewall.blocks.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_learned_address_never_lifts_an_address_rule() {
        let (mut store, dir) = store("collide");
        let (mut blocker, _) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        blocker
            .add(&mut store, RuleTarget::Address { ip, app: None }, at(T0))
            .unwrap();
        blocker
            .add(
                &mut store,
                RuleTarget::Domain {
                    name: String::from("tracker.example.com"),
                    app: None,
                },
                at(T0),
            )
            .unwrap();
        blocker.on_confirmed_answer("tracker.example.com", &[ip], at(T0 + 1));
        blocker.expire(at(T0 + 3 * 86_400));
        assert_eq!(
            blocker.firewall.blocks.len(),
            1,
            "the address rule's block stays"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_blocked_domain_is_blocked_behind_another_name() {
        let (mut store, dir) = store("cname");
        let (mut blocker, _) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        blocker
            .add(
                &mut store,
                RuleTarget::Domain {
                    name: String::from("tracker.example.com"),
                    app: None,
                },
                at(T0),
            )
            .unwrap();
        let ip: IpAddr = "203.0.113.50".parse().unwrap();
        // metrics.shop.example points to the tracker (CNAME cloaking).
        blocker.on_confirmed_chain(
            "metrics.shop.example",
            &[String::from("eu.tracker.example.com")],
            &[ip],
            at(T0 + 1),
        );
        assert_eq!(blocker.firewall.blocks.len(), 1);
        // The learned address names the tracker, so it survives a restart.
        let (restarted, _) = Blocker::start(
            Fake {
                blocks: blocker.firewall.blocks.clone(),
                ..Fake::default()
            },
            &store,
            at(T0 + 2),
        )
        .unwrap();
        assert_eq!(restarted.firewall.blocks.len(), 1);
        assert_eq!(restarted.states()[0].learned, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn learned_addresses_are_capped_per_rule() {
        let (mut store, dir) = store("cap");
        let (mut blocker, _) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        blocker
            .add(
                &mut store,
                RuleTarget::Domain {
                    name: String::from("cdn.example.com"),
                    app: None,
                },
                at(T0),
            )
            .unwrap();
        for i in 0..(MAX_LEARNED_PER_RULE as u32 + 10) {
            let ip = IpAddr::from([203, 0, (i / 250) as u8, (i % 250) as u8 + 1]);
            blocker.on_confirmed_answer("cdn.example.com", &[ip], at(T0 + u64::from(i)));
        }
        assert_eq!(blocker.firewall.blocks.len(), MAX_LEARNED_PER_RULE);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn start_up_makes_the_firewall_match_the_rules() {
        let (mut store, dir) = store("reconcile");
        store
            .add_rule(&RuleTarget::App { path: this_exe() }, at(T0))
            .unwrap();
        store
            .add_rule(
                &RuleTarget::Domain {
                    name: String::from("tracker.example.com"),
                    app: None,
                },
                at(T0),
            )
            .unwrap();
        // What a previous run left behind: one stale block with no rule, a
        // fresh learned address and an old one.
        let mut fake = Fake::default();
        fake.blocks.push(Block::Address {
            ip: "198.51.100.9".parse().unwrap(),
            app: None,
            via: None,
            learned: 0,
        });
        fake.blocks.push(Block::learned_address(
            "203.0.113.5".parse().unwrap(),
            None,
            "tracker.example.com",
            T0 - 3600,
        ));
        fake.blocks.push(Block::learned_address(
            "203.0.113.6".parse().unwrap(),
            None,
            "tracker.example.com",
            T0 - 2 * 86_400,
        ));
        let (blocker, warnings) = Blocker::start(fake, &store, at(T0)).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let blocks = &blocker.firewall.blocks;
        assert_eq!(blocks.len(), 2, "{blocks:?}");
        assert!(blocks.iter().any(|b| matches!(b, Block::App { .. })));
        assert!(blocks.iter().any(|b| matches!(b, Block::Address { ip, .. } if *ip == "203.0.113.5".parse::<IpAddr>().unwrap())));
        assert_eq!(blocker.states()[1].learned, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pausing_removes_filters_but_keeps_rules_and_is_saved() {
        let (mut store, dir) = store("pause");
        let (mut blocker, _) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        blocker
            .add(&mut store, RuleTarget::App { path: this_exe() }, at(T0))
            .unwrap();
        blocker.set_paused(&mut store, true, at(T0)).unwrap();
        assert!(blocker.firewall.blocks.is_empty());
        assert_eq!(store.rules().unwrap().len(), 1);
        // Still paused after a restart.
        let (mut blocker, _) = Blocker::start(Fake::default(), &store, at(T0)).unwrap();
        assert!(blocker.paused());
        assert!(blocker.firewall.blocks.is_empty());
        blocker.set_paused(&mut store, false, at(T0)).unwrap();
        assert_eq!(blocker.firewall.blocks.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
