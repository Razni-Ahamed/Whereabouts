//! Which Windows services may be blocked, and what people should know first
//! (design spec §5.6). Nothing here touches the firewall.
//!
//! A block matches a service's own ID, which is on its whole process: every
//! service sharing that process is blocked with it. So a service is refused
//! when Windows needs something in its process, or could put it there.

use std::io;

use whereabouts_ipc::ServiceName;
use whereabouts_win_capture::service::{
    RunningService, ServiceConfig, is_service_key, running_services, service_config, service_sid,
};
use whereabouts_win_firewall::{NEEDED_SERVICES, check_service, service_warning};

use crate::service_names::service_name;

/// The rule name of "Windows Update and its helpers". No service's key can
/// start with `@`.
pub const UPDATE_RULE: &str = "@windows-update";

/// The services that find, download and install updates.
pub const UPDATE_SERVICES: [&str; 5] = ["wuauserv", "UsoSvc", "WaaSMedicSvc", "BITS", "DoSvc"];

/// The services a rule's `name` stands for.
pub fn members(name: &str) -> Vec<String> {
    if name == UPDATE_RULE {
        UPDATE_SERVICES
            .iter()
            .map(|key| key.to_lowercase())
            .collect()
    } else {
        vec![name.to_lowercase()]
    }
}

/// A rule's name for people.
pub fn label(name: &str, source: &dyn ServiceSource) -> String {
    if name == UPDATE_RULE {
        return UPDATE_TITLE.to_owned();
    }
    let config = source.config(name).ok().flatten();
    service_name(name, config.as_ref().map_or("", |c| c.display.as_str())).name
}

const UPDATE_TITLE: &str = "Windows Update and its helpers";

const UPDATE_WARNING: &str = "BITS and Delivery Optimization also download for other programs, \
                              such as Microsoft Store apps. Those downloads may stop too.";

/// Where services are looked up.
pub trait ServiceSource {
    fn running(&self) -> io::Result<Vec<RunningService>>;
    fn config(&self, key: &str) -> io::Result<Option<ServiceConfig>>;
    fn sid(&self, key: &str) -> io::Result<String>;
}

/// This computer's services.
#[derive(Debug)]
pub struct Windows;

impl ServiceSource for Windows {
    fn running(&self) -> io::Result<Vec<RunningService>> {
        running_services()
    }
    fn config(&self, key: &str) -> io::Result<Option<ServiceConfig>> {
        service_config(key)
    }
    fn sid(&self, key: &str) -> io::Result<String> {
        service_sid(key)
    }
}

/// What a service rule blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePlan {
    /// The rule's name for people.
    pub title: String,
    /// The services to block, in lower case.
    pub keys: Vec<String>,
    /// The same services, as people see them.
    pub services: Vec<ServiceName>,
    /// Other services now in the same processes, blocked along with them.
    pub also: Vec<ServiceName>,
    /// What to say before blocking.
    pub warnings: Vec<String>,
}

/// What the rule `name` (a service's key, or [`UPDATE_RULE`]) would block,
/// or why Whereabouts refuses.
pub fn plan(name: &str, source: &dyn ServiceSource) -> Result<ServicePlan, String> {
    let update = name == UPDATE_RULE;
    let members: &[&str] = if update { &UPDATE_SERVICES } else { &[name] };
    let running = source
        .running()
        .map_err(|e| format!("could not read Windows' list of services: {e}"))?;
    let mut plan = ServicePlan {
        title: UPDATE_TITLE.to_owned(),
        keys: Vec::new(),
        services: Vec::new(),
        also: Vec::new(),
        warnings: Vec::new(),
    };
    for key in members {
        // No service can be called that; also keeps rule names apart.
        let config = if key.starts_with('@') || !is_service_key(key) {
            None
        } else {
            source
                .config(key)
                .map_err(|e| format!("could not read the service's settings: {e}"))?
        };
        let Some(config) = config else {
            if update {
                continue;
            }
            return Err(String::from("there is no Windows service with that name"));
        };
        check(key, &config, &running, source)?;
        let shown = service_name(key, &config.display);
        plan.keys.push(key.to_lowercase());
        plan.services.push(shown);
    }
    if plan.keys.is_empty() {
        return Err(String::from(
            "none of these Windows services is on this computer",
        ));
    }
    if !update {
        plan.title.clone_from(&plan.services[0].name);
    }
    plan.also = sharing(&plan.keys, &running);
    for key in plan
        .keys
        .iter()
        .chain(plan.also.iter().map(|service| &service.key))
    {
        if let Some(warning) = service_warning(key)
            && !plan.warnings.iter().any(|w| w == warning)
        {
            plan.warnings.push(warning.to_owned());
        }
    }
    if update {
        plan.warnings.push(UPDATE_WARNING.to_owned());
    }
    Ok(plan)
}

/// Why the service `key` may not be blocked, if so. Asked before saving a
/// rule, and again each time it is applied.
pub fn check(
    key: &str,
    config: &ServiceConfig,
    running: &[RunningService],
    source: &dyn ServiceSource,
) -> Result<(), String> {
    let shown = service_name(key, &config.display);
    if !config.in_svchost {
        return Err(format!(
            "{} has a program of its own: block the program instead",
            shown.name
        ));
    }
    if !config.has_sid || config.per_user {
        return Err(String::from(
            "Windows gives this service no ID, so a block would do nothing",
        ));
    }
    check_service(key).map_err(|refusal| refusal.to_string())?;
    if let Some((_, needed)) = unsafe_with(&[key.to_lowercase()], running) {
        return Err(format!(
            "{} shares a process with {}, which Windows needs, so blocking it could cut this \
             computer off",
            shown.name, needed.name
        ));
    }
    if let Some(needed) = could_join(config, source) {
        return Err(format!(
            "{} and {needed}, which Windows needs, can run in one process on this computer, so \
             blocking it could cut this computer off",
            shown.name
        ));
    }
    Ok(())
}

/// A service Windows needs that Windows can put in the same process as the
/// service set up like `config`, running or not: both are of one group, and
/// neither has a process of its own. One whose settings can't be read counts.
fn could_join(config: &ServiceConfig, source: &dyn ServiceSource) -> Option<String> {
    if config.own_process {
        return None;
    }
    NEEDED_SERVICES
        .iter()
        .find_map(|key| match source.config(key) {
            Ok(Some(needed)) if !needed.own_process && needed.group == config.group => {
                Some(service_name(key, &needed.display).name)
            }
            Ok(_) => None,
            Err(_) => Some((*key).to_owned()),
        })
}

/// Other services in the same processes as `keys`, by name.
fn sharing(keys: &[String], running: &[RunningService]) -> Vec<ServiceName> {
    let chosen = |s: &RunningService| keys.iter().any(|key| key.eq_ignore_ascii_case(&s.key));
    let mut also: Vec<ServiceName> = running
        .iter()
        .filter(|s| !chosen(s))
        .filter(|s| running.iter().any(|o| o.pid == s.pid && chosen(o)))
        .map(|s| service_name(&s.key, &s.display))
        .collect();
    also.sort_by(|a, b| a.name.cmp(&b.name));
    also
}

/// One of `keys` that now shares a process with a service Windows needs,
/// and that service.
pub fn unsafe_with(
    keys: &[String],
    running: &[RunningService],
) -> Option<(ServiceName, ServiceName)> {
    let shown = |s: &RunningService| service_name(&s.key, &s.display);
    running
        .iter()
        .filter(|s| keys.iter().any(|key| key.eq_ignore_ascii_case(&s.key)))
        .find_map(|s| {
            let needed = running
                .iter()
                .find(|o| o.pid == s.pid && o.key != s.key && check_service(&o.key).is_err())?;
            Some((shown(s), shown(needed)))
        })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Made-up services: key → (display, process or 0 when stopped, group,
    /// in svchost, has an ID).
    #[derive(Debug, Clone, Default)]
    pub struct Fake {
        services: HashMap<String, (String, u32, String, bool, bool)>,
        pub unreadable: bool,
        /// Services (lower case) Windows keeps together with their group.
        pub together: Vec<String>,
        /// Services (lower case) that run for each user.
        pub per_user: Vec<String>,
        /// Services (lower case) whose settings can't be read.
        pub unreadable_settings: Vec<String>,
    }

    impl Fake {
        pub fn with(mut self, key: &str, pid: u32, group: &str) -> Self {
            self.set(key, pid, group, true, true);
            self
        }

        pub fn set(&mut self, key: &str, pid: u32, group: &str, svchost: bool, sid: bool) {
            self.services.insert(
                key.to_owned(),
                (format!("{key} name"), pid, group.to_owned(), svchost, sid),
            );
        }

        pub fn remove(&mut self, key: &str) {
            self.services.remove(key);
        }

        /// The five update services, each in a process of its own.
        pub fn updates() -> Self {
            UPDATE_SERVICES
                .iter()
                .zip(100..)
                .fold(Self::default(), |fake, (key, pid)| {
                    fake.with(key, pid, "netsvcs")
                })
        }
    }

    impl ServiceSource for Fake {
        fn running(&self) -> io::Result<Vec<RunningService>> {
            if self.unreadable {
                return Err(io::Error::other("unreadable"));
            }
            Ok(self
                .services
                .iter()
                .filter(|(_, s)| s.1 != 0)
                .map(|(key, s)| RunningService {
                    key: key.clone(),
                    display: s.0.clone(),
                    pid: s.1,
                })
                .collect())
        }

        fn config(&self, key: &str) -> io::Result<Option<ServiceConfig>> {
            let has = |list: &[String]| list.contains(&key.to_lowercase());
            if has(&self.unreadable_settings) {
                return Err(io::Error::other("unreadable settings"));
            }
            Ok(self
                .services
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, s)| ServiceConfig {
                    display: s.0.clone(),
                    in_svchost: s.3,
                    group: Some(s.2.clone()),
                    has_sid: s.4,
                    own_process: !has(&self.together),
                    per_user: has(&self.per_user),
                }))
        }

        fn sid(&self, key: &str) -> io::Result<String> {
            Ok(format!("S-1-5-80-{}", key.len()))
        }
    }

    /// Services a test changes while a blocker uses them.
    impl ServiceSource for std::sync::Mutex<Fake> {
        fn running(&self) -> io::Result<Vec<RunningService>> {
            self.lock().unwrap().running()
        }
        fn config(&self, key: &str) -> io::Result<Option<ServiceConfig>> {
            self.lock().unwrap().config(key)
        }
        fn sid(&self, key: &str) -> io::Result<String> {
            self.lock().unwrap().sid(key)
        }
    }

    fn refusal(name: &str, fake: &Fake) -> String {
        plan(name, fake).expect_err(name)
    }

    #[test]
    fn a_lone_service_is_allowed() {
        let fake =
            Fake::default()
                .with("DiagTrack", 10, "utcsvc")
                .with("Dnscache", 20, "networkservice");
        let plan = plan("diagtrack", &fake).unwrap();
        assert_eq!(plan.title, "DiagTrack name");
        assert_eq!(plan.keys, ["diagtrack"]);
        assert!(plan.also.is_empty() && plan.warnings.is_empty());
        assert_eq!(plan.services.len(), 1);
        assert_eq!(plan.services[0].name, "DiagTrack name");
    }

    #[test]
    fn unknown_names_are_refused() {
        let fake = Fake::default();
        assert!(refusal("nope", &fake).contains("no Windows service"));
        for name in ["", "@windows", "@", "@windows-update2"] {
            assert!(
                refusal(name, &fake).contains("no Windows service"),
                "{name}"
            );
        }
    }

    #[test]
    fn services_outside_svchost_are_refused() {
        let mut fake = Fake::default();
        fake.set("Spooler", 10, "", false, true);
        assert!(refusal("Spooler", &fake).contains("block the program instead"));
    }

    #[test]
    fn services_without_an_id_are_refused() {
        let mut fake = Fake::default();
        fake.set("cbdhsvc_1", 10, "x", true, false);
        assert_eq!(
            refusal("cbdhsvc_1", &fake),
            "Windows gives this service no ID, so a block would do nothing"
        );
    }

    #[test]
    fn never_block_services_are_refused() {
        let fake = Fake::default().with("Dnscache", 10, "networkservice");
        assert!(refusal("dnscache", &fake).contains("never blocks"));
    }

    #[test]
    fn sharing_with_a_needed_service_is_refused() {
        let fake = Fake::default().with("DoSvc", 10, "networkservice").with(
            "Dnscache",
            10,
            "networkservice",
        );
        let text = refusal("DoSvc", &fake);
        assert!(
            text.contains("Dnscache name") && text.contains("shares"),
            "{text}"
        );
    }

    #[test]
    fn sharing_services_are_listed() {
        let fake = Fake::default()
            .with("A", 10, "x")
            .with("B", 10, "x")
            .with("W32Time", 10, "x")
            .with("C", 11, "x");
        let plan = plan("A", &fake).unwrap();
        let names: Vec<&str> = plan.also.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["B name", "W32Time name"]);
        assert_eq!(plan.keys, ["a"], "only the chosen service has a filter");
        assert!(
            plan.warnings.iter().any(|w| w.contains("clock")),
            "what happens to the others is said too"
        );
    }

    #[test]
    fn a_stopped_service_on_a_roomy_pc_is_allowed() {
        let fake = Fake::default()
            .with("DoSvc", 0, "networkservice")
            .with("Dnscache", 10, "networkservice")
            .with("Other", 11, "networkservice");
        assert_eq!(plan("DoSvc", &fake).unwrap().keys, ["dosvc"]);
    }

    #[test]
    fn a_stopped_service_that_would_join_a_needed_one_is_refused() {
        let together = |keys: &[&str]| keys.iter().map(|k| (*k).to_lowercase()).collect();
        let mut fake = Fake::default().with("DoSvc", 0, "networkservice").with(
            "Dnscache",
            0,
            "networkservice",
        );
        fake.together = together(&["DoSvc", "Dnscache"]);
        assert!(refusal("DoSvc", &fake).contains("Dnscache name"));
        // Also when both run, each alone for now, or only one of them.
        for (a, b) in [(10, 11), (10, 0), (0, 11)] {
            fake.set("DoSvc", a, "networkservice", true, true);
            fake.set("Dnscache", b, "networkservice", true, true);
            assert!(refusal("DoSvc", &fake).contains("Dnscache name"), "{a} {b}");
        }
        // Either in a process of its own, or another group: safe.
        fake.together = together(&["Dnscache"]);
        assert!(plan("DoSvc", &fake).is_ok());
        fake.together = together(&["DoSvc"]);
        assert!(plan("DoSvc", &fake).is_ok());
        fake.together = together(&["DoSvc", "Dnscache"]);
        fake.set("Dnscache", 0, "elsewhere", true, true);
        assert!(plan("DoSvc", &fake).is_ok());
    }

    #[test]
    fn a_needed_service_that_cannot_be_read_counts_as_sharing() {
        let mut fake = Fake::default().with("DoSvc", 0, "networkservice");
        fake.together = vec![String::from("dosvc")];
        fake.unreadable_settings = vec![String::from("dnscache")];
        assert!(refusal("DoSvc", &fake).contains("dnscache"));
    }

    #[test]
    fn per_user_services_are_refused() {
        // Windows gives an ID to the template, but not to the copies that
        // run: a block would do nothing.
        let mut fake = Fake::default().with("CDPUserSvc", 0, "unistacksvcgroup");
        fake.per_user = vec![String::from("cdpusersvc")];
        assert_eq!(
            refusal("CDPUserSvc", &fake),
            "Windows gives this service no ID, so a block would do nothing"
        );
    }

    #[test]
    fn hidden_characters_are_refused() {
        let fake = Fake::updates();
        for name in ["BITS\0x", "BITS\0", "BI\nTS", "BITS\u{85}"] {
            assert!(
                refusal(name, &fake).contains("no Windows service"),
                "{name:?}"
            );
        }
        assert!(refusal("Dnscache\0x", &Fake::default()).contains("no Windows service"));
        assert!(plan("Dnscache\0x", &Windows).is_err());
    }

    #[test]
    fn the_update_button_covers_all_five() {
        let plan = plan(UPDATE_RULE, &Fake::updates()).unwrap();
        assert_eq!(plan.title, "Windows Update and its helpers");
        assert_eq!(
            plan.keys,
            ["wuauserv", "usosvc", "waasmedicsvc", "bits", "dosvc"]
        );
        assert_eq!(plan.services.len(), 5);
        assert!(plan.also.is_empty());
        let text = plan.warnings.join(" ");
        assert!(text.contains("security updates") && text.contains("Microsoft Store"));
        assert!(!text.to_lowercase().contains("all updates"));
        assert_eq!(plan.warnings.len(), 3, "no warning is repeated");
    }

    #[test]
    fn the_update_button_is_all_or_nothing() {
        let mut fake = Fake::updates();
        fake.set("DoSvc", 50, "networkservice", true, true);
        fake.set("Dnscache", 50, "networkservice", true, true);
        let text = refusal(UPDATE_RULE, &fake);
        assert!(
            text.contains("DoSvc name") && text.contains("Dnscache name"),
            "{text}"
        );
    }

    #[test]
    fn the_update_button_skips_missing_services() {
        let mut fake = Fake::updates();
        fake.remove("WaaSMedicSvc");
        assert_eq!(plan(UPDATE_RULE, &fake).unwrap().keys.len(), 4);
        let none = Fake::default();
        assert!(plan(UPDATE_RULE, &none).is_err(), "nothing to block");
    }

    #[test]
    fn an_unreadable_list_refuses() {
        let mut fake = Fake::updates();
        fake.unreadable = true;
        assert!(refusal("BITS", &fake).contains("list of services"));
    }

    #[test]
    fn a_block_is_unsafe_only_with_a_needed_service_in_the_same_process() {
        let safe = Fake::updates().with("Dnscache", 10, "networkservice");
        let keys = |names: &[&str]| names.iter().map(|n| n.to_lowercase()).collect::<Vec<_>>();
        assert!(unsafe_with(&keys(&["BITS"]), &safe.running().unwrap()).is_none());
        let mut joined = safe.clone();
        joined.set("Dnscache", 103, "networkservice", true, true);
        let (blocked, needed) = unsafe_with(&keys(&["BITS"]), &joined.running().unwrap()).unwrap();
        assert_eq!(blocked.name, "BITS name");
        assert_eq!(needed.name, "Dnscache name");
        assert!(unsafe_with(&keys(&["DoSvc"]), &joined.running().unwrap()).is_none());
        assert!(unsafe_with(&[], &joined.running().unwrap()).is_none());
    }

    #[test]
    fn the_real_windows_answers() {
        // Never blocked on any PC, whatever runs where.
        assert!(plan("Dnscache", &Windows).is_err());
        assert!(plan("Whereabouts-NoSuchService", &Windows).is_err());
        assert!(Windows.sid("Dnscache").unwrap().starts_with("S-1-5-80-"));
    }
}
