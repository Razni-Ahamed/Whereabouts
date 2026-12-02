//! Which Windows services run in which process, so a svchost connection can
//! say which service made it (design spec §5.3).
//!
//! Windows' list is read when a svchost process has no name yet (at most every
//! [`RETRY`]) and again every [`REFRESH`], because a process can take on more
//! services later. Unknown stays unknown: nothing is guessed.

use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant};

use whereabouts_ipc::{MAX_SERVICES_PER_FLOW, ServiceName};
use whereabouts_win_capture::service::{RunningService, friendly_name};

use crate::console::truncate;

/// Least time between two reads while a process has no name.
const RETRY: Duration = Duration::from_secs(5);

/// How old the list may get.
const REFRESH: Duration = Duration::from_secs(60);

/// Most characters of a service's name or key.
const MAX_TEXT: usize = 256;

/// A service as people see it: safe to show and bounded.
pub fn service_name(key: &str, display: &str) -> ServiceName {
    let name = if display.is_empty() { key } else { display };
    ServiceName {
        key: truncate(key, MAX_TEXT),
        name: truncate(&friendly_name(name), MAX_TEXT),
    }
}

/// The services of each process, as last read.
#[derive(Debug, Default)]
pub struct ServiceNames {
    by_pid: HashMap<u32, Vec<ServiceName>>,
    last_read: Option<Instant>,
}

impl ServiceNames {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the list should be read now, for these running svchost
    /// processes.
    pub fn needs_read(&self, svchost_pids: &[u32], now: Instant) -> bool {
        if svchost_pids.is_empty() {
            return false;
        }
        let Some(last) = self.last_read else {
            return true;
        };
        let unknown = svchost_pids
            .iter()
            .any(|pid| !self.by_pid.contains_key(pid));
        now.duration_since(last) >= if unknown { RETRY } else { REFRESH }
    }

    /// Takes a newly read list. If it could not be read, what was known is
    /// kept.
    pub fn refresh(&mut self, list: io::Result<Vec<RunningService>>, now: Instant) {
        self.last_read = Some(now);
        let Ok(list) = list else {
            return;
        };
        self.by_pid.clear();
        for service in list {
            self.by_pid
                .entry(service.pid)
                .or_default()
                .push(service_name(&service.key, &service.display));
        }
        for services in self.by_pid.values_mut() {
            services.sort_by(|a, b| a.name.cmp(&b.name));
            services.truncate(MAX_SERVICES_PER_FLOW);
        }
    }

    /// Called when a process ends: Windows may give its number to another.
    pub fn forget(&mut self, pid: u32) {
        self.by_pid.remove(&pid);
    }

    /// The services of `pid`, by name; empty when unknown.
    pub fn of(&self, pid: u32) -> &[ServiceName] {
        self.by_pid.get(&pid).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(key: &str, display: &str, pid: u32) -> RunningService {
        RunningService {
            key: key.to_owned(),
            display: display.to_owned(),
            pid,
        }
    }

    fn names(list: &ServiceNames, pid: u32) -> Vec<&str> {
        list.of(pid).iter().map(|s| s.name.as_str()).collect()
    }

    #[test]
    fn one_and_several_services_are_named() {
        let mut known = ServiceNames::new();
        known.refresh(
            Ok(vec![
                service("wuauserv", "Windows Update", 10),
                service("RpcSs", "Remote Procedure Call (RPC)", 20),
                service("RpcEptMapper", "RPC Endpoint Mapper", 20),
                service("UserDataSvc_2891cafa", "User Data Access_2891cafa", 30),
                service("NoDisplay", "", 40),
            ]),
            Instant::now(),
        );
        assert_eq!(names(&known, 10), ["Windows Update"]);
        assert_eq!(known.of(10)[0].key, "wuauserv");
        assert_eq!(
            names(&known, 20),
            ["RPC Endpoint Mapper", "Remote Procedure Call (RPC)"]
        );
        assert_eq!(names(&known, 30), ["User Data Access"]);
        assert_eq!(names(&known, 40), ["NoDisplay"]);
        assert!(known.of(50).is_empty());
    }

    #[test]
    fn names_are_safe_and_bounded() {
        let mut known = ServiceNames::new();
        let mut list = vec![service("evil", &format!("a\x1b[2J{}", "x".repeat(400)), 10)];
        list.extend((0..40).map(|i| service(&format!("s{i:02}"), &format!("S {i:02}"), 20)));
        known.refresh(Ok(list), Instant::now());
        let evil = names(&known, 10)[0].to_owned();
        assert!(evil.starts_with("a?[2J"), "{evil}");
        assert_eq!(evil.chars().count(), 256);
        assert_eq!(known.of(20).len(), MAX_SERVICES_PER_FLOW);
    }

    #[test]
    fn an_unknown_process_asks_at_most_every_five_seconds() {
        let mut known = ServiceNames::new();
        let start = Instant::now();
        assert!(!known.needs_read(&[], start), "nothing to name");
        assert!(known.needs_read(&[10], start));
        known.refresh(Ok(Vec::new()), start);
        assert!(!known.needs_read(&[10], start + Duration::from_secs(4)));
        assert!(known.needs_read(&[10], start + Duration::from_secs(5)));
    }

    #[test]
    fn known_names_refresh_after_sixty_seconds() {
        let mut known = ServiceNames::new();
        let start = Instant::now();
        known.refresh(Ok(vec![service("a", "A", 10)]), start);
        assert!(!known.needs_read(&[10], start + Duration::from_secs(59)));
        assert!(known.needs_read(&[10], start + Duration::from_secs(60)));
        assert!(!known.needs_read(&[], start + Duration::from_secs(60)));
        // A service that joined the process later, and one that left.
        known.refresh(
            Ok(vec![service("b", "B", 10)]),
            start + Duration::from_secs(60),
        );
        assert_eq!(names(&known, 10), ["B"]);
    }

    #[test]
    fn a_reused_process_number_starts_without_names() {
        let mut known = ServiceNames::new();
        let start = Instant::now();
        known.refresh(Ok(vec![service("a", "A", 10)]), start);
        known.forget(10);
        assert!(known.of(10).is_empty());
        assert!(known.needs_read(&[10], start + Duration::from_secs(5)));
    }

    #[test]
    fn an_unreadable_list_leaves_names_unknown() {
        let mut known = ServiceNames::new();
        let start = Instant::now();
        known.refresh(Err(std::io::Error::other("no")), start);
        assert!(known.of(10).is_empty());
        assert!(!known.needs_read(&[10], start + Duration::from_secs(4)));
        assert!(known.needs_read(&[10], start + Duration::from_secs(5)));
        // What was known before is kept.
        known.refresh(Ok(vec![service("a", "A", 10)]), start);
        known.refresh(
            Err(std::io::Error::other("no")),
            start + Duration::from_secs(60),
        );
        assert_eq!(names(&known, 10), ["A"]);
    }
}
