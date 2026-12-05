# Windows services behind svchost: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show which Windows service made each svchost connection, and let the user block one service (or Windows Update with its helpers) without cutting the PC off.

**Architecture:** Part 1 reads Windows' list of services and puts service names on `FlowView`. Part 2 adds `Block::Service` filters in a second WFP sublayer, matched by svchost's path plus the service's security ID. Pure safety rules decide what may be blocked, and a 60-second re-check lifts blocks that have become unsafe.

**Tech Stack:** Rust 2024 workspace (win-capture, win-firewall, store, ipc, service), `windows` crate, SQLCipher, Svelte 5 + TypeScript (node:test), GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-02-windows-services-design.md`

## Global Constraints

- Service names only for `%SystemRoot%\System32\svchost.exe`. A svchost anywhere else never gets a name.
- Never guess. Unknown is shown as `Windows service`.
- List reads: on a svchost process with no name, at most every **5 s**; refresh every **60 s**.
- Rule name for the update button: `@windows-update` = `wuauserv`, `UsoSvc`, `WaaSMedicSvc`, `BITS`, `DoSvc`. One rule, all or nothing; a service missing from the PC is skipped.
- Never-block and warning lists: exactly the tables in spec §6. Keys compare without case.
- Nothing refused is ever saved. Only the app or an administrator may change rules.
- Schema 6; history untouched. Rule IDs kept.
- No text may claim the button "stops all updates".
- No new dependencies. No new outgoing requests. No behaviour or alert changes.
- `unsafe` only in `crates/win-*`, with `// SAFETY:` comments. `cargo fmt --check` and clippy `-D warnings` clean.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Do not touch the uncommitted `README.md` edit; it belongs to the user.
- Pushing, PRs, tags and installs need the user's go-ahead each time.

## Review Focus

1. **A process number is reused** by another svchost → the old service's name never shows. Test: `a_reused_process_number_starts_without_names` (Task 2).
2. **Windows won't give the service list** → names show "Windows service"; existing service blocks stay, no new ones are added, and the user sees why. Tests: `an_unreadable_list_leaves_names_unknown` (Task 2), `an_unreadable_list_changes_no_service_blocks` (Task 8).
3. **The button and a single rule both cover BITS**, and one is removed → BITS stays blocked. Test: `removing_one_of_two_overlapping_rules_keeps_the_block` (Task 8).
4. **A blocked service is uninstalled** → other rules still apply, the rule stays listed and can be removed. Test: `a_missing_service_does_not_stop_other_rules` (Task 8).
5. **Pause, then resume, while a block is lifted for safety** → resuming must not bring the unsafe block back. Test: `resuming_keeps_an_unsafe_block_lifted` (Task 9).

## Files

| File | Job |
|---|---|
| `crates/win-capture/src/service.rs` | Ask Windows about services (modify) |
| `service/src/service_names.rs` | Process number → service names (new) |
| `service/src/service_rules.rs` | What may be blocked; pure logic (new) |
| `crates/win-firewall/src/{lib,wfp,guard}.rs` | Service filters, second sublayer, never/warn lists (modify) |
| `crates/win-firewall/tests/live_service.rs` | Gate test (new) |
| `crates/store/src/lib.rs`, `crates/ipc/src/lib.rs` | Schema 6; messages (modify) |
| `service/src/{console,blocking,server,client,main}.rs` | Wiring and command line (modify) |
| `ui/src-tauri/src/main.rs`, `ui/src/lib/*`, `ui/src/screens/*` | App (modify); `ui/src/lib/services.ts` (new) |

---

# Part 1: names

### Task 1: Read Windows' service list

**Files:** Modify and test: `crates/win-capture/src/service.rs`

**Interfaces — Produces:**
```rust
pub struct RunningService { pub key: String, pub display: String, pub pid: u32 }
pub struct ServiceConfig { pub display: String, pub in_svchost: bool, pub group: Option<String>, pub has_sid: bool }
pub fn running_services() -> io::Result<Vec<RunningService>>           // EnumServicesStatusExW, SERVICE_WIN32, active only, pid != 0
pub fn service_config(key: &str) -> io::Result<Option<ServiceConfig>>  // None = no such service
pub fn service_sid(key: &str) -> io::Result<String>                    // LookupAccountNameW(r"NT SERVICE\{key}") → "S-1-5-80-…"
pub fn friendly_name(display: &str) -> String                          // strips a trailing `_` + 4 or more hex digits
```
`in_svchost` is true only when the image path is the real `System32\svchost.exe` (`%SystemRoot%` expanded, quotes and case ignored). `group` is the word after `-k`, lower case. `has_sid` is SID type 1 or 3 (`QueryServiceConfig2W`, `SERVICE_CONFIG_SERVICE_SID_INFO`).

- [ ] **Step 1: Failing tests**
  - `the_running_list_agrees_with_dnscache`: the `Dnscache` entry's pid equals `service_process_id("Dnscache")`; its display isn't empty.
  - `dnscache_is_in_svchost_with_a_sid`: `in_svchost && has_sid`, `group == Some("networkservice")`.
  - `a_missing_service_is_none`: `service_config("Whereabouts-NoSuchService").unwrap().is_none()`.
  - `trusted_installers_sid_is_the_known_one`: `service_sid("TrustedInstaller")` = `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`.
  - `per_user_endings_are_removed`: `"User Data Access_2891cafa"` → `"User Data Access"`; `"My_Service"` and `"A_12"` unchanged.
  - `only_the_real_svchost_counts`: pure helper `is_system_svchost(image_path, system_root)` is true for `%SystemRoot%\system32\svchost.exe -k netsvcs -p` and the quoted form; false for `C:\Temp\svchost.exe -k x` and `C:\Windows\System32\svchost.exe.bak`.
- [ ] **Step 2:** `cargo test -p whereabouts-win-capture service` → compile errors.
- [ ] **Step 3:** Implement. Grow the list buffer on `ERROR_MORE_DATA`; close every handle through `ServiceHandle`.
- [ ] **Step 4:** Same command → pass (without administrator rights).
- [ ] **Step 5: Commit** `Capture: read Windows' list of services`

### Task 2: Remember which services each svchost runs

**Files:** Create and test: `service/src/service_names.rs`; modify `service/src/main.rs` (module), `crates/ipc/src/lib.rs`

**Interfaces**
- Consumes: `RunningService`, `friendly_name` (Task 1).
- Produces, in `ipc`: `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ServiceName { pub key: String, pub name: String }`, `pub const MAX_SERVICES_PER_FLOW: usize = 32`.
- Produces:
```rust
pub struct ServiceNames { /* private */ }
impl ServiceNames {
    pub fn new() -> Self;
    pub fn needs_read(&self, svchost_pids: &[u32], now: Instant) -> bool;
    pub fn refresh(&mut self, list: io::Result<Vec<RunningService>>, now: Instant);
    pub fn forget(&mut self, pid: u32);
    pub fn of(&self, pid: u32) -> &[ServiceName];   // sorted by name; empty = unknown
}
```

- [ ] **Step 1: Failing tests** (with made-up lists and times)
  - `one_and_several_services_are_named`.
  - `names_are_safe_and_bounded`: a name with `\x1b` is cleaned by `display_safe`, cut to 256 characters; 40 services → 32 kept.
  - `an_unknown_process_asks_at_most_every_five_seconds`: false at +4 s, true at +5 s.
  - `known_names_refresh_after_sixty_seconds`.
  - `a_reused_process_number_starts_without_names`: refresh, `forget(pid)`, `of(pid)` is empty until the next refresh.
  - `an_unreadable_list_leaves_names_unknown`: `refresh(Err(..))` with nothing known → empty, and the next read waits 5 s; with names known → kept.
- [ ] **Step 2:** `cargo test -p whereabouts-service service_names` → fails.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Same command → pass.
- [ ] **Step 5: Commit** `Service: remember which services each svchost runs`

### Task 3: Put names on connections

**Files:** Modify `service/src/console.rs` (`ProcessNames`, capture loop ~256–340, `flow_view` ~1340), `crates/ipc/src/lib.rs` (`FlowView` ~655), `service/src/client.rs` (flow rows), every `FlowView { … }` in tests

**Interfaces**
- Consumes: `ServiceNames` (Task 2), `running_services` (Task 1).
- Produces: `FlowView.services: Vec<ServiceName>` (`#[serde(default)]`) and `FlowView.is_svchost: bool` (`#[serde(default)]`, true only for the real System32 path).

- [ ] **Step 1: Failing tests**
  - `ipc`: a `FlowView` JSON without the two new fields still reads (empty, false).
  - `console`: `svchost_rows_carry_their_services`; `a_fake_svchost_gets_no_service` (path `C:\Temp\svchost.exe`, same pid as a listed service → empty, `is_svchost == false`); `other_programs_get_no_service`.
  - `client`: `service_names_show_after_the_app`: `svchost.exe (Windows Update)`; several → `svchost.exe (5 services)`; unknown → `svchost.exe (Windows service)`.
- [ ] **Step 2:** `cargo test -p whereabouts-ipc -p whereabouts-service` → fails.
- [ ] **Step 3:** Implement. Read the list on the capture thread once per loop, only when `needs_read` says so. Call `forget` from the `ProcessExited` branch. A read takes about 30 ms; log one that takes over 250 ms.
- [ ] **Step 4:** Same command → pass.
- [ ] **Step 5: Commit** `Service: svchost connections say which service made them`

### Task 4: Show names in the app; correct the spec

**Files:** Create `ui/src/lib/services.ts`, `ui/src/lib/services.test.ts`; modify `ui/src/lib/types.ts`, `components/FlowTable.svelte`, `screens/Connections.svelte` (search ~24–30), `demo.ts`, `docs/design-spec.md` §5.3 line 165, `CHANGELOG.md`

**Interfaces — Produces:** `serviceLabel(flow: FlowView): { text: string; title: string } | null`

- [ ] **Step 1: Failing tests**
  - not svchost → `null`;
  - one → `{ text: 'Windows Update', title: 'Windows Update (wuauserv)' }`;
  - several → text `One of 5: Power, Plug and Play…` (first two names), title lists all five, one per line, as `name (key)`;
  - two → `One of 2: A, B` (no `…`);
  - none → text `Windows service`, title `Windows couldn't say which service this is`.
- [ ] **Step 2:** `cd ui && npm test` → fails.
- [ ] **Step 3:** Implement. `FlowTable` shows `text` as a `.minor` line under the app name, or under the destination when the app column is hidden. Search matches service names and keys. Demo svchost rows get `Dnscache`/"DNS Client" and `DiagTrack`/"Connected User Experiences and Telemetry".
- [ ] **Step 4:** `npm test && npm run check` → pass. Look at Connections and Apps in the browser preview; take a screenshot.
- [ ] **Step 5:** Replace design-spec line 165 with what is built. CHANGELOG `### Added` line.
- [ ] **Step 6: Commit** `UI: show the Windows service behind svchost`

---

# Part 2: blocking

### Task 5: Service filters and the GATE

**Files:** Modify `crates/win-firewall/src/{lib,wfp}.rs`, `Cargo.toml` (windows features only); create `crates/win-firewall/tests/live_service.rs`; modify `.github/workflows/ci.yml` (after the live blocking step)

**Interfaces — Produces:**
- `Block::Service { key: String }` (key in lower case), `Block::service(key: &str) -> io::Result<Block>` (fails if the service has no SID).
- `Scope` gains `services: GUID` (second sublayer; new GUIDs for `WHEREABOUTS` and `TESTS`).
- `FilterSpec` gains `service_sid: Option<&str>`; with it, the filter goes into `scope.services` and gets `FWPM_CONDITION_ALE_USER_ID` (self-relative descriptor `O:LSD:(A;;CC;;;{sid})`) as well as svchost's app ID.
- The four layers of `Block::App`; `except_loopback` true on all four.

`win-firewall` must not depend on `win-capture`; pass the SID in: `Firewall::block_service(&self, key: &str, sid: &str)`, with `unblock`, `rules`, `remove_all` and `uninstall` covering services like other blocks.

- [ ] **Step 1: Failing unit tests:** key same for any case, different from app and address keys; JSON round trip of `Block::Service`; `describe()` = `service wuauserv (all connections)`; `sync_webview2` ignores it; a filter with `service_sid` picks the second sublayer.
- [ ] **Step 2:** `cargo test -p whereabouts-win-firewall` → fails.
- [ ] **Step 3:** Implement. `ensure_scope` adds both sublayers, `remove_scope` deletes both.
- [ ] **Step 4:** Same command → pass.
- [ ] **Step 5: Live tests** (`#[ignore]`, test scope; a `Drop` cleanup always uninstalls the scope):
  - `blocking_one_service_beats_our_svchost_exemption`: Windows Time. Set up `w32tm /config /manualpeerlist:time.windows.com /syncfromflags:manual /update`; `w32tm /resync /force` works → block `w32time` → it fails → unblock → it works.
  - If NTP doesn't work on the runner before blocking, use Windows Update's search instead (`Microsoft.Update.Session` → `CreateUpdateSearcher().Search("IsInstalled=0")`) with `wuauserv`.
  - `other_services_stay_online`: while blocked, name lookups and a `curl` to `https://example.com` work.
  - `the_exemption_still_protects_svchost`: an every-app address block still doesn't stop svchost.
  - `bits_while_acting_for_a_user`: block `BITS`, run `Start-BitsTransfer`; **print** whether it got through; never fail on it (spec's known limit).
- [ ] **Step 6: Commit** `Firewall: block one Windows service`
- [ ] **Step 7: GATE.** CI only runs on PRs, so **ask the user** before pushing and opening a draft PR. Read the live test's output.
  - Pass → continue.
  - First or second test fails for a reason other than the runner → **stop, tell the user, offer to ship Part 1 alone.**
  - Write the BITS result into the spec's known limits.

### Task 6: What may be blocked

**Files:** Modify and test `crates/win-firewall/src/guard.rs`; create and test `service/src/service_rules.rs`

**Interfaces — Produces:**
```rust
// guard.rs
pub fn check_service(key: &str) -> Result<(), Refusal>;
pub fn service_warning(key: &str) -> Option<&'static str>;
// service_rules.rs
pub const UPDATE_RULE: &str = "@windows-update";
pub const UPDATE_SERVICES: [&str; 5];
pub trait ServiceSource {
    fn running(&self) -> io::Result<Vec<RunningService>>;
    fn config(&self, key: &str) -> io::Result<Option<ServiceConfig>>;
    fn sid(&self, key: &str) -> io::Result<String>;
}
pub struct Windows;                       // the real one, from Task 1
pub struct ServicePlan { pub title: String, pub keys: Vec<String>, pub also: Vec<ServiceName>, pub warnings: Vec<String> }
pub fn plan(name: &str, source: &dyn ServiceSource) -> Result<ServicePlan, String>;   // Err = refusal text
pub fn unsafe_with(keys: &[String], running: &[RunningService]) -> Option<ServiceName>; // never-block service now sharing a process
```
`keys` are what gets blocked by rule; `also` are other services sharing their processes.

Rules in order: unknown name → refuse; not in svchost → refuse (block the program instead); no SID → refuse (`Windows gives this service no ID, so a block would do nothing`); never-block → refuse; sharing a process with a never-block service → refuse and name it; stopped, and a never-block service of the same `group` shares a process with any other service → refuse. `@windows-update`: skip missing services; any refusal refuses all; nothing left → refuse. Any other name starting with `@` → refuse.

- [ ] **Step 1: Failing tests**, with a fake `ServiceSource`:
  - `every_never_block_service_is_refused` and `every_warned_service_warns` (loop over the spec's tables, also in other case).
  - One test per rule above, plus: `a_lone_service_is_allowed`, `sharing_services_are_listed`, `a_stopped_service_on_a_roomy_pc_is_allowed`, `the_update_button_is_all_or_nothing`, `the_update_button_skips_missing_services`.
  - `warnings_never_promise_too_much`: no warning contains `all updates`.
- [ ] **Step 2:** `cargo test -p whereabouts-win-firewall -p whereabouts-service service` → fails.
- [ ] **Step 3:** Implement. Warning texts (exact):
  - Update services: `Windows may stop getting security updates. These services hand work to each other, so some updates may still get through.`
  - Button, also: `BITS and Delivery Optimization also download for other programs, such as Microsoft Store apps. Those downloads may stop too.`
  - `W32Time`: `Your clock may drift, which can break secure websites.`
  - `wlidsvc`, `TokenBroker`, `LicenseManager`: `Microsoft account sign-in, Store apps or licences may stop working.`
  - `TermService`: `Remote Desktop to this computer may stop working.`
- [ ] **Step 4:** Same command → pass.
- [ ] **Step 5: Commit** `Blocking: decide which services may be blocked`

### Task 7: Save service rules (schema 6)

**Files:** Modify and test `crates/store/src/lib.rs`

**Interfaces — Produces:** `RuleTarget::Service { name: String }`; `columns()` returns a fifth value, `service`; `SCHEMA_VERSION = 6`.

- [ ] **Step 1: Failing tests**
  - `service_rules_are_saved_listed_and_removed`, including `@windows-update`; saving twice returns the same ID.
  - `rules_survive_the_upgrade_from_every_version`: databases at versions 1–5 with an app, a domain and an address rule (versions 2+), a flow and an alert (version 4+) → all read back, rules with the **same IDs**.
  - `an_early_v5_build_upgrades`: version 5 without `dropped_reasons` → has the column and version 6.
  - `a_failed_upgrade_changes_nothing`: a `rules_new` table already there → open fails, old rules intact, version unchanged.
  - Existing tests expecting version `"5"` → `"6"`.
- [ ] **Step 2:** `cargo test -p whereabouts-store` → fails.
- [ ] **Step 3:** `SCHEMA_V6`, one `BEGIN … COMMIT`: create `rules_new` (as `rules`, plus `service TEXT`, kind `'service'`, and a check that a service rule has only `service`), copy with IDs, drop, rename, set version. In `migrate`: below 5 runs V5; exactly 5 runs `add_dropped_reasons`; then V6. Roll back on error.
- [ ] **Step 4:** Same command → pass.
- [ ] **Step 5: Commit** `Store: save rules for Windows services`

### Task 8: Apply service rules

**Files:** Modify and test `service/src/blocking.rs`, `service/src/server.rs`, `crates/ipc/src/lib.rs`

**Interfaces**
- Consumes: Tasks 5–7.
- Produces:
  - `RuleSpec::Service { name: String }`.
  - `RuleView.label: Option<String>` and `RuleView.lifted: Option<String>` (both `#[serde(default)]`).
  - `Request::ServicePlan { name: String }` → `Response::ServicePlan { title, services: Vec<ServiceName>, warnings: Vec<String>, refused: Option<String> }` (reading, so open to any allowed client).
  - `Blocking` and `Blocker` hold `services: Box<dyn ServiceSource + Send>`; `Firewalls` gains `fn block_service(&mut self, key: &str, sid: &str) -> Result<(), BlockError>`.

- [ ] **Step 1: Failing tests**, with fakes:
  - `a_refused_service_is_never_saved`; `the_update_button_is_one_rule_with_five_blocks`.
  - `a_failed_block_takes_back_the_rest`: the third of five fails → none left, nothing saved.
  - `removing_one_of_two_overlapping_rules_keeps_the_block` (in both orders).
  - `service_rules_are_applied_at_start_up`; `pausing_lifts_service_blocks_and_resuming_brings_them_back`.
  - `a_missing_service_does_not_stop_other_rules`.
  - `an_unreadable_list_changes_no_service_blocks`: existing ones stay, none added, one warning.
  - `server`: `ServicePlan` is answered to a plain client; `AddRule` for a service from one is refused; names over 256 characters are refused.
- [ ] **Step 2:** `cargo test -p whereabouts-ipc -p whereabouts-service` → fails.
- [ ] **Step 3:** Implement. `checked_target` calls `plan`; `add` calls it again right before blocking. `static_blocks` expands rules to keys without repeats.
- [ ] **Step 4:** Same command → pass; `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 5: Commit** `Blocking: rules for Windows services`

### Task 9: Lift a block that became unsafe

**Files:** Modify and test `service/src/blocking.rs`; call it from `service/src/console.rs` after each service-list read

**Interfaces — Produces:** `Blocking::recheck_services(&mut self, running: &[RunningService], now: SystemTime) -> Vec<String>` (messages for the log); `Blocker` keeps lifted rule IDs with the reason, shown as `RuleView.lifted`.

Text: `Lifted: {service} now shares a process with {never-block service}, which Windows needs.`

- [ ] **Step 1: Failing tests**
  - `a_block_is_lifted_when_a_needed_service_joins`; the rule stays, marked; for the button the whole rule is lifted.
  - `it_returns_when_safe_again`.
  - `resuming_keeps_an_unsafe_block_lifted`.
  - `start_up_does_not_apply_an_unsafe_block`: reads the list before adding.
  - `two_rules_one_unsafe_lifts_only_that_rule` (unless they share the blocked service: then both).
  - `service_list_reads_pause_with_no_service_rules`: no firewall calls are made.
- [ ] **Step 2:** `cargo test -p whereabouts-service blocking` → fails.
- [ ] **Step 3:** Implement. Also run it on the 5-second read when a svchost process appears, so a starting service is checked at once.
- [ ] **Step 4:** Same command → pass.
- [ ] **Step 5: Commit** `Blocking: lift a service block that became unsafe`

### Task 10: The app and the command line

**Files:** Modify `ui/src-tauri/src/main.rs` (`describe` ~287, `add_rule` ~366), `ui/src/lib/types.ts`, `services.ts` + test, `demo.ts`, `components/BlockMenu.svelte`, `screens/Rules.svelte`, `service/src/client.rs`, `service/src/main.rs`

**Interfaces — Produces:** `serviceChoices(flow): { name: string; title: string }[]` in `services.ts`; `--block-service <KEY>`.

- [ ] **Step 1: Failing tests**
  - `serviceChoices`: `wuauserv` → `Everything Windows Update connects to` and `Windows Update and its helpers`; `WpnService` → one choice; a shared process → one per service; unknown → none.
  - `client`: `--block-service @windows-update` sends `RuleSpec::Service`; `--rules` shows `service  Windows Update and its helpers`; a lifted rule shows `(lifted)`.
  - `main.rs`: `--block-service` without a name → `--block-service needs a service name`.
- [ ] **Step 2:** `cd ui && npm test`; `cargo test -p whereabouts-service` → fails.
- [ ] **Step 3:** Implement.
  - `add_rule` for a service first asks `ServicePlan`. `refused` → show that text, no dialog. Otherwise the native dialog's title is `Block {title}?` and its text lists every service from `services`, then each warning, then `You can unblock it at any time on the Rules screen.`
  - The service rechecks on `AddRule`; what the dialog showed is never trusted.
  - Rules: icon, `label`, `All connections`, `lifted` as a warning chip with its text. A ghost button `Block Windows Update…` while that rule doesn't exist.
  - When a rule newly becomes lifted, the app shows that text as a note once.
- [ ] **Step 4:** `npm test && npm run check`, `cargo test --workspace`, clippy. In the browser preview: the menu on an update row, the Rules row, a lifted row. Screenshots.
- [ ] **Step 5: Commit** `UI: block a Windows service`

### Task 11: Docs and the final checks

**Files:** `CHANGELOG.md`, `docs/design-spec.md` (§5.6: new table rows and limits; schema 6 in §5.7), `docs/releases/v0.5.0.md`

- [ ] **Step 1:** Write them. Release notes list every known limit from spec §6, with the measured BITS result, and don't promise that all updates stop. PRIVACY.md: check nothing in it became untrue.
- [ ] **Step 2:** Run and record: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo deny check`, `cd ui && npm test && npm run check`, `cd lab && uv run pytest -q` → all pass.
- [ ] **Step 3: Commit** `Docs: Windows services`
- [ ] **Step 4:** Stop. The version bump, push, merge, tag and install each need the user's go-ahead. The first real check on the user's PC blocks one harmless service, never Windows Update first.
