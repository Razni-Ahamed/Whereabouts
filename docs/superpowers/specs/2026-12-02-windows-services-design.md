# Windows services behind svchost: design

Date: 2026-12-02. Status: waiting for approval.
Builds on `docs/design-spec.md` §5.3 (who made a connection) and §5.6 (blocking), as built in 0.4.1.

"User decided" marks what the user chose. Everything else is a proposal from this document's author.

## 1. Intent

`svchost.exe` is a Windows program that runs other Windows services inside it. A lot of Windows traffic goes out through it. Today Whereabouts shows all of it as one app, "svchost", and refuses to block any of it.

A LinkedIn commenter asked whether we name the service inside. We don't, although the design spec says "where possible we resolve the owning service name". The user then asked to also block single services, because svchost as a whole can't be blocked.

**Success:**
1. A user can see which Windows service made a svchost connection.
2. A user can block one service. The rest of Windows stays online.

## 2. Goals, non-goals, anti-goals

**Goals**
1. Show the service name on every svchost connection, when Windows can tell us.
2. Block one service and unblock it again, from the app and the command line.
3. Keep the PC online: refuse to block services Windows needs.
4. Warn before blocking update services (user decided: allow blocking Windows Update, with a warning).
5. Correct the design spec line that claims this already exists.

**Non-goals**
- Learning each service separately. All of svchost keeps one behaviour profile.
- Service names in saved history, exports or alerts.
- Blocking one website for one service. A service block covers all its connections.
- Services that don't run in svchost. Those are ordinary programs and can be blocked already.

**Anti-goals**
- Guessing. When we can't tell, we say "Windows service".
- A block that cuts the PC off, including later, when Windows groups services differently.
- A fake `svchost.exe` outside System32 borrowing a service's name.
- Any new outgoing request or new data about the user.

## 3. Approaches

| | Way | Trade-off |
|---|---|---|
| **A** | **Names first, then blocking (picked)** | Two small parts. Each is tested alone, and part 1 is useful even if part 2 fails its live test |
| B | Both at once | One bigger change, harder to check |
| C | Names only | Smallest, but the user wants blocking |

The user saw all three and didn't object to A.

Two ways of finding the name were also compared. Matching by process number was picked. Asking Windows about each connection could name the exact service in a shared process, but it needs more code and misses short connections. It can be added later.

## 4. Facts checked on the user's PC (2026-12-02)

| Fact | Value |
|---|---|
| svchost processes holding one service | 95 of 99 |
| Processes holding several | 4: RPC; core system; firewall; user data |
| Running svchost services with their own security ID | 92 of 103 (the other 11 are per-user services) |
| Windows Firewall rules limited to one service | 182 |
| Reading the service list | needs no administrator rights |

Not yet tested: an actual block of a svchost service. **Part 2 starts with that test.** Microsoft's documentation shows filters that match a user or service security ID. It doesn't describe the svchost case directly.

## 5. Part 1: names

**Finding the name.** The service asks Windows for the list of running services (`EnumServicesStatusExW`) and keeps process number → service names. `crates/win-capture/src/service.rs` already wraps the same Windows API.

- Only for a process whose program is the real `System32\svchost.exe` (path check as in `is_windows_core`).
- Read the list when a svchost process is first seen with no known name, and at most once every 5 seconds. Refresh every 60 seconds, because shared processes can take on services later.
- Forget a process's names when the process ends (`ProcessNames::forget`), so a reused number never inherits them.
- A service name has two spellings: the key (`wuauserv`) and the display name ("Windows Update"). Show the display name. Keep the key for rules and for the tooltip.
- Remove the `_2891cafa`-style ending that Windows adds to per-user services.
- Make names safe to show (`display_safe`) and cut them to the client text limit.

**Showing it**

```
svchost                            Microsoft
Windows Update                     download.windowsupdate.com

svchost                            Microsoft
One of 5: Power, Plug and Play…    (hover lists all five)

svchost                            Microsoft
Windows service                    (Windows couldn't tell)
```

- `FlowView` gains `services: Vec<{key, name}>` with a serde default, so older data still reads.
- Shown in Connections (under the app name), in Apps ("Where it connects") and in `--status`. Connections search finds it.
- `docs/design-spec.md` §5.3 is corrected to say what is built.

## 6. Part 2: blocking a service

**What a block is.** A firewall filter that needs two things: the program is System32's `svchost.exe`, **and** the connection's security token carries that service's security ID (`S-1-5-80-…`). Windows Firewall does this the same way. It follows the service, not a process number, so it still holds after a restart. It covers outgoing and incoming connections, IPv4 and IPv6. Connections inside the PC are left alone, as with app blocks.

**Problem 1: our own safety rule wins.** We add an "always allow svchost" filter at the highest weight (15), so nothing in the same layer group can outrank it. Service blocks therefore live in a **second sublayer** of ours. Windows applies a block from any sublayer even if another sublayer allows, so existing filters stay untouched. `remove_all`, pause and uninstall must cover both sublayers. The existing live test for exemptions must still pass.

**Problem 2: shared processes.** If several services share a process, a block on one blocks them all.
- Before blocking, look up who shares the process. If any of them is on the never-block list, refuse and say which.
- Otherwise, the confirmation lists every service that will be blocked.
- Windows can change the grouping later. So check again on each 60-second refresh and at service start. If a block would now hit a never-block service, **lift it and say so** (a note and a mark on the rule). Saved rules stay; they are only not applied.

**Never-block list** (by service key; refused before anything is saved):

| Group | Services |
|---|---|
| Name lookup and network | `Dnscache`, `Dhcp`, `nsi`, `NlaSvc`, `netprofm`, `iphlpsvc`, `WinHttpAutoProxySvc` |
| Wi-Fi, mobile, wired sign-in | `WlanSvc`, `WwanSvc`, `dot3svc`, `EapHost` |
| VPN | `RasMan`, `IKEEXT`, `PolicyAgent` |
| Firewall and security | `BFE`, `mpssvc`, `WinDefend`, `wscsvc`, `CryptSvc` (certificate checks) |
| Windows core | `RpcSs`, `RpcEptMapper`, `DcomLaunch`, `LSM`, `PlugPlay`, `Power`, `BrokerInfrastructure`, `SystemEventsBroker`, `EventLog`, `ProfSvc`, `Schedule`, `gpsvc` |

**Warning list** (allowed, with a clear warning in the confirmation):

| Services | Warning says |
|---|---|
| `wuauserv`, `UsoSvc`, `WaaSMedicSvc`, `BITS`, `DoSvc` | Windows may stop getting security updates. Blocking one of them may not stop every update download, because they hand work to each other |
| `W32Time` | The clock may drift, which can break secure websites |
| `wlidsvc`, `TokenBroker`, `LicenseManager` | Microsoft account sign-in, store apps or licences may stop working |
| `TermService` | Remote Desktop to this PC may stop working |

Any other service gets the normal confirmation. Services without their own security ID (type "none") can't be blocked. The menu says so, because such a filter would silently do nothing.

**Rules**
- `RuleSpec::Service { name }`, where `name` is the key. It must be a running svchost service now; a stopped one is refused, because we couldn't check who it shares with.
- `RuleTarget::Service`, rule kind `service`. The rules table has a fixed list of kinds, so the database goes to **schema 6**: make a new table, copy the rules with their IDs, replace the old one, all in one transaction. History isn't touched. As with earlier versions, an older Whereabouts can't open an upgraded database.
- The same protections as other rules: only the app (or an administrator) may change rules, at most 256 rules, Undo, pause and resume, Windows' own confirmation box.

**App and command line**
- The Block menu on a svchost row offers "Everything Windows Update connects to". Options to block svchost itself stay refused.
- Rules shows the service name, with the key in the tooltip.
- `--block-service <key>`; `--rules` lists them.

**Known limits** (go in the release notes)
- A service can act for a user (borrow their identity) while connecting. Then its own security ID may not match. Test what happens.
- A service can hand its work to another service.
- Malware with administrator rights can add a service of its own or remove our blocks. Whereabouts can't stop that today either.

## 7. Order of work

**Part 1**
1. Service list reader with tests.
2. Names in `ProcessNames` and `FlowView`.
3. App, search, `--status`, demo data.
4. Fix the design spec.

**Part 2** starts with a **gate**: a live test on GitHub's Windows machines that blocks one harmless svchost service (first choice: Windows Time, checked with a time sync), sees it fail, unblocks it, sees it work, and checks that name lookups still work. If the gate fails, stop and tell the user. Part 1 can still ship.

5. Gate test and the new filter type, with its own sublayer.
6. Never-block list, warning list and shared-process check, with tests for each group.
7. Schema 6 with upgrade tests from versions 1 to 5.
8. Rule messages, command line, Rules screen, Block menu, confirmations.
9. Re-check every 60 seconds and at start, with a test that a block is lifted when a never-block service joins the process.
10. Docs: CHANGELOG, PRIVACY.md if anything changes (nothing should), release notes.

## 8. Testing

- Every rule in §6 has a test that fails without it.
- Live blocking tests use a separate test scope, as today. They never touch real rules.
- Nothing is installed on the user's PC until part 1 and the gate test have passed.

## 9. Left to the builder

- Exact names of types and functions, refresh code, and how the note for a lifted block looks.
- The version number (proposal: 0.5.0).
- The harmless test service, if Windows Time doesn't work on GitHub's machines.
