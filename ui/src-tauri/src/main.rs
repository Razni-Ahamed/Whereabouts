//! Whereabouts desktop app: shows what the Whereabouts service sees.
//!
//! It reads data only from the service's local pipe (checked to really be
//! the Whereabouts service before anything is sent) and makes no network
//! requests of its own. The web view can call exactly these commands (see
//! `build.rs`): `live`, `history` and `rules` read data; `export_history`
//! and `delete_history` take no arguments from the web view and ask the
//! user through native Windows dialogs (where to save; whether to delete);
//! `add_rule` shows what will be blocked in a native Windows dialog and
//! blocks only if the user agrees; `remove_rule` and `set_blocking_paused`
//! lift blocks (the safe direction). `profile` reads what was learned about
//! a program; `reset_profile` asks in a native Windows dialog before the
//! service forgets it; `set_goes_anywhere` only changes what counts as
//! unusual for one program.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod background;
mod settings;

use std::fs::File;
use std::io::{BufWriter, Seek, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use settings::{AppState, SettingsFile};
use tauri::webview::PageLoadEvent;
use tauri::{Manager, RunEvent, WindowEvent};
use whereabouts_win_startup::BACKGROUND_ARG;

use serde::Serialize;
use tauri_plugin_dialog::{
    DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};
use whereabouts_client::{Client, Problem, ProblemKind, unexpected};
use whereabouts_core::text::display_safe;
use whereabouts_ipc::{
    AppTotals, DELETE_ALL_CONFIRMATION, EXPORT_PAGE_ROWS, FlowView, GoesAnywhereChoice, MAX_HOURS,
    MAX_ROWS, PIPE_NAME, ProfileView, Request, Response, RuleSpec, RuleView, ServiceName, Status,
};

/// The service's status and current flows.
#[derive(Debug, Serialize)]
struct Live {
    version: String,
    status: Status,
    flows: Vec<FlowView>,
    /// Process IDs that are Whereabouts (this app, its WebView2 helpers and
    /// the service), so the Privacy screen counts all of their connections.
    own_pids: Vec<u32>,
}

/// One connection to the service, reused between requests and opened again
/// after it is lost (for example when the service restarts).
#[derive(Debug, Default)]
struct Connection(Mutex<Option<Client>>);

impl Connection {
    /// Runs `ask` with a connected client: the open one if it still works,
    /// otherwise a newly connected one.
    ///
    /// Only a lost connection is asked again: an error *answer* (the
    /// service refused, or timed out) is returned as it is, since repeating
    /// Delete everything or a new rule would do it twice.
    fn with<T>(
        &self,
        mut ask: impl FnMut(&mut Client) -> Result<T, Problem>,
    ) -> Result<T, Problem> {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(client) = slot.as_mut() {
            match ask(client) {
                Err(problem) if problem.kind == ProblemKind::Lost => *slot = None,
                answered => return answered,
            }
        }
        let mut client = Client::connect(PIPE_NAME)?;
        let value = ask(&mut client)?;
        *slot = Some(client);
        Ok(value)
    }
}

/// Runs blocking pipe work off the UI thread.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| Problem::other(format!("Internal error: {e}")))?
}

#[tauri::command]
async fn live(limit: u32, connection: tauri::State<'_, Arc<Connection>>) -> Result<Live, Problem> {
    let connection = Arc::clone(&connection);
    let limit = limit.min(MAX_ROWS);
    blocking(move || {
        connection.with(|client| {
            let mut status = match client.ask(&Request::Status {})? {
                Response::Status(status) => status,
                other => return Err(unexpected(&other)),
            };
            // The service (SYSTEM) may be allowed what ordinary programs are
            // not; check again from this app's ordinary account.
            status.kernel_events_protected =
                whereabouts_client::kernel_events_protected(status.kernel_events_protected);
            let flows = match client.ask(&Request::LiveFlows { limit })? {
                Response::LiveFlows { flows } => flows,
                other => return Err(unexpected(&other)),
            };
            Ok(Live {
                version: client.version().to_owned(),
                status,
                flows,
                own_pids: whereabouts_client::own_process_ids(),
            })
        })
    })
    .await
}

#[tauri::command]
async fn history(
    hours: u32,
    limit: u32,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Vec<AppTotals>, Problem> {
    let connection = Arc::clone(&connection);
    let (hours, limit) = (hours.min(MAX_HOURS), limit.min(MAX_ROWS));
    blocking(move || {
        connection.with(
            |client| match client.ask(&Request::History { hours, limit })? {
                Response::History { apps } => Ok(apps),
                other => Err(unexpected(&other)),
            },
        )
    })
    .await
}

/// Where an export was saved.
#[derive(Debug, Serialize)]
struct Exported {
    path: String,
    rows: u64,
}

/// Asks where to save, then writes all saved flows there as CSV, page by
/// page. `None` if the user cancelled.
#[tauri::command]
async fn export_history(
    app: tauri::AppHandle,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Option<Exported>, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        let Some(choice) = app
            .dialog()
            .file()
            .set_title("Export Whereabouts history")
            .set_file_name("whereabouts-history.csv")
            .add_filter("CSV file", &["csv"])
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let path = choice
            .into_path()
            .map_err(|e| Problem::other(format!("Cannot save there ({e}).")))?;
        let file = File::create(&path)
            .map_err(|e| Problem::other(format!("Could not create {} ({e}).", path.display())))?;
        let mut out = BufWriter::new(file);
        let io = |e: std::io::Error| Problem::other(format!("Could not write the export ({e})."));
        let rows = connection.with(|client| {
            // Start again from the top if a lost connection is retried.
            out.rewind().map_err(io)?;
            out.get_ref().set_len(0).map_err(io)?;
            let mut after = 0;
            let mut rows = 0;
            loop {
                let request = Request::ExportPage {
                    after,
                    limit: EXPORT_PAGE_ROWS,
                };
                match client.ask(&request)? {
                    Response::ExportPage {
                        header,
                        csv,
                        rows: page_rows,
                        last,
                    } => {
                        if let Some(header) = header {
                            writeln!(out, "{header}").map_err(io)?;
                        }
                        out.write_all(csv.as_bytes()).map_err(io)?;
                        rows += page_rows;
                        match last {
                            Some(last) => after = last,
                            None => return Ok(rows),
                        }
                    }
                    other => return Err(unexpected(&other)),
                }
            }
        })?;
        out.flush().map_err(io)?;
        Ok(Some(Exported {
            path: path.display().to_string(),
            rows,
        }))
    })
    .await
}

/// Asks the user, in a native Windows dialog, whether to delete all saved
/// data, and if they agree asks the service to do it. `false` if the user
/// said no.
#[tauri::command]
async fn delete_history(
    app: tauri::AppHandle,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<bool, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        // Cancel is the default: Enter must never delete everything.
        let confirmed = whereabouts_win_dialog::confirm(
            main_window(&app),
            "Delete everything Whereabouts saved?",
            "All saved connection history, hourly totals and behaviour profiles (what each app \
             normally uses) will be deleted and overwritten. This cannot be undone.\n\nWhereabouts \
             keeps recording new connections afterwards.",
            "Delete everything",
        );
        if !confirmed {
            return Ok(false);
        }
        connection.with(|client| {
            let request = Request::DeleteAll {
                confirm: String::from(DELETE_ALL_CONFIRMATION),
            };
            match client.ask(&request)? {
                Response::Deleted {} => Ok(true),
                other => Err(unexpected(&other)),
            }
        })
    })
    .await
}

/// The main window's handle, to own native dialogs.
fn main_window(app: &tauri::AppHandle) -> Option<isize> {
    let window = app.get_webview_window("main")?;
    window.hwnd().ok().map(|hwnd| hwnd.0 as isize)
}

/// The blocking rules and whether blocking is paused.
#[derive(Debug, Serialize)]
struct Rules {
    rules: Vec<RuleView>,
    paused: bool,
}

/// Asks the service and expects the rule list back.
fn ask_rules(client: &mut Client, request: &Request) -> Result<Rules, Problem> {
    match client.ask(request)? {
        Response::Rules { rules, paused } => Ok(Rules { rules, paused }),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn rules(connection: tauri::State<'_, Arc<Connection>>) -> Result<Rules, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || connection.with(|client| ask_rules(client, &Request::ListRules {}))).await
}

/// A program's file name, for people.
fn program_name(path: &str) -> String {
    display_safe(
        &Path::new(path)
            .file_name()
            .map_or_else(|| path.to_owned(), |n| n.to_string_lossy().into_owned()),
    )
}

/// What the confirmation dialog says for `rule`: its title and text.
fn describe(rule: &RuleSpec) -> (String, String) {
    const DOMAIN_NOTE: &str = "Whereabouts blocks the addresses Windows' DNS service confirms \
                               for it, so a connection that is already starting may still get \
                               through once. A program that looks names up on its own (for \
                               example with DNS over HTTPS) or uses fixed addresses can get \
                               around a domain block; to stop a program completely, block the \
                               program.";
    const EVERY_APP_NOTE: &str = "This applies to every app on this computer. Whereabouts never \
                                  blocks addresses that other, unblocked sites also use, nor what \
                                  Windows needs to stay online.";
    const WEB_PAGES_NOTE: &str = "If the app shows web pages inside its window (some apps use \
                                  Microsoft Edge WebView2 for this, often for ads), those are \
                                  blocked from the next time the app starts. Its own local pages \
                                  keep working.";
    let undo = "You can unblock it at any time on the Rules screen.";
    match rule {
        RuleSpec::App { path } => (
            format!("Block {}?", program_name(path)),
            format!(
                "Every connection {} makes or accepts will be blocked, until you unblock \
                 it.\n\n{}\n\n{WEB_PAGES_NOTE}\n\n{undo}",
                program_name(path),
                display_safe(path)
            ),
        ),
        RuleSpec::Domain {
            name,
            app: Some(app),
        } => (
            format!("Block {} for {}?", display_safe(name), program_name(app)),
            format!(
                "Whereabouts will block {} from reaching {} and its subdomains.\n\n{}\n\n\
                 {DOMAIN_NOTE}\n\n{undo}",
                program_name(app),
                display_safe(name),
                display_safe(app)
            ),
        ),
        RuleSpec::Domain { name, app: None } => (
            format!("Block {} for every app?", display_safe(name)),
            format!(
                "Whereabouts will block every app from reaching {} and its subdomains.\n\n\
                 {EVERY_APP_NOTE}\n\n{DOMAIN_NOTE}\n\n{undo}",
                display_safe(name)
            ),
        ),
        RuleSpec::Address { ip, app: Some(app) } => (
            format!("Block {ip} for {}?", program_name(app)),
            format!(
                "{} will not be able to connect to {ip}.\n\n{}\n\nOther sites can share this \
                 address, so this may block more than one site for this app.\n\n{undo}",
                program_name(app),
                display_safe(app)
            ),
        ),
        // Asked about with what the service says (see `describe_service`).
        RuleSpec::Service { name } => describe_service(name, &[], &[]),
        RuleSpec::Address { ip, app: None } => (
            format!("Block {ip} for every app?"),
            format!(
                "No app will be able to connect to {ip}.\n\nOther sites can share this address, \
                 so this may block more than one site for every app.\n\n{undo}"
            ),
        ),
    }
}

/// What the confirmation dialog says for a Windows service: its title and
/// text.
fn describe_service(
    title: &str,
    services: &[ServiceName],
    warnings: &[String],
) -> (String, String) {
    let list: Vec<String> = services
        .iter()
        .map(|s| format!("• {} ({})", display_safe(&s.name), display_safe(&s.key)))
        .collect();
    let mut parts = vec![format!(
        "These Windows services will not be able to connect:\n{}",
        list.join("\n")
    )];
    parts.extend(warnings.iter().map(|w| display_safe(w)));
    parts.push(String::from(
        "When a service connects on behalf of a program or person, the block may not stop it.",
    ));
    parts.push(String::from(
        "You can unblock it at any time on the Rules screen.",
    ));
    (
        format!("Block {}?", display_safe(title)),
        parts.join("\n\n"),
    )
}

/// A rule the service saved (or already had).
#[derive(Debug, Serialize)]
struct Added {
    id: i64,
    /// It was already there: nothing new was blocked, and undoing must not
    /// remove it.
    already: bool,
}

/// Shows exactly what will be blocked in a native Windows dialog and, if
/// the user agrees, asks the service to block it. `None` if the user said
/// no.
#[tauri::command]
async fn add_rule(
    rule: RuleSpec,
    app: tauri::AppHandle,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Option<Added>, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        let (title, message) = match &rule {
            RuleSpec::Service { name } => {
                let ask = Request::ServicePlan { name: name.clone() };
                let plan = connection.with(|client| match client.ask(&ask)? {
                    Response::ServicePlan {
                        title,
                        services,
                        warnings,
                        refused,
                    } => Ok(match refused {
                        Some(refused) => Err(refused),
                        None => Ok(describe_service(&title, &services, &warnings)),
                    }),
                    other => Err(unexpected(&other)),
                })?;
                plan.map_err(|refused| {
                    Problem::other(format!("Not blocked: {}", display_safe(&refused)))
                })?
            }
            rule => describe(rule),
        };
        let confirmed = app
            .dialog()
            .message(message)
            .title(title)
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                String::from("Block"),
                String::from("Cancel"),
            ))
            .blocking_show();
        if !confirmed {
            return Ok(None);
        }
        let request = Request::AddRule { rule };
        connection.with(|client| match client.ask(&request)? {
            Response::RuleAdded { id, already } => Ok(Some(Added { id, already })),
            other => Err(unexpected(&other)),
        })
    })
    .await
}

/// Deletes a rule and lifts its block.
#[tauri::command]
async fn remove_rule(
    id: i64,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Rules, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || connection.with(|client| ask_rules(client, &Request::RemoveRule { id }))).await
}

/// Pauses (lifts every block, keeps the rules) or resumes blocking.
#[tauri::command]
async fn set_blocking_paused(
    paused: bool,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Rules, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        connection.with(|client| ask_rules(client, &Request::SetBlockingPaused { paused }))
    })
    .await
}

/// One program's behaviour profile (`None` if it has none yet).
#[tauri::command]
async fn profile(
    path: String,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Option<ProfileView>, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        connection.with(
            |client| match client.ask(&Request::Profile { path: path.clone() })? {
                Response::Profile { profile } => Ok(profile),
                other => Err(unexpected(&other)),
            },
        )
    })
    .await
}

/// Asks the user, in a native Windows dialog, whether to forget what was
/// learned about a program, and if they agree asks the service to. `false`
/// if the user said no.
#[tauri::command]
async fn reset_profile(
    path: String,
    app: tauri::AppHandle,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<bool, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        // The name comes from the path, not from the web view's own words.
        let name = program_name(&path);
        // Cancel is the default: Enter must not throw away what was learned.
        let confirmed = whereabouts_win_dialog::confirm(
            main_window(&app),
            "Reset what Whereabouts learned?",
            &format!(
                "{name} will start a new 7-day learning period. Until then you'll get no behaviour \
                 warnings for it, and behaviour warnings you marked as fine for it can come \
                 back.\n\nProgram file: {}",
                display_safe(&path)
            ),
            "Reset",
        );
        if !confirmed {
            return Ok(false);
        }
        connection.with(|client| {
            match client.ask(&Request::ResetProfile { path: path.clone() })? {
                Response::ProfileReset {} => Ok(true),
                other => Err(unexpected(&other)),
            }
        })
    })
    .await
}

/// Says whether a program is expected to connect anywhere (a web browser).
/// Only widens or narrows what counts as unusual for that one program, so
/// it needs no dialog; the service insists on a trusted client.
#[tauri::command]
async fn set_goes_anywhere(
    path: String,
    value: GoesAnywhereChoice,
    app: tauri::AppHandle,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Option<ProfileView>, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        // Widening what counts as normal silences warnings, so it is
        // confirmed natively. Whether Auto widens is asked of the service,
        // not taken from the web view.
        let widens = match value {
            GoesAnywhereChoice::On => true,
            GoesAnywhereChoice::Off => false,
            GoesAnywhereChoice::Auto => connection.with(|client| {
                match client.ask(&Request::Profile { path: path.clone() })? {
                    Response::Profile { profile } => {
                        Ok(profile.is_some_and(|p| p.recognised_browser))
                    }
                    other => Err(unexpected(&other)),
                }
            })?,
        };
        if widens {
            // Cancel is the default: Enter must not silence warnings.
            let confirmed = whereabouts_win_dialog::confirm(
                main_window(&app),
                &format!("Treat every site as normal for {}?", program_name(&path)),
                &format!(
                    "Whereabouts will stop warning about new sites, companies and countries for \
                     this program:\n\n{}",
                    display_safe(&path)
                ),
                "Treat as normal",
            );
            if !confirmed {
                return Ok(None);
            }
        }
        connection.with(|client| {
            let request = Request::SetGoesAnywhere {
                path: path.clone(),
                value,
            };
            match client.ask(&request)? {
                Response::Profile { profile } => Ok(profile),
                other => Err(unexpected(&other)),
            }
        })
    })
    .await
}

/// Saved alerts of the last `hours`, newest first.
#[tauri::command]
async fn alerts(
    hours: u32,
    limit: u32,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Vec<whereabouts_ipc::AlertView>, Problem> {
    let connection = Arc::clone(&connection);
    let (hours, limit) = (hours.min(MAX_HOURS), limit.min(MAX_ROWS));
    blocking(move || {
        connection.with(
            |client| match client.ask(&Request::Alerts { hours, limit })? {
                Response::Alerts { alerts } => Ok(alerts),
                other => Err(unexpected(&other)),
            },
        )
    })
    .await
}

/// Marks an alert as seen and fine; with `allow`, alerts like it stop.
/// Stopping alerts about a risky network, or after a high behaviour alert, is
/// confirmed in a native Windows dialog first, so the web view cannot silence them on its own. `false` if
/// the user said no.
#[tauri::command]
async fn dismiss_alert(
    id: i64,
    allow: bool,
    app: tauri::AppHandle,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<bool, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        if allow {
            // Asked by ID: the alert list is trimmed to fit a message, so an
            // alert on screen may be missing from it.
            let alert = connection.with(|client| match client.ask(&Request::Alert { id })? {
                Response::Alert { alert } => Ok(alert),
                other => Err(unexpected(&other)),
            })?;
            let Some(alert) = alert else {
                return Err(Problem::other("That alert no longer exists."));
            };
            if alert.severity >= whereabouts_ipc::Severity::High {
                let program = alert
                    .path
                    .as_deref()
                    .or(alert.app.as_deref())
                    .map_or_else(|| String::from("this app"), display_safe);
                // Cancel is the default: Enter must not silence a warning.
                let confirmed = if alert.kind == whereabouts_ipc::AlertKind::Behaviour {
                    whereabouts_win_dialog::confirm(
                        main_window(&app),
                        "Treat this as normal?",
                        &format!(
                            "Whereabouts will stop warning you about these destinations for \
                             this program:\n\n{program}\n\nOnly do this if you trust it."
                        ),
                        "Treat as normal",
                    )
                } else {
                    let target = alert
                        .detail
                        .as_deref()
                        .or(alert.target.as_deref())
                        .map_or_else(|| String::from("this network"), display_safe);
                    whereabouts_win_dialog::confirm(
                        main_window(&app),
                        "Stop these warnings?",
                        &format!(
                            "Whereabouts will no longer warn you when this program connects to \
                             this network:\n\n{program}\n{target}\n\nOnly do this if you trust both."
                        ),
                        "Stop these warnings",
                    )
                };
                if !confirmed {
                    return Ok(false);
                }
            }
        }
        connection.with(
            |client| match client.ask(&Request::DismissAlert { id, allow })? {
                Response::AlertDismissed {} => Ok(true),
                other => Err(unexpected(&other)),
            },
        )
    })
    .await
}

/// Turns list updates on or off (nothing is downloaded until the user
/// chose). Only lowers or raises what is downloaded; no dialog needed.
#[tauri::command]
async fn set_list_updates(
    data: bool,
    drop: bool,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<whereabouts_ipc::ListsView, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        connection.with(
            |client| match client.ask(&Request::SetListUpdates { data, drop })? {
                Response::Lists(lists) => Ok(lists),
                other => Err(unexpected(&other)),
            },
        )
    })
    .await
}

/// Checks for list updates now.
#[tauri::command]
async fn check_lists_now(
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<whereabouts_ipc::ListsView, Problem> {
    let connection = Arc::clone(&connection);
    blocking(move || {
        connection.with(|client| match client.ask(&Request::CheckListsNow {})? {
            Response::Lists(lists) => Ok(lists),
            other => Err(unexpected(&other)),
        })
    })
    .await
}

/// Turns saving connection history on or off. Turning it off first asks,
/// in a native dialog, whether to keep or delete what is saved (or to
/// cancel). The new choice, or `None` if the user cancelled.
#[tauri::command]
async fn set_save_history(
    save: bool,
    app: tauri::AppHandle,
    connection: tauri::State<'_, Arc<Connection>>,
) -> Result<Option<bool>, Problem> {
    const KEEP: &str = "Keep it";
    const DELETE: &str = "Delete it";
    let connection = Arc::clone(&connection);
    blocking(move || {
        let mut delete_saved = false;
        if !save {
            let answer = app
                .dialog()
                .message(
                    "Whereabouts will still show live connections, raise alerts and block what \
                     you choose. But finished connections will no longer be saved, so the \
                     History view and Export get nothing new. Learning what is normal for each \
                     app works either way, and behaviour profiles are kept. Reset them on the \
                     Apps screen, or use Delete everything.\n\nWhat should happen to the \
                     history saved so far? If you keep it, it is deleted as it ages: each \
                     connection after 30 days, hourly totals after 180 days.",
                )
                .title("Stop saving connection history?")
                .kind(MessageDialogKind::Warning)
                .buttons(MessageDialogButtons::YesNoCancelCustom(
                    String::from(KEEP),
                    String::from(DELETE),
                    String::from("Cancel"),
                ))
                .blocking_show_with_result();
            match answer {
                MessageDialogResult::Yes => {}
                MessageDialogResult::No => delete_saved = true,
                MessageDialogResult::Custom(label) if label == KEEP => {}
                MessageDialogResult::Custom(label) if label == DELETE => delete_saved = true,
                _ => return Ok(None),
            }
        }
        connection.with(|client| {
            match client.ask(&Request::SetSaveHistory { save, delete_saved })? {
                Response::SaveHistory { save } => Ok(Some(save)),
                other => Err(unexpected(&other)),
            }
        })
    })
    .await
}

/// The app's settings, as the window shows them.
#[derive(Debug, Serialize)]
struct SettingsView {
    /// Whether Windows starts the app in the tray at sign-in.
    start_at_sign_in: bool,
    /// Whether starting at sign-in can be changed (only for the installed
    /// app, not a developer build).
    can_start_at_sign_in: bool,
    notifications: bool,
    show_names: bool,
    first_run_done: bool,
}

/// The installed app's program file, if this is it.
fn installed_exe() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = whereabouts_client::install_dir().ok()?;
    let installed = dir.join(whereabouts_client::APP_PROGRAM);
    whereabouts_win_capture::identity::same_file(&exe, &installed).then_some(installed)
}

fn settings_view(state: &AppState) -> SettingsView {
    let settings = state
        .settings
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let exe = installed_exe();
    SettingsView {
        start_at_sign_in: exe
            .as_deref()
            .is_some_and(|exe| whereabouts_win_startup::is_enabled(exe).unwrap_or(false)),
        can_start_at_sign_in: exe.is_some(),
        notifications: settings.notifications,
        show_names: settings.show_names,
        first_run_done: settings.first_run_done,
    }
}

#[tauri::command]
fn get_settings(state: tauri::State<'_, AppState>) -> SettingsView {
    settings_view(&state)
}

/// Saves the user's choices (and marks the first-run question answered).
#[tauri::command]
fn set_settings(
    start_at_sign_in: bool,
    notifications: bool,
    show_names: bool,
    state: tauri::State<'_, AppState>,
) -> Result<SettingsView, Problem> {
    match (installed_exe(), start_at_sign_in) {
        (Some(exe), true) => whereabouts_win_startup::enable(&exe),
        (_, false) => whereabouts_win_startup::disable(),
        (None, true) => {
            return Err(Problem::other(
                "Starting at sign-in works for the installed app only.",
            ));
        }
    }
    .map_err(|e| Problem::other(format!("Could not change starting at sign-in ({e}).")))?;
    let saved = {
        let mut settings = state
            .settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        settings.notifications = notifications;
        settings.show_names = show_names;
        settings.first_run_done = true;
        settings.clone()
    };
    state
        .file
        .save(&saved)
        .map_err(|e| Problem::other(format!("Could not save the settings ({e}).")))?;
    Ok(settings_view(&state))
}

/// Whether closing the window should leave the app running in the tray.
fn keeps_running(app: &tauri::AppHandle) -> bool {
    let state = app.state::<AppState>();
    state.background
        || installed_exe()
            .is_some_and(|exe| whereabouts_win_startup::is_enabled(&exe).unwrap_or(false))
}

/// Whether the main window is minimised, as last told to its page.
static MINIMIZED: AtomicBool = AtomicBool::new(false);

/// The script that tells the page whether its window is minimised: it leaves
/// the state where a page still loading will read it, and tells a running page.
fn minimized_script(minimized: bool) -> String {
    format!(
        "window.__whereaboutsMinimized = {minimized};          window.dispatchEvent(new CustomEvent('whereabouts:minimized', {{ detail: {minimized} }}))"
    )
}

/// Tells the page when its window is minimised or restored, so it can pause
/// its animated background: WebView2 keeps drawing while minimised. A script
/// call from here rather than an event, so the page needs no extra permission.
fn on_window_event(window: &tauri::Window, event: &WindowEvent) {
    match event {
        WindowEvent::Resized(_) => {
            let minimized = window.is_minimized().unwrap_or(false);
            if MINIMIZED.swap(minimized, Ordering::Relaxed) != minimized
                && let Some(webview) = window.app_handle().get_webview_window(window.label())
            {
                let _ = webview.eval(minimized_script(minimized));
            }
        }
        WindowEvent::Destroyed => MINIMIZED.store(false, Ordering::Relaxed),
        _ => {}
    }
}

/// A page that (re)loads while the window is minimised has missed the last
/// change: tell it the current state.
fn on_page_load(webview: &tauri::Webview, payload: &tauri::webview::PageLoadPayload<'_>) {
    if payload.event() == PageLoadEvent::Finished {
        let minimized = webview.window().is_minimized().unwrap_or(false);
        MINIMIZED.store(minimized, Ordering::Relaxed);
        let _ = webview.eval(minimized_script(minimized));
    }
}

fn main() {
    tauri::Builder::default()
        // First, so a second start only brings the running app forward.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !args.iter().any(|arg| arg == BACKGROUND_ARG) {
                background::show_main(app);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(Arc::new(Connection::default()))
        .on_window_event(on_window_event)
        .on_page_load(on_page_load)
        .setup(|app| {
            let background_start = std::env::args().any(|arg| arg == BACKGROUND_ARG);
            let file = SettingsFile::in_dir(&app.path().app_config_dir()?);
            let settings = file.load();
            app.manage(AppState {
                file,
                settings: Mutex::new(settings),
                background: background_start,
            });
            background::create_tray(app.handle())?;
            if !background_start {
                background::show_main(app.handle());
            }
            background::start_checker(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            live,
            history,
            export_history,
            delete_history,
            rules,
            add_rule,
            remove_rule,
            set_blocking_paused,
            get_settings,
            set_settings,
            alerts,
            dismiss_alert,
            set_list_updates,
            check_lists_now,
            set_save_history,
            profile,
            reset_profile,
            set_goes_anywhere
        ])
        .build(tauri::generate_context!())
        .expect("failed to start the Whereabouts app")
        .run(|app, event| {
            // The last window closed: stay in the tray if the user chose to
            // run in the background; otherwise quit.
            if let RunEvent::ExitRequested {
                code: None, api, ..
            } = event
                && keeps_running(app)
            {
                api.prevent_exit();
                let state = app.state::<AppState>();
                let first_time = {
                    let mut settings = state
                        .settings
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let first = !settings.tray_hint_shown;
                    settings.tray_hint_shown = true;
                    first.then(|| settings.clone())
                };
                if let Some(settings) = first_time {
                    let _ = state.file.save(&settings);
                    background::notify(
                        app,
                        "Whereabouts is still in the tray",
                        "It keeps an eye on your connections. Open it from the tray icon, or \
                         close it from the icon's menu.",
                    );
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_confirmations_list_every_service_and_warning() {
        let service = |key: &str, name: &str| ServiceName {
            key: key.to_owned(),
            name: name.to_owned(),
        };
        let (title, text) = describe_service(
            "Windows Update and its helpers",
            &[
                service("wuauserv", "Windows Update"),
                service("bits", "B\u{1b}ITS"),
            ],
            &[
                String::from("First warning."),
                String::from("Second warning."),
            ],
        );
        assert_eq!(title, "Block Windows Update and its helpers?");
        for part in [
            "Windows Update (wuauserv)",
            "B?ITS (bits)",
            "First warning.",
            "Second warning.",
            "Rules screen",
            "on behalf of",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.to_lowercase().contains("all updates"));
    }

    #[test]
    fn confirmations_say_exactly_what_is_blocked() {
        let app = String::from(r"C:\Apps\Chat\chat.exe");
        let (title, text) = describe(&RuleSpec::App { path: app.clone() });
        assert_eq!(title, "Block chat.exe?");
        assert!(text.contains(&app));
        assert!(text.contains("makes or accepts"), "both directions");
        assert!(text.contains("next time the app starts"), "WebView2 pages");

        let (title, text) = describe(&RuleSpec::Domain {
            name: String::from("ads.example.com"),
            app: None,
        });
        assert_eq!(title, "Block ads.example.com for every app?");
        assert!(text.contains("every app on this computer"));
        // Honest about what a domain block cannot stop.
        assert!(text.contains("DNS over HTTPS"), "{text}");

        // Rules for one app always show that app's full path, so two
        // programs with the same name cannot be confused.
        let (title, text) = describe(&RuleSpec::Address {
            ip: "203.0.113.5".parse().unwrap(),
            app: Some(app.clone()),
        });
        assert_eq!(title, "Block 203.0.113.5 for chat.exe?");
        assert!(text.contains(&app));
        let (_, text) = describe(&RuleSpec::Domain {
            name: String::from("ads.example.com"),
            app: Some(app.clone()),
        });
        assert!(text.contains(&app));
    }

    #[test]
    fn confirmations_cannot_be_spoofed_with_control_characters() {
        let (title, _) = describe(&RuleSpec::Domain {
            name: String::from("evil.example\u{202e}moc.knab"),
            app: None,
        });
        assert!(!title.contains('\u{202e}'), "{title:?}");
    }
}
