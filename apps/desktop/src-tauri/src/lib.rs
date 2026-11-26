//! HOUND desktop shell. This crate only adapts IPC to the core crates
//! (ADR-0001); it contains no engine logic.
#![forbid(unsafe_code)]

mod ai_commands;
mod commands;
mod enforcement_commands;
mod findings_commands;
mod hunt_commands;
mod policy_commands;
mod surface_commands;

use std::path::PathBuf;
use std::sync::Mutex;

use hound_store::Store;
use tauri::Manager;

/// Development phase implemented by this build (shown in Settings → About).
pub const PHASE: u32 = 10;

pub struct AppState {
    /// `Err` holds a user-readable reason when the database could not be opened;
    /// the UI then shows a blocking error screen instead of failing silently.
    pub store: Result<Store, String>,
    pub probe: Mutex<hound_sysinfo::Probe>,
    /// The single enforcement gateway for this process (kill switch, rate buckets).
    pub gateway: hound_gateway::Gateway,
    /// Cancellation flags of running discovery sessions, by project.
    pub discovery:
        Mutex<std::collections::HashMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>>,
    /// Cancellation trees of running hunts, by project.
    pub hunts:
        Mutex<std::collections::HashMap<String, std::sync::Arc<hound_orchestrator::CancelTree>>>,
    pub data_dir: PathBuf,
}

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(format!(
        "warn,hound_desktop_lib={level},hound_store={level}"
    ))
    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            let store = Store::open(&data_dir.join("hound.db")).map_err(|e| e.to_string());
            let level = store
                .as_ref()
                .ok()
                .and_then(|s| s.app_settings().ok())
                .map(|s| s.log_level);
            init_logging(level.map_or("info", |l| l.as_str()));
            match &store {
                Ok(s) => {
                    tracing::info!(dir = %data_dir.display(), "database ready");
                    // A session can't still be running at startup: mark leftovers as failed.
                    // Tasks left running by a crash never completed: make them eligible again.
                    if let Ok(n) = s.reset_interrupted_tasks() {
                        if n > 0 {
                            tracing::warn!(tasks = n, "reset interrupted hunt tasks");
                        }
                    }
                    if let Ok(n) = s.fail_orphaned_sessions() {
                        if n > 0 {
                            tracing::warn!(
                                sessions = n,
                                "marked interrupted discovery sessions as failed"
                            );
                        }
                    }
                }
                Err(e) => tracing::error!(error = %e, "database unavailable"),
            }
            app.manage(AppState {
                store,
                probe: Mutex::new(hound_sysinfo::Probe::new()),
                gateway: hound_gateway::Gateway::new(),
                discovery: Mutex::default(),
                hunts: Mutex::default(),
                data_dir,
            });
            // Create the window only now (it has `"create": false` in the
            // config): the database is open and the state is registered before
            // the interface can call into the core, however slowly WebView2
            // starts on a fresh machine.
            for config in app.config().app.windows.iter().filter(|w| !w.create) {
                tauri::WebviewWindowBuilder::from_config(app.handle(), config)?.build()?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::dashboard_summary,
            commands::activity_recent,
            commands::project_list,
            commands::project_get,
            commands::project_create,
            commands::project_update,
            commands::project_set_status,
            commands::settings_get,
            commands::settings_update,
            commands::system_snapshot,
            policy_commands::policy_sources,
            policy_commands::policy_source_add,
            policy_commands::policy_source_refresh,
            policy_commands::policy_snapshot_text,
            policy_commands::policy_rules,
            policy_commands::policy_rule_review,
            policy_commands::policy_rule_add,
            policy_commands::policy_conflicts,
            policy_commands::policy_conflict_acknowledge,
            policy_commands::policy_compile,
            policy_commands::policy_versions,
            policy_commands::policy_scope_check,
            ai_commands::ai_settings_get,
            ai_commands::ai_settings_save,
            ai_commands::ai_key_set,
            ai_commands::ai_key_clear,
            ai_commands::ai_provider_test,
            ai_commands::ai_model_test,
            ai_commands::ai_model_advice,
            ai_commands::ai_usage,
            ai_commands::ai_policy_extract,
            enforcement_commands::grants_list,
            enforcement_commands::grant_create,
            enforcement_commands::grant_activate,
            enforcement_commands::grant_revoke,
            enforcement_commands::project_limits_get,
            enforcement_commands::project_limits_set,
            enforcement_commands::gateway_simulate,
            enforcement_commands::audit_recent,
            enforcement_commands::audit_verify,
            enforcement_commands::kill_switch_get,
            enforcement_commands::kill_switch_set,
            surface_commands::discovery_start,
            surface_commands::discovery_cancel,
            surface_commands::discovery_running,
            surface_commands::discovery_sessions,
            surface_commands::surface_graph,
            surface_commands::surface_node,
            hunt_commands::hunt_plan,
            hunt_commands::tasks_list,
            hunt_commands::hunt_start,
            hunt_commands::hunt_cancel,
            hunt_commands::hunt_cancel_task,
            hunt_commands::hunt_running,
            hunt_commands::observations_list,
            hunt_commands::task_observations,
            hunt_commands::tasks_rerun_analysis,
            hunt_commands::hunt_hypotheses,
            findings_commands::findings_sync,
            findings_commands::findings_draft_ai,
            findings_commands::findings_list,
            findings_commands::finding_detail,
            findings_commands::finding_action,
            findings_commands::report_preview,
            findings_commands::report_export,
            findings_commands::reports_open_folder,
        ])
        .run(tauri::generate_context!())
        .expect("error while running HOUND");
}
