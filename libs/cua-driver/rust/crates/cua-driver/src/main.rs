// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

#![recursion_limit = "256"]

//! cua-driver-rs — cross-platform background computer-use automation daemon.
//!
//! Runs a daemon-backed MCP JSON-RPC 2.0 proxy over stdio. The platform
//! backend lives in the `serve` daemon selected at compile time.
//!
//! Extra CLI flags (consumed here, not by MCP):
//!   --cursor-theme <installed-theme-id>   installed cursor theme
//!   --cursor-reduced-motion <auto|on|off> accessibility motion preference
//!   --no-overlay                          start with overlay disabled
//!   --glide-ms     <f64>                  glide duration override
//!   --dwell-ms     <f64>                  post-click dwell override
//!   --idle-hide-ms <f64>                  idle-hide timeout override
//!
//! Every OS runs the same `main` and command dispatch; `platform_main` holds
//! the per-OS hooks. On macOS, `serve` keeps AppKit work on the main thread
//! while its socket loop runs in the background. MCP and CLI client processes
//! never initialize the platform tool registry.

mod broken_pipe;
mod bundle;
mod cli;
mod env_vars;
mod platform_main;
mod private_worker;
mod proxy;
mod responsibility;
mod sdk_adapter;
mod serve;
mod stop;

use platform_main::{Platform, PlatformMainHooks};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

fn init_logging() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(log_filter(&std::env::var("CUA_LOG").unwrap_or_default()))
        .init();
}

fn log_filter(cua_log: &str) -> EnvFilter {
    EnvFilter::builder().parse_lossy(format!("warn,{cua_log}"))
}

#[cfg(test)]
mod log_filter_tests {
    use super::log_filter;

    #[test]
    fn cua_log_sets_the_level_and_warn_is_the_default() {
        assert_eq!(log_filter("").to_string(), "warn");
        assert_eq!(log_filter("info").to_string(), "info");
        assert_eq!(log_filter("debug").to_string(), "debug");
        assert_eq!(log_filter("cua_driver=loud").to_string(), "warn");
        let scoped = log_filter("cua_driver=info").to_string();
        assert!(
            scoped.contains("cua_driver=info") && scoped.contains("warn"),
            "{scoped}"
        );
    }
}

fn configure_startup_permission_mode(
    permission_mode: Option<&str>,
    dangerously_bypass_approvals: bool,
    capability_manifest: Option<&str>,
    approve_capability_manifest: bool,
    grants: &[String],
) -> anyhow::Result<()> {
    if let Some(mode) = permission_mode {
        std::env::set_var(cua_driver_core::authorization::PERMISSION_MODE_ENV, mode);
    } else if dangerously_bypass_approvals
        && std::env::var_os(cua_driver_core::authorization::PERMISSION_MODE_ENV).is_none()
    {
        // The alarming CLI flag is both the unrestricted-mode selector and
        // the user's explicit launch-time risk acknowledgement. Embedded and
        // environment-driven launchers retain the two-part mode + acceptance
        // contract because they do not pass through this CLI normalization.
        std::env::set_var(
            cua_driver_core::authorization::PERMISSION_MODE_ENV,
            "unrestricted",
        );
    }
    if dangerously_bypass_approvals {
        std::env::set_var(cua_driver_core::authorization::DANGEROUS_BYPASS_ENV, "1");
    }
    if let Some(path) = capability_manifest {
        std::env::set_var(
            cua_driver_core::session_manifest::CAPABILITY_MANIFEST_FILE_ENV,
            path,
        );
    }
    if approve_capability_manifest {
        std::env::set_var(
            cua_driver_core::session_manifest::CAPABILITY_MANIFEST_APPROVED_ENV,
            "1",
        );
    }
    let mode =
        cua_driver_core::authorization::configured_permission_mode().map_err(anyhow::Error::msg)?;
    if !grants.is_empty() && mode != cua_driver_core::authorization::PermissionMode::Standard {
        anyhow::bail!("--grant is valid only in standard permission mode");
    }
    cua_driver_core::authorization::configure_launch_grants(grants).map_err(anyhow::Error::msg)?;
    cua_driver_core::authorization::validate_startup_authorization()?;
    if cua_driver_core::authorization::configured_permission_mode()
        .is_ok_and(|mode| mode == cua_driver_core::authorization::PermissionMode::Unrestricted)
    {
        eprintln!(
            "DANGER: Cua Driver is running in unrestricted mode. Runtime approval prompts are disabled; prompt injection or unintended input may act with every capability allowed by the built-in, managed, and user policy ceilings. Use only in a disposable or fully trusted environment."
        );
    }
    Ok(())
}

fn run_cursor_theme_command(args: &[String]) -> ! {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("cua-driver: cannot locate cursor-theme compiler: {error}");
            std::process::exit(1);
        }
    };
    // On macOS, current_exe can retain the launch symlink. Find the compiler
    // beside the actual driver rather than beside its PATH entry.
    let executable = executable.canonicalize().unwrap_or(executable);
    let binary_name = if cfg!(target_os = "windows") {
        "cua-cursor-theme.exe"
    } else {
        "cua-cursor-theme"
    };
    let sidecar = executable
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(binary_name);
    let status = match std::process::Command::new(&sidecar).args(args).status() {
        Ok(status) => status,
        Err(error) => {
            eprintln!(
                "cua-driver: cursor-theme compiler is unavailable at {}: {error}",
                sidecar.display()
            );
            eprintln!("Reinstall Cua Driver so the matching authoring sidecar is present.");
            std::process::exit(1);
        }
    };
    std::process::exit(status.code().unwrap_or(1));
}

// ── Public SDK runtime host ──────────────────────────────────────────────

/// Construct the canonical SDK-owned runtime for the CLI or daemon host.
/// The private socket and MCP layers consume this object downstream.
fn build_driver(
    cursor: cursor_overlay::CursorConfig,
    host_owns_permission_ux: bool,
) -> Result<Arc<cua_driver_sdk::CuaDriver>, cua_driver_sdk::DriverError> {
    cua_driver_sdk::CuaDriver::try_create_service_for_host(cua_driver_sdk::DriverHostOptions {
        cursor,
        host_owns_permission_ux,
        host_bundle_id: std::env::var(cua_driver_core::HOST_BUNDLE_ID_ENV).ok(),
        claude_code_compatibility: false,
        prepare_desktop_environment: true,
        register_host_tools: None,
        authorization_host: None,
        activity_observer: None,
    })
}

#[cfg(test)]
fn build_driver_without_cursor() -> Arc<cua_driver_sdk::CuaDriver> {
    build_driver(
        cursor_overlay::CursorConfig {
            enabled: false,
            ..cursor_overlay::CursorConfig::default()
        },
        false,
    )
    .expect("test host requires an available desktop runtime")
}

/// Load the canonical SDK inventory without constructing an action runtime.
///
/// Finite metadata commands remain usable from non-interactive Windows
/// sessions, while `serve`, MCP, and direct SDK creation still fail closed
/// before accepting desktop actions.
fn inspect_tools_without_runtime() -> serde_json::Value {
    cua_driver_sdk::CuaDriver::inspect_host_tools(cua_driver_sdk::DriverHostOptions {
        cursor: cursor_overlay::CursorConfig {
            enabled: false,
            ..cursor_overlay::CursorConfig::default()
        },
        host_owns_permission_ux: false,
        host_bundle_id: None,
        claude_code_compatibility: false,
        prepare_desktop_environment: false,
        register_host_tools: None,
        authorization_host: None,
        activity_observer: None,
    })
}

/// A cua-driver host whose `get_screen_size` is a counting probe, so a test
/// can prove whether a route reached tool execution. The name is one the
/// typed envelope route admits.
#[cfg(test)]
async fn probe_sdk() -> (
    Arc<cua_driver_sdk::CuaDriver>,
    Arc<sdk_adapter::SdkAdapter>,
    &'static std::sync::atomic::AtomicUsize,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    struct Probe(cua_driver_core::tool::ToolDef);
    #[async_trait::async_trait]
    impl cua_driver_core::tool::Tool for Probe {
        fn def(&self) -> &cua_driver_core::tool::ToolDef {
            &self.0
        }
        async fn invoke(&self, _: serde_json::Value) -> cua_driver_core::protocol::ToolResult {
            CALLS.fetch_add(1, Ordering::SeqCst);
            cua_driver_core::protocol::ToolResult::text("probe ran")
        }
    }
    fn register(registry: &mut cua_driver_core::tool::ToolRegistry) {
        registry.register(Box::new(Probe(cua_driver_core::tool::ToolDef {
            name: "get_screen_size".into(),
            description: "test probe".into(),
            input_schema: serde_json::json!({"type": "object"}),
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
        })));
    }
    CALLS.store(0, Ordering::SeqCst);
    let driver =
        cua_driver_sdk::CuaDriver::try_create_service_for_host(cua_driver_sdk::DriverHostOptions {
            cursor: cursor_overlay::CursorConfig {
                enabled: false,
                ..cursor_overlay::CursorConfig::default()
            },
            host_owns_permission_ux: false,
            host_bundle_id: None,
            claude_code_compatibility: false,
            prepare_desktop_environment: false,
            register_host_tools: Some(register),
            authorization_host: None,
            activity_observer: None,
        })
        .expect("probe host runtime");
    let sdk = sdk_adapter::SdkAdapter::load(driver.clone())
        .await
        .expect("SDK adapter");
    (driver, sdk, &CALLS)
}

#[cfg(test)]
fn test_runtime_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn run_mcp_direct(text_only: bool) -> anyhow::Result<()> {
    // Validate immutable process policy before platform initialization. The
    // adapter repeats this check before reading stdin as defense in depth.
    cua_driver_core::authorization::validate_startup_authorization()?;
    cua_driver_core::policy::validate_configured_policy()?;
    let cursor = cursor_overlay::CursorConfig::from_args();
    // A plain stdio MCP process does not provide the required AppKit
    // main-thread host adapter. Explicit direct mode on macOS must therefore
    // expose facility_unavailable instead of initializing an overlay that can
    // report success without a usable UI owner. Private-worker and app-service
    // hosts keep the full facility.
    #[cfg(target_os = "macos")]
    let cursor = {
        let mut cursor = cursor;
        cursor.enabled = false;
        cursor
    };
    let driver = build_driver(cursor, true)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(proxy::run_direct(driver, text_only))
}

fn mcp_uses_direct_runtime(socket: Option<&str>, direct: bool) -> anyhow::Result<bool> {
    mcp_uses_direct_runtime_for(
        cua_driver_core::embedded_mode(),
        socket,
        cfg!(target_os = "macos"),
        direct,
    )
}

fn mcp_uses_direct_runtime_for(
    embedded: bool,
    socket: Option<&str>,
    macos: bool,
    direct: bool,
) -> anyhow::Result<bool> {
    if direct && socket.is_some() {
        anyhow::bail!("--direct and --socket are mutually exclusive");
    }
    if direct {
        return Ok(true);
    }
    if embedded && socket.is_none() {
        anyhow::bail!("embedded hosts must provide their private service endpoint with --socket");
    }
    if macos {
        // Preserve LaunchServices/TCC attribution for normal macOS clients.
        Ok(false)
    } else {
        Ok(socket.is_none())
    }
}

#[cfg(test)]
mod mcp_runtime_selection_tests {
    use super::mcp_uses_direct_runtime_for;

    #[test]
    fn embedded_host_without_private_endpoint_fails_closed() {
        let error = mcp_uses_direct_runtime_for(true, None, false, false).unwrap_err();
        assert!(error.to_string().contains("--socket"));
        let error = mcp_uses_direct_runtime_for(true, None, true, false).unwrap_err();
        assert!(error.to_string().contains("--socket"));
    }

    #[test]
    fn normal_linux_and_windows_stdio_own_the_runtime() {
        assert!(mcp_uses_direct_runtime_for(false, None, false, false).unwrap());
        assert!(!mcp_uses_direct_runtime_for(false, Some("service"), false, false).unwrap());
    }

    #[test]
    fn normal_macos_stdio_preserves_the_service_boundary() {
        assert!(!mcp_uses_direct_runtime_for(false, None, true, false).unwrap());
        assert!(!mcp_uses_direct_runtime_for(false, Some("service"), true, false).unwrap());
    }

    #[test]
    fn explicit_direct_owns_the_runtime_on_macos_and_in_embedded_hosts() {
        assert!(mcp_uses_direct_runtime_for(false, None, true, true).unwrap());
        assert!(mcp_uses_direct_runtime_for(true, None, true, true).unwrap());
        assert!(mcp_uses_direct_runtime_for(true, None, false, true).unwrap());
        let error =
            mcp_uses_direct_runtime_for(false, Some("service"), true, true).unwrap_err();
        assert!(error.to_string().contains("mutually exclusive"));
    }
}

// ── Entry point ───────────────────────────────────────────────────────────

fn main() -> std::process::ExitCode {
    cua_driver_core::build_info::init(env!("CUA_DRIVER_GIT_SHA"));
    // Helper launches of this executable do no other Driver work.
    if let Some(code) = Platform::early_exit() {
        return exit_code(code);
    }
    init_logging();
    let code = dispatch();
    exit_code(code)
}

fn exit_code(code: i32) -> std::process::ExitCode {
    std::process::ExitCode::from(code as u8)
}

fn dispatch() -> i32 {
    if let Some(generation) = private_worker::requested_generation() {
        return run_private_worker(generation);
    }
    broken_pipe::install_for_finite_command_from_argv();

    // Finite commands run on the main thread and never reach
    // `run_long_lived`, so `list-tools` / `describe` / `call` exit cleanly
    // without starting the overlay or NSApplication. They create their own
    // tokio runtimes, so none of this runs inside one.
    let command = cli::parse_command();
    match command {
        cli::Command::ListTools => {
            let tools = inspect_tools_without_runtime();
            cli::run_list_tools(&tools);
        }
        cli::Command::Describe(name) => {
            let tools = inspect_tools_without_runtime();
            cli::run_describe(&tools, &name);
        }
        cli::Command::Call {
            tool,
            json_args,
            screenshot_out_file,
            text,
            socket,
        } => {
            cli::run_call(&tool, json_args, screenshot_out_file, text, socket);
        }
        cli::Command::Serve {
            socket,
            pid_file,
            permission_mode,
            dangerously_bypass_approvals,
            capability_manifest,
            approve_capability_manifest,
            no_permissions_gate,
            no_automation_prompts,
            grants,
        } => {
            // Claim the socket before building the desktop runtime, so from
            // here on `stop` and `status` see this launch as starting. A
            // disclaimed relaunch inherits the claim.
            let socket_lock = serve::claim_socket_for_launch(
                &socket.clone().unwrap_or_else(serve::default_socket_path),
            );
            if let Err(error) = configure_startup_permission_mode(
                permission_mode.as_deref(),
                dangerously_bypass_approvals,
                capability_manifest.as_deref(),
                approve_capability_manifest,
                &grants,
            ) {
                eprintln!("cua-driver: authorization startup error: {error}");
                return Platform::STARTUP_AUTHORIZATION_EXIT;
            }
            responsibility::reexec_disclaimed_if_needed(socket_lock.as_ref());
            responsibility::warn_if_unbundled();
            let gate = Platform::serve_preflight(no_permissions_gate, no_automation_prompts);

            // The daemon performs clicks and AX presses, so it owns the
            // agent-cursor overlay; the MCP proxy never renders.
            let cursor_cfg = cursor_overlay::CursorConfig::from_args();
            let driver = match build_driver(cursor_cfg.clone(), cua_driver_core::embedded_mode()) {
                Ok(driver) => driver,
                Err(error) => {
                    eprintln!("cua-driver: cannot create desktop runtime: {error}");
                    return 1;
                }
            };
            gate.hold(&driver);
            let serve_driver = driver.clone();
            let sp = socket.unwrap_or_else(serve::default_socket_path);
            let pid_file = serve::PidFile::from_arg(pid_file);
            // Serve binds its socket first, so the daemon is reachable within
            // about a second while the macOS permissions gate works toward
            // the grant on the main thread (#1761).
            return Platform::run_long_lived(
                move || {
                    serve::run_serve_cmd(serve_driver, &sp, pid_file, socket_lock);
                    0
                },
                move || {
                    gate.settle(driver);
                    cursor_cfg.enabled
                },
            );
        }
        cli::Command::Stop {
            socket,
            expected_pid,
        } => {
            let sp = socket.unwrap_or_else(serve::default_socket_path);
            match expected_pid {
                Some(pid) => stop::run_pid_bound_stop_cmd(&sp, pid),
                None => serve::run_stop_cmd(&sp),
            }
        }
        cli::Command::Revoke {
            socket,
            session,
            all,
        } => {
            let sp = socket.unwrap_or_else(serve::default_socket_path);
            serve::run_revoke_cmd(&sp, session.as_deref(), all);
        }
        cli::Command::Status { socket, pid_file } => {
            let sp = socket.unwrap_or_else(serve::default_socket_path);
            serve::run_status_cmd(&sp, pid_file.as_deref());
        }
        cli::Command::Sessions { json, socket } => {
            let sp = socket.unwrap_or_else(serve::default_socket_path);
            serve::run_sessions_list_cmd(&sp, json);
        }
        cli::Command::Permissions { subcommand, json } => {
            cli::run_permissions_cmd(&subcommand, json);
        }
        cli::Command::CursorTheme { args } => {
            run_cursor_theme_command(&args);
        }
        cli::Command::Mcp {
            socket,
            direct,
            grants,
            text_only,
        } => {
            if let Err(e) = run_mcp(socket, direct, &grants, text_only) {
                eprintln!("cua-driver-rs: {e}");
                return 1;
            }
        }
    }
    0
}

fn run_private_worker(generation: String) -> i32 {
    let (initialized_tx, initialized_rx) = std::sync::mpsc::sync_channel(1);
    // This directly supervised child has no reusable endpoint, so protocol
    // completion owns the worker process lifetime. The macOS overlay starts
    // only once the worker's runtime is up.
    Platform::run_long_lived(
        move || match private_worker::run(generation, Some(initialized_tx)) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("cua-driver private worker: {error}");
                1
            }
        },
        move || initialized_rx.recv().unwrap_or(false),
    )
}

fn run_mcp(
    socket: Option<String>,
    direct: bool,
    grants: &[String],
    text_only: bool,
) -> anyhow::Result<()> {
    if mcp_uses_direct_runtime(socket.as_deref(), direct)? {
        configure_startup_permission_mode(None, false, None, false, grants)?;
        run_mcp_direct(text_only)
    } else {
        cli::run_mcp_via_daemon_proxy(socket, grants, text_only)
    }
}
