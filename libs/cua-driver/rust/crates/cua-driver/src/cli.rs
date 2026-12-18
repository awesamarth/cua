// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! CLI subcommand parsing and execution.
//!
//! Subcommand dispatch (mirrors the Swift cua-driver CLI):
//!
//!   cua-driver                              → mcp server (default)
//!   cua-driver mcp                          → mcp server (explicit)
//!   cua-driver list-tools                   → print all tool names + descriptions
//!   cua-driver describe <tool>              → print tool schema
//!   cua-driver call <tool> [json-args]      → invoke tool, print result
//!   cua-driver <tool> [json-args]           → shorthand for call (snake_case names)
//!   cua-driver perception parse ...         → parse a local PNG without action authority
//!
//! Cursor-overlay flags (--cursor-theme, --no-overlay, etc.) are consumed by
//! `CursorConfig::from_args()` and are ignored here.

use std::process;

/// Which CLI command was requested.
pub enum Command {
    Mcp {
        /// Select an explicit daemon socket/pipe path. Without one, Windows
        /// and Linux own a direct runtime while macOS uses the default app
        /// daemon to preserve TCC attribution.
        socket: Option<String>,
        /// Own the runtime in this MCP process. On macOS this is an explicit
        /// TCC-attribution choice; it is mutually exclusive with `--socket`.
        direct: bool,
        /// Repeatable trusted launch grants for residual standard-mode
        /// boundaries, for example `--grant existing-profile`.
        grants: Vec<String>,
        /// Never return image content to this MCP client (`--text-only`).
        text_only: bool,
    },
    ListTools,
    Describe(String),
    Call {
        tool: String,
        json_args: Option<serde_json::Value>,
        screenshot_out_file: Option<String>,
        /// Print the result's text content blocks (`--text`) instead of its
        /// structured JSON. For tools whose real output is text, e.g. `get_guide`.
        text: bool,
        /// Override the required daemon socket/pipe path (matches `--socket`
        /// semantics for `serve` / `status` / `stop`). Defaults to
        /// `serve::default_socket_path()` when None.
        socket: Option<String>,
    },
    Serve {
        socket: Option<String>,
        pid_file: Option<String>,
        /// Immutable agent-authorization mode selected at trusted daemon
        /// startup. This is distinct from the macOS OS-permissions gate.
        permission_mode: Option<String>,
        /// Deliberate unrestricted-mode selector and risk acknowledgement.
        dangerously_bypass_approvals: bool,
        /// Immutable narrow-only capability manifest selected by the trusted
        /// launcher. Required in bounded mode and optional in other profiles.
        capability_manifest: Option<String>,
        /// Deliberate launch-time confirmation that the manifest was reviewed.
        approve_capability_manifest: bool,
        /// True when `--no-permissions-gate` is on argv.  The env-var
        /// `CUA_DRIVER_RS_PERMISSIONS_GATE=0` short-circuits the gate too
        /// (checked inside the gate itself), so the flag is only one of
        /// two opt-out signals.
        no_permissions_gate: bool,
        no_automation_prompts: bool,
        /// Repeatable trusted launch grants.
        grants: Vec<String>,
    },
    Stop {
        socket: Option<String>,
        expected_pid: Option<u32>,
    },
    Revoke {
        socket: Option<String>,
        session: Option<String>,
        all: bool,
    },
    Status {
        socket: Option<String>,
        pid_file: Option<String>,
    },
    /// `cua-driver sessions list [--json]` — content-free operator view of
    /// the live sessions owned by the selected daemon runtime.
    Sessions {
        json: bool,
        socket: Option<String>,
    },
    /// `cua-driver permissions status|grant [--json]` — report TCC status
    /// (with source attribution + a live capture probe) or raise the
    /// correctly-attributed grant by launching CuaDriver via LaunchServices.
    Permissions {
        subcommand: String,
        json: bool,
    },
    /// Trusted local cursor-theme authoring and installation workflow. The
    /// actual parser/compiler is a separate short-lived executable so Lottie,
    /// ZIP, and JSON are not linked into the privileged daemon.
    CursorTheme {
        args: Vec<String>,
    },
}

/// Flags whose next token is a value (not a subcommand).
/// We skip both the flag and its value when scanning for the subcommand.
const VALUE_FLAGS: &[&str] = &[
    "--cursor-theme",
    "--cursor-reduced-motion",
    "--glide-ms",
    "--dwell-ms",
    "--idle-hide-ms",
    "--screenshot-out-file",
    "--client",
    "--socket",
    "--permission-mode",
    "--grant",
    "--capability-manifest",
    "--pid-file",
    "--expected-pid",
    "--type",
    "--host-bundle-id",
    "--pid",
    "--strategy",
    "--window-id",
    "--session",
    "--profile-mode",
    "--profile-name",
    "--archive",
    "--image",
    "--capture",
    // Removed picture-in-picture preview: `--experimental-pip` and
    // `--experimental-pip-geometry WxH` are still accepted and ignored for
    // one release so existing launch configs keep working. The geometry
    // flag takes a value, so it must stay listed here.
    "--experimental-pip-geometry",
    // `cursor motion` options.
    "--style",
    "--timing",
    "--effects",
    // `permissions vnc` options.
    "--server",
    "--label",
];

/// Authorization selectors are trusted-daemon startup inputs. Direct MCP
/// accepts their environment-variable equivalents, while a daemon-backed MCP
/// client inherits the already-fixed profile through `--socket`. Silently
/// consuming these flags on `mcp` would leave the default profile active while
/// telling the operator nothing.
const SERVE_ONLY_AUTHORIZATION_FLAGS: &[&str] = &[
    "--permission-mode",
    "--capability-manifest",
    "--approve-capability-manifest",
    "--dangerously-bypass-approvals",
    "--no-permissions-gate",
    "--no-automation-prompts",
];

/// Options that were removed, each with what to do instead. Passing one fails
/// with that message rather than being ignored or reported as unknown.
const REMOVED_OPTIONS: &[(&str, &str)] = &[
    (
        "--session-policy",
        "use `cua-driver serve --capability-manifest <path>` instead",
    ),
    (
        "--approve-session-policy",
        "use `cua-driver serve --approve-capability-manifest` instead",
    ),
    (
        "--claude-code-computer-use-compat",
        "it had no effect on the tool surface. Remove it and register the server as plain `cua-driver mcp` (see \"Claude Code registration\" in the Cua Driver README, or run `cua-driver mcp-config --client claude`)",
    ),
];

fn removed_option_error(args: &[String]) -> Option<String> {
    REMOVED_OPTIONS.iter().find_map(|(flag, instead)| {
        args.iter()
            .any(|arg| {
                arg == flag
                    || arg
                        .strip_prefix(flag)
                        .is_some_and(|remainder| remainder.starts_with('='))
            })
            .then(|| format!("cua-driver: {flag} was removed; {instead}."))
    })
}

fn serve_only_authorization_flag(args: &[String]) -> Option<&'static str> {
    SERVE_ONLY_AUTHORIZATION_FLAGS.iter().copied().find(|flag| {
        args.iter().any(|arg| {
            arg == flag
                || arg
                    .strip_prefix(flag)
                    .is_some_and(|remainder| remainder.starts_with('='))
        })
    })
}

fn positional_args(args: &[String]) -> Vec<&str> {
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if VALUE_FLAGS.contains(&arg) {
            index += 2;
        } else if arg.starts_with('-') {
            index += 1;
        } else {
            positionals.push(arg);
            index += 1;
        }
    }
    positionals
}

/// True when argv runs a long-lived transport rather than a finite command:
/// `mcp`, `serve`, or a bare invocation (which runs MCP). `--help` and
/// `--version` always print and exit, so they are finite.
pub fn is_long_lived_transport_command(args: &[String]) -> bool {
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h" | "--version" | "-V"))
    {
        return false;
    }
    matches!(
        positional_args(args).first().copied(),
        None | Some("mcp" | "serve")
    )
}

/// Parse the first non-flag positional argument from argv to determine which
/// subcommand to run.  Cursor-overlay flags are consumed by `CursorConfig`
/// independently; we only care about the first non-`--` arg here.
pub fn parse_command() -> Command {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if let Some(error) = removed_option_error(&args) {
        eprintln!("{error}");
        process::exit(64);
    }

    // Handle --version / -V before any other parsing so they are never
    // silently stripped as "bare flags" and swallowed by MCP mode.
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cua-driver {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("cua-driver {}", env!("CARGO_PKG_VERSION"));
        println!("Usage: cua-driver [SUBCOMMAND] [OPTIONS]");
        println!("Subcommands: mcp, serve, stop, status, sessions, revoke, list-tools, describe, call, permissions, cursor-theme");
        println!();
        println!("  serve [--socket <path>] [--grant existing-profile] [--no-overlay] [--cursor-theme <id>]");
        println!("  stop [--socket <path>]");
        println!("  permissions status|grant [--json]");
        println!("  call <tool> [json-args] [--text] [--screenshot-out-file <path>]");
        println!("  mcp [--socket <path>] [--direct] [--text-only] [--grant <grant>]");
        std::process::exit(0);
    }

    // Collect named flag values we care about.
    let screenshot_out_file = flag_value(&args, "--screenshot-out-file");
    let text_output = args.iter().any(|a| a == "--text");
    let socket = flag_value(&args, "--socket");
    let approval_session = flag_value(&args, "--session");
    let grants = flag_values(&args, "--grant");

    // `--embedded` / `--host-bundle-id` export to the environment rather
    // than threading through `Command`: all consumers read
    // `cua_driver_core::embedded_mode()` and children inherit the mode.
    if args.iter().any(|a| a == "--embedded") {
        std::env::set_var(cua_driver_core::EMBEDDED_ENV, "1");
    }
    if let Some(id) = flag_value(&args, "--host-bundle-id") {
        std::env::set_var(cua_driver_core::HOST_BUNDLE_ID_ENV, id);
    }
    // Internal host/daemon lifetime contract. The daemon reads from a
    // dedicated inherited stdin pipe and shuts down on EOF. The core helper
    // additionally requires embedded mode, so this can never reinterpret an
    // ordinary MCP proxy's JSON-RPC stdin.
    if args.iter().any(|a| a == "--parent-liveness-stdio") {
        std::env::set_var(cua_driver_core::PARENT_LIVENESS_STDIN_ENV, "1");
    }

    // Strip cursor-overlay flags (and their values) to expose the subcommand.
    let mut positionals: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if VALUE_FLAGS.contains(&a) {
            i += 2; // skip flag + value
        } else if a.starts_with('-') {
            i += 1; // skip bare flag
        } else {
            positionals.push(a);
            i += 1;
        }
    }

    let expected_stop_pid = parse_expected_stop_pid(&args, positionals.first().copied());

    if matches!(positionals.first().copied(), None | Some("mcp")) {
        if let Some(flag) = serve_only_authorization_flag(&args) {
            eprintln!("cua-driver mcp does not accept {flag}; authorization flags belong to `cua-driver serve`.");
            if flag == "--no-automation-prompts" {
                eprintln!("Start `cua-driver serve --no-automation-prompts` before connecting MCP; an auto-started daemon does not enable this protection.");
            }
            eprintln!("For direct MCP authorization, use CUA_DRIVER_PERMISSION_MODE and the related CUA_DRIVER_* environment variables.");
            eprintln!("Otherwise start a configured daemon and connect with `cua-driver mcp --socket <path>`." );
            process::exit(64);
        }
    }

    let mut pos = positionals.into_iter();
    match pos.next() {
        None => {
            // Bare `cua-driver` defaults to MCP, which reads JSON-RPC from
            // stdin forever. From a terminal that looks like a hang. If
            // stdin is a TTY (i.e. interactive shell, no client piping
            // stdio), surface a hint and exit. Piped / redirected stdin —
            // the normal MCP client case — falls through to MCP mode.
            // Explicit `cua-driver mcp` bypasses the check entirely.
            use std::io::IsTerminal as _;
            if std::io::stdin().is_terminal() {
                eprintln!("cua-driver: bare invocation defaults to the MCP server, which reads");
                eprintln!("JSON-RPC from stdin. From a terminal that looks like a hang.");
                eprintln!();
                eprintln!("You probably meant one of:");
                eprintln!("  cua-driver list-tools                           # available tools");
                eprintln!("  cua-driver status                               # check the daemon");
                eprintln!("  cua-driver --help                               # everything else");
                eprintln!();
                eprintln!("To run the MCP server explicitly (and pipe JSON-RPC by hand):");
                eprintln!("  cua-driver mcp");
                std::process::exit(0);
            }
            Command::Mcp {
                socket: socket.clone(),
                direct: args.iter().any(|a| a == "--direct"),
                grants: grants.clone(),
                text_only: args.iter().any(|a| a == "--text-only"),
            }
        }
        Some("mcp") => Command::Mcp {
            socket: socket.clone(),
            direct: args.iter().any(|a| a == "--direct"),
            grants: grants.clone(),
            text_only: args.iter().any(|a| a == "--text-only"),
        },
        Some("list-tools") => Command::ListTools,
        Some("serve") => Command::Serve {
            socket,
            pid_file: flag_value(&args, "--pid-file"),
            permission_mode: flag_value(&args, "--permission-mode"),
            dangerously_bypass_approvals: args
                .iter()
                .any(|a| a == "--dangerously-bypass-approvals"),
            capability_manifest: flag_value(&args, "--capability-manifest"),
            approve_capability_manifest: args.iter().any(|a| a == "--approve-capability-manifest"),
            // Bare flag — present anywhere on argv counts as "skip the gate".
            no_permissions_gate: args.iter().any(|a| a == "--no-permissions-gate"),
            no_automation_prompts: args.iter().any(|a| a == "--no-automation-prompts"),
            grants,
        },
        Some("stop") => Command::Stop {
            socket,
            expected_pid: expected_stop_pid,
        },
        Some("revoke") => {
            let all = args.iter().any(|a| a == "--all");
            if all == approval_session.is_some() {
                eprintln!("revoke requires exactly one of --session <id> or --all");
                process::exit(64);
            }
            Command::Revoke {
                socket,
                session: approval_session,
                all,
            }
        }
        Some("status") => Command::Status {
            socket,
            pid_file: flag_value(&args, "--pid-file"),
        },
        Some("sessions") => {
            let subcommand = pos.next().unwrap_or("list");
            if subcommand != "list" {
                eprintln!("Unknown sessions subcommand '{subcommand}'. Valid: list");
                process::exit(64);
            }
            Command::Sessions {
                json: args.iter().any(|arg| arg == "--json"),
                socket,
            }
        }
        Some("permissions") => {
            let subcommand = pos.next().unwrap_or("status").to_string();
            let json = args.iter().any(|a| a == "--json");
            Command::Permissions { subcommand, json }
        }
        Some("describe") => {
            let name = pos.next().unwrap_or("").to_string();
            Command::Describe(name)
        }
        Some("call") => {
            let tool = pos.next().unwrap_or("").to_string();
            // Differentiate "no positional arg" (fall back to stdin) from
            // "positional arg given but didn't parse as JSON" (surface the
            // error instead of silently falling back to stdin and letting
            // the tool's required-field validator emit a misleading
            // "missing field X" later). See #1637.
            //
            // The common cause of an unparseable positional arg is
            // PowerShell 5.1's native-command-arg quote-stripping on
            // multi-field JSON — `'{"a":1,"b":2}'` arrives as `{a:1,b:2}`
            // which serde_json rejects. The error message points users at
            // the stdin-pipe workaround.
            let json_args = match pos.next() {
                Some(s) => match serde_json::from_str(s) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!(
                            "error: positional JSON arg to 'cua-driver call' did not parse: {e}"
                        );
                        eprintln!("       received: {s}");
                        eprintln!();
                        eprintln!("hint: PowerShell 5.1 strips quotes around JSON field names in");
                        eprintln!("      multi-field args. Pipe the JSON via stdin instead:");
                        eprintln!(
                            "        '{{\"pid\":1234,\"window_id\":5678}}' | cua-driver call {}",
                            tool
                        );
                        eprintln!();
                        eprintln!("      Or use PowerShell 7+ (pwsh) which preserves the quotes.");
                        process::exit(2);
                    }
                },
                None => read_stdin_json(),
            };
            Command::Call {
                tool,
                json_args,
                screenshot_out_file,
                text: text_output,
                socket: socket.clone(),
            }
        }
        Some("cursor-theme") => {
            let index = args
                .iter()
                .position(|value| value == "cursor-theme")
                .expect("cursor-theme positional is present");
            Command::CursorTheme {
                args: args[index + 1..].to_vec(),
            }
        }
        Some(first) => {
            // Implicit call: unrecognised first positional → treat as tool name.
            // Same parse-error handling as the explicit `call` branch above. See #1637.
            let tool = first.to_string();
            let json_args = match pos.next() {
                Some(s) => match serde_json::from_str(s) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!(
                            "error: positional JSON arg to 'cua-driver {tool}' did not parse: {e}"
                        );
                        eprintln!("       received: {s}");
                        eprintln!();
                        eprintln!("hint: PowerShell 5.1 strips quotes around JSON field names in");
                        eprintln!("      multi-field args. Pipe the JSON via stdin instead:");
                        eprintln!(
                            "        '{{\"pid\":1234,\"window_id\":5678}}' | cua-driver {}",
                            tool
                        );
                        eprintln!();
                        eprintln!("      Or use PowerShell 7+ (pwsh) which preserves the quotes.");
                        process::exit(2);
                    }
                },
                None => read_stdin_json(),
            };
            Command::Call {
                tool,
                json_args,
                screenshot_out_file,
                text: text_output,
                socket: socket.clone(),
            }
        }
    }
}

fn parse_expected_stop_pid(args: &[String], command: Option<&str>) -> Option<u32> {
    let raw = flag_value(args, "--expected-pid")?;
    if command != Some("stop") {
        eprintln!("--expected-pid is valid only with `cua-driver stop`");
        process::exit(64);
    }
    match raw.parse::<u32>() {
        Ok(pid) if pid != 0 => Some(pid),
        _ => {
            eprintln!("--expected-pid requires a positive integer PID");
            process::exit(64);
        }
    }
}

/// Return the value of `--flag value` from argv, or `None`.
fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
        // Also handle --flag=value form.
        if let Some(rest) = a.strip_prefix(flag) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Return every value of a repeatable `--flag value` or `--flag=value`.
fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if argument == flag {
            if let Some(value) = args.get(index + 1) {
                values.push(value.clone());
            }
            index += 2;
            continue;
        }
        if let Some(value) = argument
            .strip_prefix(flag)
            .and_then(|rest| rest.strip_prefix('='))
        {
            values.push(value.to_owned());
        }
        index += 1;
    }
    values
}

/// Print all tools in the registry, one per line: `name: first sentence`.
pub fn run_list_tools(tools_list: &serde_json::Value) {
    // Sort alphabetically by name to match Swift's
    // `ListToolsCommand.run()` `tools.sorted(by: { $0.name < $1.name })`.
    let mut entries = tools_list
        .get("tools")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    entries.sort_by_key(|tool| tool.get("name").and_then(serde_json::Value::as_str));
    for tool in entries {
        let Some(name) = tool.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let description = tool
            .get("description")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let summary = first_sentence(description);
        if summary.is_empty() {
            println!("{name}");
        } else {
            println!("{name}: {summary}");
        }
    }
}

/// Print a tool's full description and JSON input schema.
/// Exits 64 (EX_USAGE) if the tool is unknown.
pub fn run_describe(tools_list: &serde_json::Value, name: &str) {
    let tools = tools_list
        .get("tools")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    match tools
        .iter()
        .find(|tool| tool.get("name").and_then(serde_json::Value::as_str) == Some(name))
    {
        None => {
            eprintln!("Unknown tool: {name}");
            eprintln!("Available tools:");
            // Sort alphabetically to match Swift's `printUnknownTool`
            // (`registry.allTools.map(\.name).sorted()`).
            let mut names = tools
                .iter()
                .filter_map(|tool| tool.get("name").and_then(serde_json::Value::as_str))
                .collect::<Vec<_>>();
            names.sort();
            for n in names {
                eprintln!("  {n}");
            }
            process::exit(64);
        }
        Some(tool) => {
            let description = tool
                .get("description")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            println!("name: {name}");
            if !description.is_empty() {
                print!("\ndescription:\n{description}");
                if !description.ends_with('\n') {
                    println!();
                }
            }
            print!("\ninput_schema:\n");
            let input_schema = tool
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({"type": "object"}));
            let pretty = serde_json::to_string_pretty(&input_schema)
                .unwrap_or_else(|_| input_schema.to_string());
            println!("{pretty}");
        }
    }
}

/// Launch the release or local app through LaunchServices so the daemon uses
/// the matching TCC identity and namespace.
/// the daemon under `LaunchServices` (so it inherits the bundle's
/// TCC attribution), then poll the socket for up to `timeout_secs`
/// seconds. Returns Err with a diagnostic message if `open` failed
/// or the daemon never came up.
///
/// Mirror of Swift `MCPCommand.launchDaemonViaOpen` +
/// `waitForDaemon`. Split into one Rust function because we don't
/// need the post-launch probe separation Swift has.
#[derive(Debug)]
pub struct LaunchDaemonError {
    message: String,
}

impl std::fmt::Display for LaunchDaemonError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for LaunchDaemonError {}

pub fn launch_daemon_and_wait(
    socket_path: &str,
    timeout_secs: u64,
    grants: &[String],
) -> Result<(), LaunchDaemonError> {
    launch_daemon_with_grants_and_wait(socket_path, timeout_secs, grants, true)
}

fn wait_for_daemon_listening(socket_path: &str, timeout_secs: u64) -> bool {
    use std::time::{Duration, Instant};

    // 100ms tick matches Swift's `usleep(100_000)`.
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if crate::serve::is_daemon_listening(socket_path) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[cfg(target_os = "macos")]
fn launch_daemon_with_grants_and_wait(
    socket_path: &str,
    timeout_secs: u64,
    grants: &[String],
    allow_managed_restart: bool,
) -> Result<(), LaunchDaemonError> {
    use std::process::{Command as Cmd, Stdio};

    // Starting the installed LaunchAgent keeps its `serve` flags; opening the
    // bundle would start a second daemon in the default mode.
    if allow_managed_restart
        && socket_path == crate::serve::default_socket_path()
        && restart_managed_daemon_if_present(grants)?
    {
        if wait_for_daemon_listening(socket_path, timeout_secs) {
            return Ok(());
        }
        return Err(LaunchDaemonError {
            message: format!(
                "started the {} LaunchAgent, but the daemon did not appear on {socket_path} \
             within {timeout_secs}s",
                launch_agent_label()
            ),
        });
    }

    // Forward `--socket <path>` to the relaunched daemon when the caller
    // passed a non-default socket via `cua-driver mcp --socket /path`.
    // Without this the daemon would listen on `default_socket_path()`,
    // and the proxy would block forever waiting for a daemon on the
    // user-supplied path that never comes up. Only added when the path
    // actually differs from the default, so the common case keeps the
    // shorter `open` argv (and matches Swift's invocation byte-for-byte).
    let app_name = crate::bundle::app_name();
    let cli_name = crate::bundle::cli_name();
    let app_path = crate::bundle::app_bundle_path();
    let pass_socket = socket_path != crate::serve::default_socket_path();
    // Launch the resolved bundle by path rather than `-a <name>`: when more
    // than one copy is registered (for example `/Applications` and
    // `~/Applications`), LaunchServices may otherwise pick a different copy
    // than the one this CLI belongs to, with different TCC grants.
    let open_args = daemon_launch_arguments(&app_path, socket_path, grants);
    // `daemon_launch_arguments` keeps forwarding the legacy compatibility flag
    // so existing launch configurations behave the same across proxy and
    // in-process paths. It currently has no tool-surface effect.
    let status = Cmd::new("/usr/bin/open")
        // `-n` forces a new instance: CuaDriver.app might already be
        // running from a previous MCP session, and without `-n`, `open
        // -a` would re-use it and drop our `--args serve`, leaving no
        // daemon up. `-g` keeps the new instance backgrounded —
        // LSUIElement=true in Info.plist already does this but the
        // flag makes it explicit and matches Swift's invocation.
        .args(&open_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let status = status.map_err(|error| LaunchDaemonError {
        message: format!("failed to exec `/usr/bin/open`: {error}"),
    })?;

    if !status.success() {
        return Err(LaunchDaemonError {
            message: format!(
                "launching `{app_path}` exited {:?}{}. Check that {app_name} is installed \
             at that path, then run `{cli_name} permissions grant`.",
                status.code(),
                if pass_socket {
                    format!(" (socket {socket_path})")
                } else {
                    String::new()
                },
            ),
        });
    }

    // Poll the UDS until the daemon answers a probe or we time out.
    if wait_for_daemon_listening(socket_path, timeout_secs) {
        return Ok(());
    }

    Err(LaunchDaemonError {
        message: format!(
            "daemon did not appear on {socket_path} within {timeout_secs}s. If this \
         is the first launch, grant Accessibility + Screen Recording to \
         {app_name}.app in System Settings and retry."
        ),
    })
}

/// Labels from the operate guide and `install-local.sh --autostart`.
#[cfg(target_os = "macos")]
fn launch_agent_label() -> &'static str {
    if crate::bundle::is_local_installation() {
        "com.trycua.cua-driver-local"
    } else {
        "com.trycua.cua-driver"
    }
}

/// `Ok(false)` only when no agent is installed. An agent that is installed but
/// not loaded is refused rather than loaded, so `launchctl unload` keeps the
/// daemon off.
#[cfg(target_os = "macos")]
fn restart_managed_daemon_if_present(grants: &[String]) -> Result<bool, LaunchDaemonError> {
    use std::process::{Command as Cmd, Stdio};
    let launchctl = |args: &[&str]| {
        Cmd::new("/bin/launchctl")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    };
    let label = launch_agent_label();
    let uid = rustix::process::getuid().as_raw();
    let service = format!("gui/{uid}/{label}");
    if launchctl(&["print", &service]) {
        // The agent's daemon takes its own `serve` arguments, so a grant
        // passed here would be silently dropped.
        if !grants.is_empty() {
            return Err(LaunchDaemonError {
                message: format!(
                    "the {label} LaunchAgent starts the daemon with its own `serve` arguments, \
                     so `--grant {}` cannot apply; add it to the agent's ProgramArguments instead",
                    grants.join(" --grant ")
                ),
            });
        }
        // Without `-k`, a daemon that is still starting is left alone.
        if launchctl(&["kickstart", &service]) {
            return Ok(true);
        }
        // Opening the app instead would start a second daemon beside the agent.
        return Err(LaunchDaemonError {
            message: format!(
                "`launchctl kickstart {service}` failed; run `launchctl print {service}` \
                 to see why the {label} LaunchAgent cannot start"
            ),
        });
    }
    let plist = std::env::var_os("HOME").map(|home| {
        std::path::PathBuf::from(home)
            .join("Library/LaunchAgents")
            .join(format!("{label}.plist"))
    });
    match plist {
        Some(plist) if plist.is_file() => Err(LaunchDaemonError {
            message: format!(
                "the {label} LaunchAgent is installed but not loaded; run \
                 `launchctl load \"$HOME/Library/LaunchAgents/{label}.plist\"` to start the daemon"
            ),
        }),
        _ => Ok(false),
    }
}

#[cfg(target_os = "macos")]
fn daemon_launch_arguments(
    app: &str,
    socket_path: &str,
    grants: &[String],
) -> Vec<String> {
    let mut args = vec![
        "-n".to_owned(),
        "-g".to_owned(),
        app.to_owned(),
        "--args".to_owned(),
        "serve".to_owned(),
    ];
    if socket_path != crate::serve::default_socket_path() {
        args.extend(["--socket".to_owned(), socket_path.to_owned()]);
    }
    for grant in grants {
        args.extend(["--grant".to_owned(), grant.clone()]);
    }
    args
}

/// Run the MCP proxy path: ensure a daemon is up (spawning via `open` if
/// needed), then `crate::proxy::run_proxy` against its socket.
pub fn run_mcp_via_daemon_proxy(
    socket: Option<String>,
    grants: &[String],
    text_only: bool,
) -> anyhow::Result<()> {
    let socket_path = socket.unwrap_or_else(crate::serve::default_socket_path);

    ensure_mcp_daemon(&socket_path, grants)?;
    run_mcp_runtime(crate::proxy::run_proxy(socket_path, text_only, grants))
}

/// Use the same endpoint, grant and embedded-host rules on startup and recovery.
pub(crate) fn ensure_mcp_daemon(socket_path: &str, grants: &[String]) -> anyhow::Result<()> {
    let already_running = crate::serve::is_daemon_listening(socket_path);
    if already_running && !grants.is_empty() {
        anyhow::bail!(
            "--grant configures a newly launched runtime and cannot modify the daemon already listening on {socket_path}; restart it with the same --grant option"
        );
    }
    if !already_running {
        // Never replace an embedded host's TCC identity by launching the
        // standalone CuaDriver.app daemon.
        if cua_driver_core::embedded_mode() {
            anyhow::bail!(
                "no Cua Driver daemon listening on {socket_path}. Start one with \
                 `cua-driver serve --socket {socket_path}` and retry. Embedded hosts \
                 must spawn `cua-driver serve --embedded` before starting the MCP proxy."
            );
        }
        let app_name = crate::bundle::app_name();
        eprintln!(
            "{}: mcp launched without {app_name}.app's TCC grants; \
             auto-launching the installed {app_name}.app daemon \
             and proxying MCP requests through it.",
            crate::bundle::cli_name()
        );
        launch_daemon_and_wait(socket_path, 10, grants)?;
    }
    Ok(())
}

pub(crate) fn run_mcp_runtime<T>(future: impl std::future::Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let result = rt.block_on(future);
    // Tokio stdin can leave an uncancellable blocking read on shutdown.
    rt.shutdown_background();
    result
}

/// Invoke a tool through the required running daemon. Prints result to stdout
/// on success and stderr on failure. Exits non-zero when the daemon is absent,
/// unreachable, or the tool returns an error.
/// When `screenshot_out_file` is provided, image content is written there
/// instead of emitted as base64 on stdout.
///
/// `socket` — override the daemon socket path (from --socket flag).
fn ensure_compatible_daemon(socket_path: &str) -> Result<(), String> {
    let driver = cua_driver_sdk::CuaDriver::connect(Some(socket_path.to_owned()))
        .map_err(|error| error.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("create compatibility runtime: {error}"))?;
    runtime
        .block_on(driver.metadata())
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn require_compatible_daemon(socket_path: &str) {
    if let Err(error) = ensure_compatible_daemon(socket_path) {
        eprintln!("Cua Driver daemon on {socket_path} is incompatible: {error}");
        process::exit(1);
    }
}

#[cfg(all(test, unix))]
mod daemon_compatibility_tests {
    use super::ensure_compatible_daemon;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    #[test]
    fn incompatible_daemon_is_refused_before_a_cli_action_can_dispatch() {
        let directory = cua_driver_testkit::socket_tempdir().unwrap();
        let socket = directory.path().join("driver.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut request_line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut request_line)
                .unwrap();
            let request: serde_json::Value = serde_json::from_str(&request_line).unwrap();
            assert_eq!(request["method"], "metadata");

            let mut metadata = cua_driver_core::daemon::current_daemon_metadata();
            metadata.contract_version = "incompatible-test-contract".into();
            let mut writer = stream;
            writeln!(
                writer,
                "{}",
                serde_json::json!({"ok": true, "result": metadata})
            )
            .unwrap();
        });

        let error = ensure_compatible_daemon(socket.to_str().unwrap()).unwrap_err();
        assert!(error.contains("incompatible daemon"), "{error}");
        server.join().unwrap();
    }
}

/// `page` reads (`get_text`, `query_dom`) return the page text as a text
/// block next to structured metadata, so `call` prints both by default.
fn call_keeps_text(tool: &str, args: Option<&serde_json::Value>) -> bool {
    tool == "page"
        && matches!(
            args.and_then(|a| a["action"].as_str()),
            Some("get_text" | "query_dom")
        )
}

#[cfg(test)]
mod call_tests {
    use super::{call_keeps_text, render_call_stdout};

    #[test]
    fn call_page_read_preserves_text_with_structured_content() {
        let result = serde_json::json!({
            "content": [{"type": "text", "text": "Page body"}],
            "structuredContent": {"source": "ax"}
        });
        for action in ["get_text", "query_dom"] {
            let args = serde_json::json!({"action": action});
            let with_text = call_keeps_text("page", Some(&args));
            let out = render_call_stdout(&result, None, false, with_text).unwrap();
            assert!(out.ends_with("\nPage body"), "{out}");
        }
        assert!(!call_keeps_text("other", None));
        assert!(!call_keeps_text(
            "page",
            Some(&serde_json::json!({"action": "click"}))
        ));
        let out = render_call_stdout(&result, None, false, false).unwrap();
        assert!(!out.contains("Page body"), "{out}");
    }
}

/// The command that starts a daemon on `socket_path` when a daemon-only
/// command finds none (#4802).
///
/// `call` never starts one itself. On macOS the daemon must run as the Cua
/// Driver app through LaunchServices, so it uses the app's own Accessibility
/// and Screen Recording grants. A bare `serve` from a shell would run inside
/// the caller's process tree and use the caller's grants instead. An embedded
/// host runs its own daemon in its process tree, so it keeps `serve`.
fn daemon_start_hint(socket_path: &str) -> String {
    let cli_name = crate::bundle::cli_name();
    let default_socket = socket_path == crate::serve::default_socket_path();
    let socket = shell_argument(socket_path);
    #[cfg(target_os = "macos")]
    if !cua_driver_core::embedded_mode() {
        return if default_socket {
            format!("Start it with: {cli_name} permissions grant")
        } else {
            // LaunchServices starts the app in `/`, so a relative path would
            // name a different socket than the one this command used.
            let absolute = std::path::absolute(socket_path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| socket_path.to_owned());
            let app = shell_argument(&crate::bundle::app_bundle_path());
            // `sockaddr_un.sun_path` holds 104 bytes on macOS, NUL included.
            const MAX_SOCKET_PATH: usize = 103;
            if absolute.len() > MAX_SOCKET_PATH {
                format!(
                    "{} is longer than the {MAX_SOCKET_PATH} bytes macOS allows for a socket path. \
                     Start it with: open -n -g {app} --args serve --socket <shorter absolute path>, \
                     then pass the same --socket here.",
                    shell_argument(&absolute)
                )
            } else {
                format!(
                    "Start it with: open -n -g {app} --args serve --socket {}",
                    shell_argument(&absolute)
                )
            }
        };
    }
    if default_socket {
        format!("Start it with: {cli_name} serve")
    } else {
        format!("Start it with: {cli_name} serve --socket {socket}")
    }
}

/// Quote `value` so a hint stays one argument when pasted into a POSIX
/// shell. Windows pipe names are printed as they are.
fn shell_argument(value: &str) -> String {
    let plain = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:,@%=".contains(c));
    if plain || cfg!(target_os = "windows") {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

pub fn run_call(
    tool: &str,
    json_args: Option<serde_json::Value>,
    screenshot_out_file: Option<String>,
    text_only: bool,
    socket_override: Option<String>,
) {
    // One-shot public calls remain service-backed so policy, session state,
    // AppStateEngine caches, and platform identity have one enforcement point.
    // The Windows UIAccess helper is daemon-internal: routing an untrusted CLI
    // directly to it would bypass this authorization path.
    //
    // When `socket_override` is Some (i.e. caller passed `--socket <path>`),
    // route directly to that path and skip the platform default. Used by
    // integration tests to drive a tempfile-socketed daemon.
    let socket_path = socket_override.unwrap_or_else(crate::serve::default_socket_path);
    if !crate::serve::is_daemon_listening(&socket_path) {
        eprintln!(
            "Cua Driver daemon is not running on {socket_path}. \
             `call` does not start it automatically.\n{}",
            daemon_start_hint(&socket_path)
        );
        process::exit(1);
    }
    require_compatible_daemon(&socket_path);

    {
        let mut args_for_daemon = json_args
            .clone()
            .unwrap_or(serde_json::Value::Object(serde_json::Map::new()));
        cua_driver_core::tool_args::sanitize_reserved_args(&mut args_for_daemon);
        let named_session = args_for_daemon
            .get("session")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|session| !session.is_empty() && session != "default");
        // One-shot CLI processes share one daemon-scoped ownership namespace
        // for explicit public labels. The daemon adds its runtime prefix, so
        // this cannot attach to another daemon generation or transport kind.
        // Anonymous calls keep their disposable per-process lease below.
        let transport_session = if named_session {
            "cli-explicit".to_owned()
        } else {
            format!("cli-{}", uuid::Uuid::new_v4())
        };
        let req = crate::serve::DaemonRequest {
            method: "call".into(),
            name: Some(tool.to_owned()),
            args: Some(args_for_daemon),
            // Every one-shot call owns one disposable implicit transport
            // session. The daemon closes all lifecycle state attached to it
            // synchronously after the response is received.
            session_id: Some(transport_session.clone()),
            observation_origin: Some(crate::serve::ToolObservationOrigin::Direct),
            client_kind: Some(cua_driver_core::daemon::DaemonClientKind::Cli),
        };
        let response = crate::serve::send_request(&socket_path, &req);
        if !named_session {
            let cleanup = crate::serve::DaemonRequest {
                method: "session_end".into(),
                name: None,
                args: None,
                session_id: Some(transport_session),
                observation_origin: None,
                client_kind: Some(cua_driver_core::daemon::DaemonClientKind::Cli),
            };
            let cleanup_result = crate::serve::send_request(&socket_path, &cleanup);
            if let Err(error) = cleanup_result {
                eprintln!("warning: disposable session cleanup failed: {error}");
            }
        }
        match response {
            Ok(resp) => {
                if resp.ok {
                    if let Some(result) = resp.result {
                        let is_error = result
                            .get("isError")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        // Walk the content array once: pick up any Image
                        // payloads (either to write to --screenshot-out-file
                        // or to merge into structuredContent below).
                        let mut image_b64: Option<(String, String)> = None;
                        if let Some(content) = result.get("content").and_then(|v| v.as_array()) {
                            for item in content {
                                if item.get("type").and_then(|v| v.as_str()) == Some("image") {
                                    let b64 = item
                                        .get("data")
                                        .and_then(|v| v.as_str())
                                        .map(str::to_owned);
                                    let mime = item
                                        .get("mimeType")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("image/png")
                                        .to_owned();
                                    if let Some(b64) = b64 {
                                        if let Some(ref path) = screenshot_out_file {
                                            use base64::Engine as _;
                                            match base64::engine::general_purpose::STANDARD
                                                .decode(&b64)
                                            {
                                                Ok(bytes) => {
                                                    if let Err(e) = std::fs::write(path, &bytes) {
                                                        eprintln!("--screenshot-out-file: failed to write {path}: {e}");
                                                    }
                                                }
                                                Err(e) => {
                                                    eprintln!("--screenshot-out-file: base64 decode failed: {e}");
                                                }
                                            }
                                        } else {
                                            // Stash for the structuredContent merge below.
                                            image_b64 = Some((b64, mime));
                                        }
                                    }
                                }
                            }
                        }
                        let with_text = call_keeps_text(tool, json_args.as_ref());
                        if let Some(out) =
                            render_call_stdout(&result, image_b64, text_only, with_text)
                        {
                            println!("{out}");
                        }
                        if is_error {
                            process::exit(1);
                        }
                    }
                } else {
                    if let Some(err) = resp.error {
                        eprintln!("{err}");
                    }
                    let exit_code = resp.exit_code.unwrap_or(1);
                    process::exit(exit_code);
                }
            }
            Err(e) => {
                eprintln!("Cua Driver daemon request on {socket_path} failed: {e}");
                process::exit(1);
            }
        }
    }
}

/// What `cua-driver call` prints to stdout for one tool result.
///
/// By default a tool's `structuredContent` is printed as JSON (with any image
/// payload merged in) and its text blocks are left out, because for most tools
/// the text only restates the structured data. Tools whose output is prose,
/// such as `get_guide` (which also carries the guide as structured `text`),
/// read better as plain text. `text_only` (`--text`) prints the text blocks instead; a result
/// with no text blocks falls back to the default output. `with_text` prints
/// the text blocks after the JSON, for the `page` reads in `call_keeps_text`.
fn render_call_stdout(
    result: &serde_json::Value,
    image: Option<(String, String)>,
    text_only: bool,
    with_text: bool,
) -> Option<String> {
    let text_blocks: Vec<&str> = result
        .get("content")
        .and_then(serde_json::Value::as_array)
        .map(|content| {
            content
                .iter()
                .filter(|item| item.get("type").and_then(serde_json::Value::as_str) == Some("text"))
                .filter_map(|item| item.get("text").and_then(serde_json::Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if text_only && !text_blocks.is_empty() {
        return Some(text_blocks.join("\n"));
    }
    if let Some(structured) = result.get("structuredContent") {
        // Merge image data into the structured payload so a daemon-routed
        // image response still emits `screenshot_png_b64`.
        // Previously this path dropped the image entirely when no
        // --screenshot-out-file was given.
        let mut obj = structured.clone();
        if let Some((b64, mime)) = image {
            if let serde_json::Value::Object(ref mut map) = obj {
                map.insert("screenshot_png_b64".into(), serde_json::Value::String(b64));
                map.insert(
                    "screenshot_mime_type".into(),
                    serde_json::Value::String(mime),
                );
            }
        }
        let mut out = serde_json::to_string_pretty(&obj).unwrap_or_else(|_| obj.to_string());
        if with_text && !text_blocks.is_empty() {
            out.push('\n');
            out.push_str(&text_blocks.join("\n"));
        }
        return Some(out);
    }
    if text_blocks.is_empty() {
        None
    } else {
        Some(text_blocks.join("\n"))
    }
}

/// `cua-driver permissions status|grant`.
pub fn run_permissions_cmd(subcommand: &str, json: bool) {
    match subcommand {
        "status" => run_permissions_status(json),
        "grant" => run_permissions_grant(),
        other => {
            eprintln!("unknown permissions subcommand '{other}'. Valid: status, grant, vnc.");
            process::exit(64);
        }
    }
}

/// Report the Accessibility and Screen Recording status Cua Driver runs
/// with — reliably, or not at all.
///
/// macOS attributes these permissions to the *responsible process*. When
/// the background service is running, we ask it: its answer is the one its
/// tool calls get, and its `source` names whose grants they are (Cua
/// Driver's own, or the app that started it). When it isn't, we start the
/// app briefly in the background (LaunchServices, so it is its own
/// responsible process) to read the status, then it exits. We never fall
/// back to an in-process check: that would report the *calling terminal's*
/// grants and could print "on" while Cua Driver itself has none. If no
/// reliable answer is possible we say so and give exactly one next step.
/// Never raises a prompt.
fn run_permissions_status(json: bool) {
    let socket = crate::serve::default_socket_path();
    let cli_name = crate::bundle::cli_name();

    let is_listening = crate::serve::is_daemon_listening(&socket);
    let daemon_status: Option<serde_json::Value> = if is_listening {
        let req = crate::serve::DaemonRequest {
            method: "call".into(),
            name: Some("check_permissions".into()),
            args: Some(serde_json::json!({ "prompt": false })),
            session_id: None,
            observation_origin: Some(crate::serve::ToolObservationOrigin::Direct),
            client_kind: Some(cua_driver_core::daemon::DaemonClientKind::Cli),
        };
        let result = crate::serve::send_request(&socket, &req)
            .ok()
            .filter(|r| r.ok)
            .and_then(|r| r.result);
        if let Some(content) = result
            .as_ref()
            .filter(|res| !json && res["structuredContent"].get("accessibility").is_none())
            .and_then(|res| res["content"].as_array())
        {
            for text in content.iter().filter_map(|item| item["text"].as_str()) {
                println!("{text}");
            }
            return;
        }
        result
            .as_ref()
            .and_then(|result| daemon_permission_status(result, json))
    } else {
        None
    };
    // Not running (or not able to answer yet): read it from the app itself.
    #[cfg(target_os = "macos")]
    let daemon_status = daemon_status.or_else(read_permissions_via_launchservices);

    let Some(mut structured) = daemon_status else {
        // No reliable answer. Emit NO accessibility/screen_recording booleans —
        // nothing downstream can misread a false "on".
        let (reason, next_step) = permission_status_unavailable(cli_name, is_listening);
        if json {
            let payload = serde_json::json!({
                "daemon_running": is_listening,
                "status": "unknown",
                "reason": reason,
                "next_step": next_step,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string())
            );
            return;
        }
        println!("{reason}");
        println!("Next: {next_step}");
        return;
    };

    if json {
        if let Some(object) = structured.as_object_mut() {
            object
                .entry("daemon_running")
                .or_insert(serde_json::Value::Bool(is_listening));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&structured).unwrap_or_else(|_| structured.to_string())
        );
        return;
    }
    print!("{}", permission_status_text(&structured, cli_name));
}

fn daemon_permission_status(result: &serde_json::Value, json: bool) -> Option<serde_json::Value> {
    let status = result.get("structuredContent")?;
    // Only macOS uses the grant formatter. Windows and Linux supply their
    // own human-readable text and report capabilities in structuredContent.
    let native = (status["uia"].is_boolean() && status["post_message"].is_boolean())
        || (status["x11"].is_boolean() && status["wayland"].is_boolean());
    (status.get("accessibility").is_some() || (json && native)).then(|| status.clone())
}

/// Trust the booleans only when they belong to the Cua Driver app itself
/// (`driver-daemon`): otherwise they are the launching app's grants. A
/// missing `source` (non-macOS, no per-app permissions) is trusted as-is.
#[cfg(any(target_os = "macos", test))]
fn answers_for_cua_driver(structured: &serde_json::Value) -> bool {
    structured
        .get("source")
        .and_then(|src| src.get("attribution"))
        .and_then(|v| v.as_str())
        .map(|a| a == "driver-daemon")
        .unwrap_or(true)
}

/// Read the status by starting the installed app briefly in the background.
#[cfg(target_os = "macos")]
fn read_permissions_via_launchservices() -> Option<serde_json::Value> {
    if !std::path::Path::new(&crate::bundle::app_bundle_path()).exists() {
        return None;
    }
    launchservices_permission_host(false, false)
        .ok()
        .filter(answers_for_cua_driver)
}

/// Why no reliable status is available, and the one thing to do next.
fn permission_status_unavailable(cli_name: &str, is_listening: bool) -> (String, String) {
    #[cfg(target_os = "macos")]
    {
        let _ = is_listening;
        let app_path = crate::bundle::app_bundle_path();
        if !std::path::Path::new(&app_path).exists() {
            return (
                format!("Cua Driver isn't installed in Applications ({app_path} is missing)."),
                "run the installer again (install-local.sh).".to_owned(),
            );
        }
        (
            "Couldn't read Cua Driver's permissions: the app didn't answer.".to_owned(),
            format!("run `{cli_name} permissions grant`, which opens a guide and checks again."),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        if is_listening {
            return (
                "Cua Driver is running but didn't report its permissions.".to_owned(),
                format!("run `{cli_name} status` to check the connection."),
            );
        }
        (
            "Couldn't read Cua Driver's permissions: Cua Driver isn't running.".to_owned(),
            format!("start it with `{cli_name} serve`, then run this again."),
        )
    }
}

/// The plain-words status a person reads.
fn permission_status_text(structured: &serde_json::Value, cli_name: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let b = |k: &str| structured.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let on_off = |on: bool| if on { "✅ on" } else { "❌ off" };
    let ax = b("accessibility");
    let sr = b("screen_recording");
    let _ = writeln!(
        out,
        "Accessibility (use your mouse and keyboard): {}",
        on_off(ax)
    );
    let _ = writeln!(
        out,
        "Screen Recording (see your screen):          {}",
        on_off(sr)
    );
    match structured
        .get("screen_recording_capturable")
        .and_then(|v| v.as_bool())
    {
        Some(true) => {
            let _ = writeln!(out, "Test screenshot:                             ✅ works");
        }
        Some(false) => {
            let _ = writeln!(
                out,
                "Test screenshot:                             ❌ failed"
            );
            if sr {
                let _ = writeln!(
                    out,
                    "  Screen Recording is on, but a test screenshot still failed."
                );
            }
        }
        None => {
            if let Some(day) = direct_capture_verified_on(structured) {
                let _ = writeln!(
                    out,
                    "Test screenshot:                             ✅ worked on {day} \
                     (checked by `{cli_name} permissions grant`)"
                );
            } else if sr {
                let _ = writeln!(
                    out,
                    "Test screenshot:                             not checked yet"
                );
            }
        }
    }
    let source = structured.get("source");
    let attribution = source
        .and_then(|s| s.get("attribution"))
        .and_then(|v| v.as_str());
    if attribution == Some("host") {
        let _ = writeln!(
            out,
            "These are the permissions of the app Cua Driver runs inside."
        );
        if !(ax && sr) {
            let _ = writeln!(
                out,
                "Next: turn them on for the app Cua Driver runs inside."
            );
        }
        return out;
    }
    if attribution == Some("caller") {
        let starter = source
            .and_then(|s| {
                s.get("responsible_bundle_id")
                    .and_then(|v| v.as_str())
                    .or_else(|| s.get("responsible_executable").and_then(|v| v.as_str()))
            })
            .unwrap_or("the app that started Cua Driver");
        let _ = writeln!(
            out,
            "These are the permissions of {starter}, not the Cua Driver app. \
             Cua Driver uses them for as long as it runs this way."
        );
        if !(ax && sr) {
            let _ = writeln!(
                out,
                "Next: turn them on for {starter}, or run `{cli_name} stop` and then \
                 `{cli_name} permissions grant` to use Cua Driver's own permissions."
            );
        }
        return out;
    }
    let direct_capture_unverified = structured.get("direct_capture_status")
        == Some(&serde_json::json!("not_checked"))
        && direct_capture_verified_on(structured).is_none();
    if !(ax && sr) || direct_capture_unverified {
        let _ = writeln!(out, "Next: run `{cli_name} permissions grant`.");
    }
    out
}

/// The UTC day of the last successful `permissions grant` test screenshot.
/// The platform clears this record whenever a later probe fails.
fn direct_capture_verified_on(structured: &serde_json::Value) -> Option<&str> {
    structured
        .get("direct_capture_verification")?
        .get("verified_at")?
        .as_str()?
        .get(..10)
}

/// Whether an earlier `permissions grant` had already recorded a working
/// test screenshot, read from the status taken before this run's probe. A
/// record means macOS may have answered from its saved consent without asking.
#[cfg(any(target_os = "macos", test))]
fn permission_grant_direct_capture_history(before: &serde_json::Value) -> String {
    match direct_capture_verified_on(before) {
        Some(day) => format!(
            "A test screenshot had already worked on {day}, so macOS may not have asked again."
        ),
        None => {
            "This is the first working test screenshot recorded for this Cua Driver.".to_owned()
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn permission_flag(structured: &serde_json::Value, key: &str) -> bool {
    structured
        .get(key)
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

#[cfg(any(target_os = "macos", test))]
fn permission_grant_is_ready(structured: &serde_json::Value) -> bool {
    permission_flag(structured, "accessibility")
        && permission_flag(structured, "screen_recording")
        && permission_flag(structured, "screen_recording_capturable")
        && structured
            .get("direct_capture_verification_error")
            .is_none()
        && structured
            .get("direct_capture_verification")
            .is_some_and(serde_json::Value::is_object)
}

#[cfg(any(target_os = "macos", test))]
fn permission_grant_needs_direct_capture(structured: &serde_json::Value) -> bool {
    permission_flag(structured, "screen_recording")
        && !permission_flag(structured, "screen_recording_capturable")
}

#[cfg(any(target_os = "macos", test))]
fn permission_status_request() -> crate::serve::DaemonRequest {
    crate::serve::DaemonRequest {
        method: "call".into(),
        name: Some("check_permissions".into()),
        args: Some(serde_json::json!({
            "prompt": false,
            "probe_direct_capture": false,
        })),
        session_id: None,
        observation_origin: Some(crate::serve::ToolObservationOrigin::Direct),
        client_kind: Some(cua_driver_core::daemon::DaemonClientKind::Cli),
    }
}

/// Handle the private LaunchServices child used by `permissions grant`.
///
/// This runs before ordinary CLI wrapping and never opens a daemon socket. The
/// app bundle asks macOS for the grants under its own responsible-process
/// identity, and macOS remains the only surface that can approve them.
#[cfg(target_os = "macos")]
pub fn run_permissions_host_request_if_requested() -> Option<i32> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.first().map(String::as_str) != Some(platform_macos::tools::PERMISSIONS_HOST_REQUEST_ARG)
    {
        return None;
    }
    if !crate::bundle::is_executable_inside_cuadriver_app() {
        eprintln!("permission host request requires the installed CuaDriver app bundle");
        return Some(77);
    }
    let result_file = args
        .windows(2)
        .find(|pair| pair[0] == "--result-file")
        .map(|pair| pair[1].clone());
    let Some(result_file) = result_file else {
        eprintln!("permission host request omitted --result-file");
        return Some(64);
    };
    let result_path = std::path::Path::new(&result_file);
    let expected_parent = std::fs::canonicalize(std::env::temp_dir()).ok();
    let actual_parent = result_path.parent().and_then(|parent| {
        std::fs::canonicalize(parent)
            .ok()
            .or_else(|| Some(parent.to_path_buf()))
    });
    let valid_name = result_path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("cua-driver-permissions-") && name.ends_with(".json"));
    if !valid_name || expected_parent != actual_parent {
        eprintln!("permission host result path is outside the private temporary-file namespace");
        return Some(64);
    }
    let probe_direct_capture = args.iter().any(|arg| arg == "--probe-direct-capture");
    let prompt = !args.iter().any(|arg| arg == "--status-only");
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("permission host runtime failed: {error}");
            return Some(70);
        }
    };
    let result = runtime.block_on(
        platform_macos::tools::request_permissions_from_launchservices_host(
            prompt,
            probe_direct_capture,
        ),
    );
    let payload = match serde_json::to_vec(&result) {
        Ok(payload) => payload,
        Err(error) => {
            eprintln!("permission host result serialization failed: {error}");
            return Some(70);
        }
    };
    let write_result = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(result_path)
        .and_then(|mut file| {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.write_all(&payload)
        });
    match write_result {
        Ok(()) => Some(0),
        Err(error) => {
            eprintln!("permission host result write failed: {error}");
            Some(74)
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn request_permissions_via_launchservices(
    probe_direct_capture: bool,
) -> Result<serde_json::Value, String> {
    launchservices_permission_host(true, probe_direct_capture)
}

/// Start the installed app through LaunchServices (so it is its own
/// responsible process), let it read — and with `prompt`, request the next
/// missing permission — and return its structured status.
#[cfg(target_os = "macos")]
fn launchservices_permission_host(
    prompt: bool,
    probe_direct_capture: bool,
) -> Result<serde_json::Value, String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::process::{Command as ProcessCommand, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock unavailable: {error}"))?
        .as_nanos();
    let result_file = std::env::temp_dir().join(format!(
        "cua-driver-permissions-{}-{nonce}.json",
        std::process::id()
    ));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&result_file)
        .map_err(|error| format!("create permission result file: {error}"))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("secure permission result file: {error}"))?;

    let app_name = crate::bundle::app_name();
    let app_path = crate::bundle::app_bundle_path();
    let mut args = vec![
        "-n".to_owned(),
        "-W".to_owned(),
        "-g".to_owned(),
        app_path.to_owned(),
        "--args".to_owned(),
        platform_macos::tools::PERMISSIONS_HOST_REQUEST_ARG.to_owned(),
        "--result-file".to_owned(),
        result_file.to_string_lossy().into_owned(),
    ];
    if probe_direct_capture {
        args.push("--probe-direct-capture".to_owned());
    }
    if !prompt {
        args.push("--status-only".to_owned());
    }
    let mut child = ProcessCommand::new("/usr/bin/open")
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("launch {app_name} permission host: {error}"))?;
    let status = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!(
                        "{app_name} permission host timed out after 180 seconds"
                    ));
                }
                Err(error) => break Err(format!("wait for {app_name} permission host: {error}")),
            }
        }
    };
    let payload = status.and_then(|status| {
        if !status.success() {
            return Err(format!(
                "{app_name} permission host exited with {:?}",
                status.code()
            ));
        }
        std::fs::read(&result_file).map_err(|error| format!("read permission host result: {error}"))
    });
    let _ = std::fs::remove_file(&result_file);
    let payload = payload?;
    let result: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|error| format!("parse permission host result: {error}"))?;
    result
        .get("structuredContent")
        .cloned()
        .ok_or_else(|| "permission host returned no structured status".to_owned())
}

/// Launch CuaDriver via LaunchServices so the permission prompt attributes to
/// com.trycua.driver, wait (user-paced) for the daemon to come up — its socket
/// only appears once the permissions gate passes, i.e. the grant was given —
/// then report the driver's own status.
fn run_permissions_grant() {
    #[cfg(target_os = "macos")]
    {
        let cli_name = crate::bundle::cli_name();
        let app_name = crate::bundle::app_name();
        let app_path = crate::bundle::app_bundle_path();
        let bundle_id = crate::bundle::bundle_id();
        let socket = crate::serve::default_socket_path();
        let daemon_already_running = crate::serve::is_daemon_listening(&socket);
        if daemon_already_running {
            println!("Cua Driver is running. Checking its permissions…");
            println!(
                "If a switch is off, macOS shows a prompt and Cua Driver appears in \
                 System Settings. Turn its switch on there."
            );
        } else {
            println!("Opening Cua Driver to set up its permissions.");
            println!(
                "A small window walks you through two switches in System Settings: \
                 Accessibility, then Screen Recording. This command continues by itself."
            );
            if let Err(e) = launch_daemon_and_wait(&socket, 180, &[]) {
                eprintln!("\nCua Driver didn't start: {e}");
                eprintln!(
                    "Turn on Cua Driver under Accessibility and Screen Recording in \
                     System Settings → Privacy & Security, then run `{cli_name} permissions grant` again."
                );
                process::exit(1);
            }
        }
        // Since #1761 the daemon binds its socket IMMEDIATELY — before the
        // permissions gate completes — so the first `check_permissions`
        // query returns "pending" while the grant is still missing. First poll
        // only the non-prompting TCC preflight booleans. Direct
        // ScreenCaptureKit access has its own Tahoe consent and is requested
        // explicitly below, after we explain the system dialog.
        //
        // The gate uses short-lived probes because `AXIsProcessTrusted` is
        // cached per process. While those probes are pending, the stable daemon
        // rejects tool calls with a retryable response; tolerate that state
        // rather than bailing on the first non-success response.
        let req = permission_status_request();
        // A dedicated LaunchServices child requests the grants under the
        // CuaDriver app identity. No prompt-capable method exists on the
        // agent-reachable daemon socket.
        let staged_status = request_permissions_via_launchservices(false).ok();
        let poll_deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        let mut ax = staged_status
            .as_ref()
            .is_some_and(|status| permission_flag(status, "accessibility"));
        let mut sr = staged_status
            .as_ref()
            .is_some_and(|status| permission_flag(status, "screen_recording"));
        // The request above asks for one permission (Accessibility first).
        // Screen Recording is asked for once Accessibility is on, so macOS
        // never has two Cua Driver prompts up at once. A Cua Driver we just
        // started runs its own guide, which asks at that moment; only an
        // already-running one (its guide long finished) needs us to ask.
        let mut asked_screen_recording = ax || !daemon_already_running;
        loop {
            if let Some(structured) = crate::serve::send_request(&socket, &req)
                .ok()
                .filter(|r| r.ok)
                .and_then(|r| r.result)
                .and_then(|res| res.get("structuredContent").cloned())
            {
                ax = permission_flag(&structured, "accessibility");
                sr = permission_flag(&structured, "screen_recording");
                if ax && sr {
                    break;
                }
            }
            if ax && !sr && !asked_screen_recording {
                asked_screen_recording = true;
                println!("Accessibility is on. Next: Screen Recording.");
                let _ = request_permissions_via_launchservices(false);
            }
            // `send_request` returning None / !ok means the daemon is still
            // gated or briefly unavailable — keep polling.
            if std::time::Instant::now() >= poll_deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        if !(ax && sr) {
            let missing = match (ax, sr) {
                (false, false) => "Accessibility and Screen Recording",
                (false, true) => "Accessibility",
                (true, false) => "Screen Recording",
                (true, true) => unreachable!(),
            };
            println!("\nStill off after 3 minutes: {missing}.");
            println!(
                "Turn on Cua Driver in System Settings \u{2192} Privacy & Security, then \
                 run `{cli_name} permissions grant` again."
            );
            if !sr {
                println!(
                    "If Cua Driver isn't in the Screen & System Audio Recording list, click +, \
                     choose {app_path}, and turn it on."
                );
            }
            println!(
                "Nobody at this Mac? With Screen Sharing on, `{cli_name} permissions vnc` \
                 can approve the prompts from here or another computer."
            );
            process::exit(1);
        }

        println!("\nAccessibility and Screen Recording are on.");
        println!(
            "Last check: macOS may ask whether Cua Driver can take screenshots without \
             showing a picker each time. Click Allow. Cua Driver records screen video only, \
             never audio, and this gives it no access to your browser data."
        );
        println!("Taking a test screenshot…");

        let direct_status = request_permissions_via_launchservices(true).ok();
        if let Some((status, error)) = direct_status.as_ref().and_then(|status| {
            status
                .get("direct_capture_verification_error")
                .and_then(|error| error.get("message"))
                .and_then(serde_json::Value::as_str)
                .map(|error| (status, error))
        }) {
            if permission_flag(status, "screen_recording_capturable") {
                eprintln!(
                    "\n❌ Direct capture worked, but its verification could not be recorded: {error}"
                );
            } else {
                eprintln!(
                    "\n❌ Direct capture failed, and the previous verification could not be cleared: {error}"
                );
            }
            process::exit(1);
        }

        if direct_status
            .as_ref()
            .is_some_and(permission_grant_is_ready)
        {
            if let Some(before) = staged_status.as_ref() {
                println!("\n{}", permission_grant_direct_capture_history(before));
            }
            println!("`{cli_name} permissions status` now shows when this check last worked.");
            println!("✅ All set. Cua Driver can now use this Mac.");
            return;
        }

        eprintln!("\n❌ Cua Driver still can't take a screenshot.");
        if direct_status
            .as_ref()
            .is_some_and(permission_grant_needs_direct_capture)
        {
            eprintln!(
                "Screen Recording is on, but the \"screenshots without a picker\" question \
                 was declined or the test screenshot failed."
            );
        }
        eprintln!(
            "In System Settings \u{2192} Privacy & Security \u{2192} Screen & System Audio Recording, \
             turn on {app_name}, then run `{cli_name} permissions grant` again."
        );
        eprintln!("If it's already on, clear macOS's saved answer and try again:");
        eprintln!("  tccutil reset ScreenCapture {bundle_id}");
        eprintln!("  {cli_name} stop");
        eprintln!("  {cli_name} permissions grant");
        process::exit(1);
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("`cua-driver permissions grant` is macOS-only.");
        process::exit(1);
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// Read JSON from stdin when stdin is a pipe (non-interactive). Returns `None`
/// when stdin is a terminal or the input isn't valid JSON.
/// Matches Swift's "If omitted, reads from stdin when stdin is a pipe."
///
/// Strips a leading UTF-8 BOM (`U+FEFF`, bytes `EF BB BF`) before parsing.
/// Without this, payloads written via PowerShell 5.1's
/// `Set-Content -Encoding utf8` (which silently prepends a BOM) parse as
/// invalid JSON and the call falls through to default-args, producing
/// confusing "Missing required integer field" errors despite the caller
/// having sent a valid-looking payload. See the 2026-05-23 dogfood journal.
fn read_stdin_json() -> Option<serde_json::Value> {
    use std::io::{self, IsTerminal, Read};
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return None;
    }
    let mut buf = String::new();
    stdin.lock().read_to_string(&mut buf).ok()?;
    let trimmed = buf.trim();
    // U+FEFF is one character (3 bytes UTF-8) — `str::strip_prefix` matches by
    // chars, so a single `'\u{feff}'` is the right comparand.
    let stripped = trimmed.strip_prefix('\u{feff}').unwrap_or(trimmed);
    serde_json::from_str(stripped).ok()
}

fn first_sentence(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let flat: String = trimmed
        .split("\n\n")
        .next()
        .unwrap_or(trimmed)
        .split('\n')
        .collect::<Vec<_>>()
        .join(" ");
    let mut sentence = String::new();
    let mut prev = ' ';
    for ch in flat.chars() {
        if (prev == '.' || prev == '?' || prev == '!') && ch == ' ' {
            break;
        }
        sentence.push(ch);
        prev = ch;
    }
    let mut s = sentence.trim().to_string();
    if s.ends_with('.') {
        s.pop();
    }
    s
}
