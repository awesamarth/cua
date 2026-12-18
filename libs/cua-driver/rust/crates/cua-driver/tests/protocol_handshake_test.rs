// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! MCP JSON-RPC tools/list roster and tool-error surface tests.
//!
//! The registered-tools roster and the unknown-tool / unknown-action error
//! surfaces. The initialize envelope, version fields, and unknown-method error
//! are owned by `compatibility_contract_test`; per-tool capability and
//! annotation fields by `schema_consistency_test`. Split out of the old
//! monolithic `mcp_protocol_test.rs`; mac/windows pairs are merged into one fn
//! that branches only where the platforms genuinely differ.

#![cfg(any(target_os = "macos", target_os = "windows"))]

use cua_driver_testkit::RawDriver;

#[test]
#[cfg(target_os = "macos")]
fn all_expected_tools_registered() {
    //! The macOS fork only advertises tools used by its host.
    let Some(mut d) = RawDriver::spawn() else {
        return;
    };

    d.send(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    d.recv();

    d.send(&serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let resp = d.recv();
    let tools = resp["result"]["tools"].as_array().expect("tools array");
    let names: std::collections::HashSet<&str> =
        tools.iter().filter_map(|t| t["name"].as_str()).collect();

    let expected = [
        "list_apps",
        "list_windows",
        "get_window_state",
        "launch_app",
        "bring_to_front",
        "set_window_frame",
        "invoke_menu",
        "click",
        "double_click",
        "right_click",
        "type_text",
        "press_key",
        "hotkey",
        "set_value",
        "scroll",
        "set_agent_cursor_enabled",
        "check_permissions",
        "get_browser_state",
        "browser_prepare",
        "browser_navigate",
        "browser_open_tab",
        "browser_close_tab",
        "browser_click",
        "browser_type",
        "browser_select",
        "browser_dialog",
        "browser_pointer",
        "start_session",
        "get_session",
        "list_sessions",
        "end_session",
        "run_steps",
    ];
    assert_eq!(names, expected.into_iter().collect());
}

#[test]
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn tools_call_unknown_tool() {
    let Some(mut d) = RawDriver::spawn() else {
        return;
    };

    d.send(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    d.recv();

    d.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "nonexistent_tool", "arguments": {} }
    }));
    let resp = d.recv();
    // Error should be in the content with isError=true, not a protocol error.
    let is_error = resp["result"]["isError"].as_bool().unwrap_or(false);
    assert!(is_error, "Expected isError=true for unknown tool");
    assert_eq!(
        resp["result"]["content"][0]["text"],
        "Unknown tool: nonexistent_tool"
    );
}
