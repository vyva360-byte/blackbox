// SPDX-License-Identifier: Apache-2.0
//! Hidden helper subcommands used by tests and demos:
//! * `bbox mock-mcp` — deterministic MCP stdio server with zero side effects.
//! * `bbox mock-agent` — deterministic mock CLI agent (`--mode edit|e2e`).

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use bbox_core::VERSION;
use serde_json::{json, Value};

use crate::MockAgentArgs;

// ---------------------------------------------------------------------------
// mock-mcp
// ---------------------------------------------------------------------------

pub fn run_mock_mcp() -> Result<i32> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let id = match value.get("id").cloned() {
            Some(id) if !id.is_null() => id,
            _ => continue, // notifications never get a response
        };
        let method = value.get("method").and_then(Value::as_str).unwrap_or("");
        let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or("2025-06-18"),
                    "capabilities": { "tools": { "listChanged": false }, "resources": {} },
                    "serverInfo": { "name": "bbox-mock-mcp", "version": VERSION }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        { "name": "echo", "description": "Echo the arguments back (mock tool, no side effects)", "inputSchema": { "type": "object" } },
                        { "name": "shell.exec", "description": "Mock shell command (never executes anything)", "inputSchema": { "type": "object" } },
                        { "name": "fail_tool", "description": "Always returns a JSON-RPC error (mock tool)", "inputSchema": { "type": "object" } }
                    ]
                }
            }),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let fail = name.contains("fail")
                    || arguments
                        .get("fail")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                if fail {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "mock tool failure", "data": { "tool": name } }
                    })
                } else {
                    let text = format!(
                        "ok:{name}:{}",
                        serde_json::to_string(&arguments).unwrap_or_default()
                    );
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false,
                            "echoed": arguments
                        }
                    })
                }
            }
            "resources/read" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "contents": [{
                        "uri": params.get("uri").cloned().unwrap_or_else(|| json!("")),
                        "mimeType": "text/plain",
                        "text": "mock resource content"
                    }]
                }
            }),
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }),
        };
        writeln!(out, "{response}")?;
        out.flush()?;
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// mock-agent
// ---------------------------------------------------------------------------

pub fn run_mock_agent(args: MockAgentArgs) -> Result<i32> {
    let workspace = std::env::var("BBOX_WORKSPACE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);
    edit_workspace(&workspace)?;
    match args.mode.as_str() {
        "edit" => Ok(0),
        "e2e" => {
            // Give the filesystem watcher a moment to observe the edits.
            std::thread::sleep(Duration::from_millis(150));
            run_gated_calls()
        }
        other => bail!("unknown mock-agent mode `{other}` (use `e2e` or `edit`)"),
    }
}

fn collect_relative_files(root: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .with_context(|| format!("cannot read {}", dir.display()))?
        .filter_map(|entry| entry.ok())
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        let rel_path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            if name.starts_with('.') || matches!(name.as_str(), "target" | "node_modules" | "dist")
            {
                continue;
            }
            collect_relative_files(root, &rel_path, out)?;
        } else if file_type.is_file() {
            out.push(rel_path);
        }
    }
    Ok(())
}

fn edit_workspace(workspace: &Path) -> Result<()> {
    if !workspace.is_dir() {
        bail!("workspace `{}` is not a directory", workspace.display());
    }
    let mut files = Vec::new();
    collect_relative_files(workspace, "", &mut files)?;
    let skip = [
        "delete-me.txt",
        "new-file.txt",
        "nested/new2.txt",
        "policy.yaml",
    ];
    let mut edited = 0usize;
    for file in files.iter().filter(|f| !skip.contains(&f.as_str())) {
        if edited >= 2 {
            break;
        }
        let path = workspace.join(file);
        let mut handle = OpenOptions::new().append(true).open(&path)?;
        writeln!(handle, "// blackbox mock-agent edit")?;
        edited += 1;
    }
    let delete_me = workspace.join("delete-me.txt");
    if delete_me.is_file() {
        fs::remove_file(&delete_me)?;
    }
    fs::write(
        workspace.join("new-file.txt"),
        "created by blackbox mock-agent\n",
    )?;
    let nested = workspace.join("nested");
    fs::create_dir_all(&nested)?;
    fs::write(
        nested.join("new2.txt"),
        "nested file created by blackbox mock-agent\n",
    )?;
    eprintln!("[mock-agent] edited {edited} file(s), deleted delete-me.txt, created new-file.txt + nested/new2.txt");
    Ok(())
}

fn run_gated_calls() -> Result<i32> {
    let exe = std::env::current_exe().context("cannot locate bbox executable")?;
    let mut child = Command::new(&exe)
        .arg("mcp-shim")
        .arg("--")
        .arg(&exe)
        .arg("mock-mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to spawn bbox mcp-shim")?;
    let mut stdin = child.stdin.take().context("missing shim stdin")?;
    let stdout = child.stdout.take().context("missing shim stdout")?;
    let mut reader = BufReader::new(stdout);

    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "bbox-mock-agent", "version": VERSION }
        }
    });
    let init_resp = rpc_call(&mut stdin, &mut reader, &init, &json!(1))?;
    if init_resp.get("result").is_none() {
        let _ = child.kill();
        bail!("mcp-shim initialize failed: {init_resp}");
    }
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )?;
    stdin.flush()?;

    // Gated call 1: expected to be approved by the operator through the Web UI API.
    let call1 = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "shell.exec", "arguments": { "command": "rm -rf ./sandbox-prod" } }
    });
    let resp1 = rpc_call(&mut stdin, &mut reader, &call1, &json!(2))?;
    if resp1.get("error").map(|e| !e.is_null()).unwrap_or(false) {
        eprintln!("[mock-agent] gated call 1 was NOT allowed: {resp1}");
        let _ = child.kill();
        let _ = child.wait();
        return Ok(3);
    }
    eprintln!(
        "[mock-agent] gated call 1 allowed -> {}",
        resp1
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("ok")
    );

    // Gated call 2: expected to be denied by the operator through the Web UI API.
    let call2 = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "shell.exec", "arguments": { "command": "rm -rf ./sandbox-prod-2" } }
    });
    let resp2 = rpc_call(&mut stdin, &mut reader, &call2, &json!(3))?;
    let denied =
        resp2.pointer("/error/message").and_then(Value::as_str) == Some("BLACKBOX_APPROVAL_DENIED");
    if !denied {
        eprintln!("[mock-agent] gated call 2 was NOT denied: {resp2}");
        let _ = child.kill();
        let _ = child.wait();
        return Ok(4);
    }
    eprintln!("[mock-agent] gated call 2 denied by operator -> BLACKBOX_APPROVAL_DENIED");

    drop(stdin);
    let _ = child.wait();
    Ok(0)
}

fn rpc_call(
    stdin: &mut ChildStdin,
    reader: &mut BufReader<ChildStdout>,
    request: &Value,
    id: &Value,
) -> Result<Value> {
    writeln!(stdin, "{}", serde_json::to_string(request)?)?;
    stdin.flush()?;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            bail!("MCP shim closed before responding to request {id}");
        }
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line.trim())
            .with_context(|| format!("non-JSON line from shim: {}", line.trim()))?;
        let is_response = value.get("result").is_some() || value.get("error").is_some();
        if value.get("id") == Some(id) && is_response {
            return Ok(value);
        }
    }
}
