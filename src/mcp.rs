use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;
use std::thread::Scope;

use crate::arena::{
    apply_workspace_changes, compute_workspace_diff, pack_workspace, IN_BUNDLE_MAX, MODE_PYTHON,
    MODE_SHELL,
};
use crate::json::{self, obj, Json};
use crate::mem::host_page_kib;
use crate::world::{Ticket, WorldManager};

fn tool_def(name: &str, desc: &str, props: Vec<(&str, Json)>, required: &[&str]) -> Json {
    obj(vec![
        ("name", Json::Str(name.to_string())),
        ("description", Json::Str(desc.to_string())),
        (
            "inputSchema",
            obj(vec![
                ("type", Json::Str("object".to_string())),
                ("properties", obj(props)),
                (
                    "required",
                    Json::Arr(required.iter().map(|s| Json::Str(s.to_string())).collect()),
                ),
            ]),
        ),
    ])
}

fn str_prop(desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str("string".to_string())),
        ("description", Json::Str(desc.to_string())),
    ])
}

fn int_prop(desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str("integer".to_string())),
        ("description", Json::Str(desc.to_string())),
    ])
}

fn bool_prop(desc: &str) -> Json {
    obj(vec![
        ("type", Json::Str("boolean".to_string())),
        ("description", Json::Str(desc.to_string())),
    ])
}

fn tools_list() -> Json {
    Json::Arr(vec![
        // --- Stateful Speculative Compute World tools ---
        tool_def(
            "world_exec",
            "Execute a shell command or Python code inside a persistent, branchable Compute World (default 'main'). Keeps WarmPython globals, /workspace edits, /tmp, and background localhost servers alive across turns; auto-freezes a post-mortem checkpoint on crash; enforces Shadow-Internet write staging & Zero-Knowledge Secret Brokering.",
            vec![
                ("world", str_prop("World name (default 'main')")),
                ("workspace", str_prop("Optional host directory path to bind when creating this world")),
                ("command", str_prop("Shell command to run in /workspace (mutually exclusive with python)")),
                ("python", str_prop("Python code to run in persistent WarmPython REPL (mutually exclusive with command)")),
            ],
            &[],
        ),
        tool_def(
            "world_list",
            "List every Compute World with its checkpoint, tags and workspace, and whether worlds are saved to disk (they then survive a restart).",
            vec![],
            &[],
        ),
        tool_def(
            "world_delete",
            "Permanently delete a world and the checkpoints only it uses. Host files are not touched. Use it on forks and race branches that are no longer needed.",
            vec![
                ("world", str_prop("World name (not 'main')")),
                ("force", bool_prop("Stop what the world is running instead of waiting for it")),
            ],
            &["world"],
        ),
        tool_def(
            "world_checkpoint",
            "Save a named sparse CoW page-delta checkpoint (~1-15 MB) of the world's live RAM, processes, and files.",
            vec![
                ("world", str_prop("World name (default 'main')")),
                ("label", str_prop("Checkpoint tag name (e.g. 'server-up', 'before-refactor')")),
            ],
            &["label"],
        ),
        tool_def(
            "world_fork",
            "Clone an O(1) CoW Compute World branch from an existing world (including live localhost servers and in-memory Python objects, with zero port collisions).",
            vec![
                ("src_world", str_prop("Source world name (default 'main')")),
                ("new_world", str_prop("New branch world name")),
                ("from_checkpoint", str_prop("Optional checkpoint tag or '#id' to branch from (default head)")),
            ],
            &["new_world"],
        ),
        tool_def(
            "world_rewind",
            "Time-travel a world back to 'last_good', 'prev', 'base', 'last_crash', or a named checkpoint tag/#id.",
            vec![
                ("world", str_prop("World name (default 'main')")),
                ("target", str_prop("Target checkpoint ('last_good' default, 'prev', 'base', tag, or '#id')")),
            ],
            &[],
        ),
        tool_def(
            "world_inspect_crash",
            "Inspect the auto-frozen Crash-Freeze checkpoint of a world without re-running the failed command or mutating world state. Evaluates an optional Python expression against live __crash__ stack frames & local variables.",
            vec![
                ("world", str_prop("World name (default 'main')")),
                ("expr", str_prop("Optional Python expression to evaluate against crashed frame locals & globals")),
            ],
            &[],
        ),
        tool_def(
            "world_race",
            "Fork N true parallel hardware microVMs from a world's warm checkpoint, run each candidate patch + verify command simultaneously across CPU cores (zero localhost port collisions), and save each result as '<world>/<branch>'.",
            vec![
                ("world", str_prop("Base world name (default 'main')")),
                ("workspace", str_prop("Optional host directory path when initializing base world")),
                (
                    "branches",
                    obj(vec![
                        ("type", Json::Str("array".to_string())),
                        (
                            "items",
                            obj(vec![
                                ("type", Json::Str("object".to_string())),
                                (
                                    "properties",
                                    obj(vec![
                                        ("name", str_prop("Branch name (e.g. 'fix-timeout')")),
                                        ("command", str_prop("Shell patch command to run before verify")),
                                        ("python", str_prop("Or Python patch script to run before verify")),
                                    ]),
                                ),
                                ("required", Json::Arr(vec![Json::Str("name".to_string())])),
                            ]),
                        ),
                        ("description", Json::Str("Candidate branches to race concurrently".to_string())),
                    ]),
                ),
                ("verify", str_prop("Shell verification command run in every branch (e.g. 'pytest' or 'curl -sf http://localhost:3000/health')")),
            ],
            &["branches", "verify"],
        ),
        tool_def(
            "world_diff",
            "Return the unified git-style diff of a world's /workspace against the host workspace.",
            vec![("world", str_prop("World name (default 'main')"))],
            &[],
        ),
        tool_def(
            "world_apply",
            "Atomically apply a world's file changes to the host workspace, checking base file hashes (409 Conflict if host drifted) and blocking symlinks.",
            vec![
                ("world", str_prop("World name to apply (e.g. 'main' or 'main/fix-a')")),
                ("workspace", str_prop("Optional target host directory override")),
            ],
            &[],
        ),
        tool_def(
            "world_db",
            "Attach a Postgres database to a world: code inside reaches it at 127.0.0.1:5432 (DATABASE_URL is set when a URL or Forkbase is used). With 'forkbase' the world and each of its forks get a copy-on-write database branch of their own.",
            vec![
                ("world", str_prop("World name (default 'main')")),
                ("upstream", str_prop("host:port, a postgres:// URL, or 'forkbase'")),
            ],
            &["upstream"],
        ),
        tool_def(
            "world_outbox",
            "List or commit/replay held Shadow-Internet outbound HTTP writes (POST/PUT/PATCH/DELETE) staged by a world, injecting host-brokered secrets on replay.",
            vec![
                ("world", str_prop("World name (default 'main')")),
                ("commit_id", int_prop("Optional staged_id to approve and replay live against upstream")),
            ],
            &[],
        ),
        // --- Stateless one-shot tools (100% backward-compatible) ---
        tool_def(
            "sandbox_exec",
            "Run a stateless one-shot shell command inside a fresh CoW-isolated Linux microVM. Syncs workspace into /workspace; optionally applies file changes back.",
            vec![
                ("command", str_prop("Shell command to execute inside /workspace")),
                ("workspace", str_prop("Optional host workspace directory override")),
                ("sync_workspace", bool_prop("Sync host workspace into /workspace (default true)")),
                ("apply_diff", bool_prop("Write modified/created/deleted files back to host workspace on exit 0 (default false)")),
            ],
            &["command"],
        ),
        tool_def(
            "sandbox_search",
            "Search files in the workspace using ripgrep (rg) inside an isolated Linux microVM.",
            vec![
                ("pattern", str_prop("Regex or literal pattern to pass to rg")),
                ("path", str_prop("Relative path inside workspace (default '.')")),
                ("workspace", str_prop("Optional host workspace directory override")),
            ],
            &["pattern"],
        ),
        tool_def(
            "sandbox_python",
            "Execute stateless one-shot Python code (with pre-warmed numpy np, pandas pd, sqlite3, duckdb CLI, json, csv, statistics, math, re, Path) inside an isolated Linux microVM.",
            vec![
                ("code", str_prop("Python script/expression to execute in /workspace")),
                ("workspace", str_prop("Optional host workspace directory override")),
                ("sync_workspace", bool_prop("Sync host workspace into /workspace (default true)")),
                ("apply_diff", bool_prop("Apply created/modified/deleted files back to host workspace on exit 0 (default false)")),
            ],
            &["code"],
        ),
        tool_def(
            "sandbox_read",
            "Read a file (with optional 1-based line range) or list directory entries inside /workspace inside an isolated Linux microVM.",
            vec![
                ("path", str_prop("Relative file or directory path inside /workspace (default '.')")),
                ("start_line", int_prop("1-based start line when reading a file (default 1)")),
                ("end_line", int_prop("1-based inclusive end line when reading a file (default start_line + 199)")),
                ("workspace", str_prop("Optional host workspace directory override")),
            ],
            &[],
        ),
        tool_def(
            "sandbox_edit",
            "Create, surgically replace text in, overwrite, or delete one or more files inside the isolated CoW microVM; previews diff by default or applies atomically when apply_diff=true.",
            vec![
                (
                    "edits",
                    obj(vec![
                        ("type", Json::Str("array".to_string())),
                        (
                            "items",
                            obj(vec![
                                ("type", Json::Str("object".to_string())),
                                (
                                    "properties",
                                    obj(vec![
                                        ("path", str_prop("Relative path inside /workspace")),
                                        ("content", str_prop("Full file content to write/create")),
                                        ("target", str_prop("Exact substring to replace inside existing file")),
                                        ("replacement", str_prop("Replacement string for target")),
                                        ("delete", bool_prop("Delete the file if true")),
                                    ]),
                                ),
                                ("required", Json::Arr(vec![Json::Str("path".to_string())])),
                            ]),
                        ),
                        ("description", Json::Str("List of file edits ({path, content} or {path, target, replacement} or {path, delete:true})".to_string())),
                    ]),
                ),
                ("apply_diff", bool_prop("Apply changes back to host workspace on exit 0 (default false)")),
                ("workspace", str_prop("Optional host workspace directory override")),
            ],
            &["edits"],
        ),
        tool_def(
            "sandbox_speculate",
            "Run multiple candidate commands sequentially in separate stateless CoW-isolated microVMs without touching host files.",
            vec![
                (
                    "commands",
                    obj(vec![
                        ("type", Json::Str("array".to_string())),
                        ("items", obj(vec![("type", Json::Str("string".to_string()))])),
                        ("description", Json::Str("List of candidate shell commands to evaluate speculatively".to_string())),
                    ]),
                ),
                ("workspace", str_prop("Optional host workspace directory override")),
            ],
            &["commands"],
        ),
        tool_def(
            "sandbox_web",
            "Fetch a web page or JSON API inside the isolated Linux microVM over the host-allowlisted SSRF-safe proxy, optionally stripping HTML to readable text.",
            vec![
                ("url", str_prop("HTTP/HTTPS URL to fetch")),
                ("extract_text", bool_prop("Strip HTML tags to plain text via Python html.parser (default true)")),
            ],
            &["url"],
        ),
    ])
}

fn shell_quote(s: &str) -> String {
    let mut out = String::from("'");
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn run_single_tool(
    mgr: &WorldManager,
    ws_dir: Option<&Path>,
    mode: u64,
    cmd: &[u8],
    sync_ws: bool,
    apply_diff: bool,
) -> Result<String, String> {
    let bundle = match (sync_ws, ws_dir) {
        (true, Some(dir)) => pack_workspace(dir, IN_BUNDLE_MAX)?,
        _ => Vec::new(),
    };
    let (out, ms, vm) = mgr.run_once(mode, cmd, &bundle)?;

    let changes = if apply_diff && out.exit_code == 0 {
        if let Some(dir) = ws_dir {
            apply_workspace_changes(dir, &bundle, &out)?
        } else {
            Vec::new()
        }
    } else if sync_ws && ws_dir.is_some() {
        compute_workspace_diff(&bundle, &out.files)
    } else {
        Vec::new()
    };

    let diff_lines: Vec<String> = changes
        .iter()
        .map(|(p, k)| format!("  [{k}] {p}"))
        .collect();
    let diff_block = if diff_lines.is_empty() {
        String::new()
    } else {
        format!(
            "\n--- workspace changes ({}) ---\n{}",
            if apply_diff && out.exit_code == 0 {
                "applied"
            } else {
                "preview only"
            },
            diff_lines.join("\n")
        )
    };

    let mut text = format!(
        "exit_code={}\ntime_ms={:.3} exits={} dirty_kib={}\n",
        out.exit_code,
        ms,
        vm.exits,
        vm.dirty_pages * host_page_kib() as u64,
    );
    if !out.stdout.is_empty() {
        text.push_str("--- stdout ---\n");
        text.push_str(&out.stdout);
        if !out.stdout.ends_with('\n') {
            text.push('\n');
        }
    }
    if !out.stderr.is_empty() {
        text.push_str("--- stderr ---\n");
        text.push_str(&out.stderr);
        if !out.stderr.ends_with('\n') {
            text.push('\n');
        }
    }
    text.push_str(&diff_block);
    Ok(text)
}

/// Files on the host that a tool changes: one call at a time, whatever its world.
const HOST_FILES: &str = "(host files)";

/// The worlds a tool call touches. Calls that share one run in order, others at the same time.
fn worlds_of(tool: &str, args: &Json) -> Vec<String> {
    let text = |k: &str| args.get(k).and_then(Json::as_str).map(str::to_string);
    let world = || text("world").unwrap_or_else(|| "main".to_string());
    match tool {
        "world_list" => Vec::new(),
        "world_fork" => std::iter::once(text("src_world").unwrap_or_else(|| "main".into())).chain(text("new_world")).collect(),
        "world_race" => {
            let branches = args.get("branches").and_then(Json::as_arr).unwrap_or_default();
            WorldManager::race_worlds(&world(), branches.iter().filter_map(|b| b.get("name")?.as_str()))
        }
        "world_apply" => vec![world(), HOST_FILES.to_string()],
        "sandbox_web" => vec!["__web_scratch".to_string()],
        t if t.starts_with("world_") => vec![world()],
        _ if args.get("apply_diff").and_then(Json::as_bool) == Some(true) => vec![HOST_FILES.to_string()],
        _ => Vec::new(),
    }
}

/// Take the place in line for a tool call, in the order calls arrive. Keep it until the answer
/// is out, then drop it: that finishes the work the call left (see `Ticket`).
pub fn line_up<'a>(mgr: &'a WorldManager, tool: &str, args: &Json) -> Ticket<'a> {
    let ticket = mgr.ticket(worlds_of(tool, args));
    if tool == "world_delete" && args.get("force").and_then(Json::as_bool) == Some(true) {
        mgr.doom(args.get("world").and_then(Json::as_str).unwrap_or(""));
    }
    ticket
}

/// `line_up` for a JSON-RPC message, if it calls a tool.
pub fn line_up_rpc<'a>(mgr: &'a WorldManager, req: &Json) -> Option<Ticket<'a>> {
    let params = req.get("params").filter(|_| req.get("method").and_then(Json::as_str) == Some("tools/call"))?;
    let none = obj(vec![]);
    Some(line_up(mgr, params.get("name").and_then(Json::as_str)?, params.get("arguments").unwrap_or(&none)))
}

fn handle_tool_call(
    mgr: &WorldManager,
    ticket: Option<&Ticket>,
    ws_dir: Option<&Path>,
    params: &Json,
) -> Result<Json, (i32, String)> {
    let name = params
        .get("name")
        .and_then(Json::as_str)
        .ok_or((-32602, "missing tool name".to_string()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| obj(vec![]));
    let ws_override = args.get("workspace").and_then(Json::as_str).map(Path::new);
    let eff_ws = ws_override.or(ws_dir);
    if let Some(t) = ticket {
        t.wait().map_err(|e| (-32000, e))?;
    }
    let worlds = worlds_of(name, &args);
    if name != "world_exec" {
        // Record what preview traffic changed before anything looks at these worlds.
        mgr.flush(&worlds).map_err(|e| (-32000, e))?;
    }

    let text = match name {
        "world_exec" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            if let Some(py) = args.get("python").and_then(Json::as_str) {
                mgr.exec_in_world(world, ws_override, MODE_PYTHON, py.as_bytes())
                    .map_err(|e| (-32000, e))?
            } else if let Some(cmd) = args.get("command").and_then(Json::as_str) {
                mgr.exec_in_world(world, ws_override, MODE_SHELL, cmd.as_bytes())
                    .map_err(|e| (-32000, e))?
            } else {
                return Err((-32602, "world_exec requires 'command' or 'python'".to_string()));
            }
        }
        "world_list" => mgr.list_worlds(),
        "world_delete" => {
            let world = args.get("world").and_then(Json::as_str).ok_or((-32602, "missing world".to_string()))?;
            mgr.delete_world(world).map_err(|e| (-32000, e))?
        }
        "world_checkpoint" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            let label = args
                .get("label")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing label".to_string()))?;
            mgr.checkpoint(world, label).map_err(|e| (-32000, e))?
        }
        "world_fork" => {
            let src = args.get("src_world").and_then(Json::as_str).unwrap_or("main");
            let dst = args
                .get("new_world")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing new_world".to_string()))?;
            let from = args.get("from_checkpoint").and_then(Json::as_str);
            mgr.fork_world(src, dst, from).map_err(|e| (-32000, e))?
        }
        "world_rewind" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            let target = args
                .get("target")
                .and_then(Json::as_str)
                .unwrap_or("last_good");
            mgr.rewind(world, target).map_err(|e| (-32000, e))?
        }
        "world_inspect_crash" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            let expr = args.get("expr").and_then(Json::as_str);
            mgr.inspect_crash(world, expr).map_err(|e| (-32000, e))?
        }
        "world_race" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            let verify = args
                .get("verify")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing verify command".to_string()))?;
            let arr = args
                .get("branches")
                .and_then(Json::as_arr)
                .ok_or((-32602, "missing branches array".to_string()))?;
            let mut branches = Vec::with_capacity(arr.len());
            for b in arr {
                let bname = b
                    .get("name")
                    .and_then(Json::as_str)
                    .ok_or((-32602, "branch missing name".to_string()))?;
                if let Some(py) = b.get("python").and_then(Json::as_str) {
                    branches.push((bname.to_string(), MODE_PYTHON, py.to_string()));
                } else if let Some(cmd) = b.get("command").and_then(Json::as_str) {
                    branches.push((bname.to_string(), MODE_SHELL, cmd.to_string()));
                } else {
                    return Err((
                        -32602,
                        format!("branch '{bname}' requires 'command' or 'python'"),
                    ));
                }
            }
            mgr.race_branches(world, ws_override, &branches, verify)
                .map_err(|e| (-32000, e))?
        }
        "world_diff" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            mgr.diff_world(world).map_err(|e| (-32000, e))?
        }
        "world_apply" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            mgr.apply_world(world, ws_override).map_err(|e| (-32000, e))?
        }
        "world_db" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            let up = args
                .get("upstream")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing upstream".to_string()))?;
            mgr.set_world_db(world, up).map_err(|e| (-32000, e))?
        }
        "world_outbox" => {
            let world = args.get("world").and_then(Json::as_str).unwrap_or("main");
            if let Some(cid) = args.get("commit_id").and_then(Json::as_i64) {
                mgr.commit_outbox(world, cid as u64)
                    .map_err(|e| (-32000, e))?
            } else {
                mgr.list_outbox(world).map_err(|e| (-32000, e))?
            }
        }
        // --- Stateless tools ---
        "sandbox_exec" => {
            let cmd = args
                .get("command")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing command".to_string()))?;
            let sync_ws = args.get("sync_workspace").and_then(Json::as_bool).unwrap_or(true);
            let apply_diff = args.get("apply_diff").and_then(Json::as_bool).unwrap_or(false);
            run_single_tool(mgr, eff_ws, MODE_SHELL, cmd.as_bytes(), sync_ws, apply_diff)
                .map_err(|e| (-32000, e))?
        }
        "sandbox_search" => {
            let pat = args
                .get("pattern")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing pattern".to_string()))?;
            let path = args.get("path").and_then(Json::as_str).unwrap_or(".");
            let cmd = format!("rg -n --no-heading -- {} {}", shell_quote(pat), shell_quote(path));
            run_single_tool(mgr, eff_ws, MODE_SHELL, cmd.as_bytes(), true, false)
                .map_err(|e| (-32000, e))?
        }
        "sandbox_python" => {
            let code = args
                .get("code")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing code".to_string()))?;
            let sync_ws = args.get("sync_workspace").and_then(Json::as_bool).unwrap_or(true);
            let apply_diff = args.get("apply_diff").and_then(Json::as_bool).unwrap_or(false);
            run_single_tool(mgr, eff_ws, MODE_PYTHON, code.as_bytes(), sync_ws, apply_diff)
                .map_err(|e| (-32000, e))?
        }
        "sandbox_read" => {
            let rel = args.get("path").and_then(Json::as_str).unwrap_or(".");
            let start = args.get("start_line").and_then(Json::as_i64).unwrap_or(1).max(1);
            let end = args.get("end_line").and_then(Json::as_i64).unwrap_or(start + 199).max(start);
            let py_code = format!(
                r#"
from pathlib import Path
root = Path("/workspace").resolve()
p = (root / {rel_json}).resolve()
if root not in p.parents and p != root:
    raise SystemExit("path escapes /workspace")
if p.is_dir():
    entries = sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name))
    for e in entries[:500]:
        kind = "dir " if e.is_dir() else f"{{e.stat().st_size:>8}}B"
        print(f"{{kind}} {{e.relative_to(root)}}")
elif p.is_file():
    lines = p.read_text("utf-8", "replace").splitlines()
    s, e = {start}, min({end}, len(lines))
    print(f"Showing lines {{s}}-{{e}} of {{len(lines)}}")
    for idx in range(s, e + 1):
        print(f"{{idx}}: {{lines[idx - 1]}}")
else:
    raise SystemExit(f"not found: {{p}}")
"#,
                rel_json = Json::Str(rel.to_string()).encode(),
            );
            run_single_tool(mgr, eff_ws, MODE_PYTHON, py_code.as_bytes(), true, false)
                .map_err(|e| (-32000, e))?
        }
        "sandbox_edit" => {
            let edits = args
                .get("edits")
                .and_then(Json::as_arr)
                .ok_or((-32602, "missing edits array".to_string()))?;
            let apply_diff = args.get("apply_diff").and_then(Json::as_bool).unwrap_or(false);
            let edits_json = Json::Arr(edits.to_vec()).encode();
            let py_code = format!(
                r#"
import json
from pathlib import Path
root = Path("/workspace").resolve()
edits = json.loads({edits_str})
for i, ed in enumerate(edits):
    rel = ed["path"]
    p = (root / rel).resolve()
    if root not in p.parents:
        raise SystemExit(f"edit #{{i}}: invalid path {{rel}}")
    if ed.get("delete"):
        if p.exists():
            p.unlink()
            print(f"deleted {{rel}}")
    elif "content" in ed and ed["content"] is not None:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(ed["content"], "utf-8")
        print(f"wrote {{rel}} ({{len(ed['content'])}} chars)")
    elif "target" in ed and "replacement" in ed:
        old = p.read_text("utf-8")
        tgt = ed["target"]
        if tgt not in old:
            raise SystemExit(f"edit #{{i}}: target not found in {{rel}}")
        p.write_text(old.replace(tgt, ed["replacement"], 1), "utf-8")
        print(f"patched {{rel}}")
    else:
        raise SystemExit(f"edit #{{i}}: specify content, target+replacement, or delete")
"#,
                edits_str = Json::Str(edits_json).encode(),
            );
            run_single_tool(mgr, eff_ws, MODE_PYTHON, py_code.as_bytes(), true, apply_diff)
                .map_err(|e| (-32000, e))?
        }
        "sandbox_speculate" => {
            let cmds = args
                .get("commands")
                .and_then(Json::as_arr)
                .ok_or((-32602, "missing commands array".to_string()))?;
            let bundle = match eff_ws {
                Some(dir) => pack_workspace(dir, IN_BUNDLE_MAX).map_err(|e| (-32000, e))?,
                None => Vec::new(),
            };
            let mut report = String::new();
            for (idx, item) in cmds.iter().enumerate() {
                let cmd = item
                    .as_str()
                    .ok_or((-32602, "command must be string".to_string()))?;
                let (out, ms, vm) = mgr.run_once(MODE_SHELL, cmd.as_bytes(), &bundle).map_err(|e| (-32000, e))?;
                let diff = if eff_ws.is_some() {
                    compute_workspace_diff(&bundle, &out.files)
                } else {
                    Vec::new()
                };
                report.push_str(&format!(
                    "=== branch #{idx}: rc={} time_ms={:.3} dirty_kib={} changed_files={} ===\n",
                    out.exit_code,
                    ms,
                    vm.dirty_pages * host_page_kib() as u64,
                    diff.len(),
                ));
                if !out.stdout.is_empty() {
                    report.push_str(&out.stdout);
                    if !out.stdout.ends_with('\n') {
                        report.push('\n');
                    }
                }
                if !out.stderr.is_empty() {
                    report.push_str("[stderr] ");
                    report.push_str(&out.stderr);
                    if !out.stderr.ends_with('\n') {
                        report.push('\n');
                    }
                }
            }
            report
        }
        "sandbox_web" => {
            let url = args
                .get("url")
                .and_then(Json::as_str)
                .ok_or((-32602, "missing url".to_string()))?;
            let extract = args.get("extract_text").and_then(Json::as_bool).unwrap_or(true);
            let py_code = format!(
                r#"
import urllib.request, html.parser, json
url = {url_json}
req = urllib.request.Request(url, headers={{"User-Agent": "pataka-agent/0.2"}})
with urllib.request.urlopen(req, timeout=8) as r:
    ctype = r.headers.get("Content-Type", "")
    raw = r.read(262144).decode("utf-8", "replace")
print(f"status={{r.status}} content_type={{ctype}} bytes={{len(raw)}}")
if {extract_flag} and "html" in ctype.lower():
    class P(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.skip = False
            self.out = []
        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style", "noscript"): self.skip = True
        def handle_endtag(self, tag):
            if tag in ("script", "style", "noscript"): self.skip = False
            if tag in ("p", "div", "br", "li", "h1", "h2", "h3", "tr"): self.out.append("\n")
        def handle_data(self, d):
            if not self.skip:
                t = " ".join(d.split())
                if t: self.out.append(t + " ")
    p = P(); p.feed(raw)
    print("".join(p.out).strip()[:16000])
else:
    print(raw[:16000])
"#,
                url_json = Json::Str(url.to_string()).encode(),
                extract_flag = if extract { "True" } else { "False" },
            );
            mgr.exec_in_world("__web_scratch", None, MODE_PYTHON, py_code.as_bytes())
                .map_err(|e| (-32000, e))?
        }
        other => return Err((-32601, format!("unknown tool: {other}"))),
    };
    // A turn is saved right after its reply. These are asked for to be kept, or rare: wait.
    let wait = matches!(name, "world_checkpoint" | "world_fork" | "world_rewind" | "world_race" | "world_db" | "world_delete")
        || name == "world_outbox" && args.get("commit_id").is_some();
    if wait {
        mgr.sync(&worlds).map_err(|e| (-32000, format!("{text}\nDone in memory, but not saved to disk: {e}")))?;
    }

    Ok(obj(vec![(
        "content",
        Json::Arr(vec![obj(vec![
            ("type", Json::Str("text".to_string())),
            ("text", Json::Str(text)),
        ])]),
    )]))
}

/// Handle one JSON-RPC message. Returns None for notifications (no `id`).
pub fn handle_jsonrpc(mgr: &WorldManager, ticket: Option<&Ticket>, ws_dir: Option<&Path>, req: &Json) -> Option<Json> {
    let id_val = req.get("id").cloned()?;
    let method = req.get("method").and_then(Json::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| obj(vec![]));
    let resp = match method {
        "initialize" => Ok(obj(vec![
            ("protocolVersion", Json::Str("2025-06-18".to_string())),
            ("capabilities", obj(vec![("tools", obj(vec![]))])),
            (
                "serverInfo",
                obj(vec![
                    ("name", Json::Str("pataka-mcp".to_string())),
                    ("version", Json::Str(env!("CARGO_PKG_VERSION").to_string())),
                ]),
            ),
        ])),
        "ping" => Ok(obj(vec![])),
        "tools/list" => Ok(obj(vec![("tools", tools_list())])),
        "tools/call" => handle_tool_call(mgr, ticket, ws_dir, &params),
        other => Err((-32601, format!("method not found: {other}"))),
    };
    Some(match resp {
        Ok(result) => obj(vec![
            ("jsonrpc", Json::Str("2.0".to_string())),
            ("id", id_val),
            ("result", result),
        ]),
        Err((code, msg)) => rpc_error(id_val, code, msg),
    })
}

pub fn rpc_error(id: Json, code: i32, msg: String) -> Json {
    obj(vec![
        ("jsonrpc", Json::Str("2.0".to_string())),
        ("id", id),
        (
            "error",
            obj(vec![("code", Json::Num(code as f64)), ("message", Json::Str(msg))]),
        ),
    ])
}

/// The tool list, for REST clients.
pub fn tools_json() -> Json {
    tools_list()
}

/// Run one tool and return its text, for REST clients.
pub fn call_tool_text(
    mgr: &WorldManager,
    ticket: &Ticket,
    ws_dir: Option<&Path>,
    name: &str,
    arguments: Json,
) -> Result<String, (i32, String)> {
    let params = obj(vec![("name", Json::Str(name.to_string())), ("arguments", arguments)]);
    let r = handle_tool_call(mgr, Some(ticket), ws_dir, &params)?;
    Ok(r
        .get("content")
        .and_then(Json::as_arr)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string())
}

/// Threads that answer requests; more than this many at once wait in the pipe.
const MAX_CALLS: usize = 256;

struct Stdio<'a> {
    mgr: &'a WorldManager,
    ws_dir: Option<&'a Path>,
    /// Held by the thread that waits for the next request.
    input: Mutex<io::Stdin>,
    output: Mutex<io::Stdout>,
    threads: AtomicUsize,
    /// Threads without a request.
    idle: AtomicUsize,
}

/// `pataka mcp`: one JSON-RPC message per line. Requests on different worlds are answered at
/// the same time, so answers may come in another order than the requests (they carry ids).
pub fn serve_mcp(mgr: &WorldManager, ws_dir: Option<&Path>) -> Result<(), String> {
    let io = Stdio {
        mgr,
        ws_dir,
        input: Mutex::new(io::stdin()),
        output: Mutex::new(io::stdout()),
        threads: AtomicUsize::new(1),
        idle: AtomicUsize::new(1),
    };
    let r = std::thread::scope(|s| io.answer(s));
    mgr.close(None);
    r
}

impl Stdio<'_> {
    /// Read requests and answer them until the input ends, with help from as many more threads
    /// as there are requests under way.
    fn answer<'s>(&'s self, scope: &'s Scope<'s, '_>) -> Result<(), String> {
        loop {
            let input = self.input.lock().unwrap();
            let mut line = String::new();
            while line.trim().is_empty() {
                line.clear();
                if input.read_line(&mut line).map_err(|e| format!("stdin: {e}"))? == 0 {
                    return Ok(());
                }
            }
            let req = json::parse(line.trim());
            // The place in line is taken before the next request is read.
            let ticket = req.as_ref().ok().and_then(|r| line_up_rpc(self.mgr, r));
            if self.idle.fetch_sub(1, SeqCst) == 1 && self.threads.load(SeqCst) < MAX_CALLS {
                self.threads.fetch_add(1, SeqCst);
                self.idle.fetch_add(1, SeqCst);
                scope.spawn(|| self.answer(scope));
            }
            drop(input);
            let reply = match req {
                Ok(r) => handle_jsonrpc(self.mgr, ticket.as_ref(), self.ws_dir, &r),
                Err(e) => Some(rpc_error(Json::Null, -32700, e)),
            };
            if let Some(r) = reply {
                let mut out = self.output.lock().unwrap();
                writeln!(out, "{}", r.encode()).and_then(|()| out.flush()).map_err(|e| format!("stdout: {e}"))?;
            }
            // The reply is out: take the checkpoint while the agent reads it.
            drop(ticket);
            self.idle.fetch_add(1, SeqCst);
        }
    }
}
