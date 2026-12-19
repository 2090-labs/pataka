//! `pataka serve`: MCP over Streamable HTTP (JSON or SSE replies) plus a small REST API,
//! on one listening socket.
//!
//! Every connection has a thread that runs its own calls. Calls on different worlds run at the
//! same time, calls on one world in order (see `queue.rs`).
//!
//! Routes:
//!   POST /mcp                    JSON-RPC (MCP). `Accept: text/event-stream` gets an SSE reply.
//!   GET  /mcp                    405 (no server-initiated stream).
//!   GET  /health                 {"ok":true,...}
//!   GET  /v1/tools               tool list
//!   POST /v1/tools/{name}        body = tool arguments; reply {"ok","text"}
//!   GET  /v1/worlds              worlds with head, turns, tags
//!   POST /v1/worlds/{w}/exec     {"command"|"python"}  (also checkpoint, fork, rewind, delete,
//!                                diff, apply, outbox, inspect_crash: same body as the tool)
//!
//! Binds 127.0.0.1 unless told otherwise. `--token` requires `Authorization: Bearer <token>`.
//! Requests carrying an `Origin` header that is not localhost are refused (DNS rebinding).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use crate::json::{self, obj, Json};
use crate::mcp::{call_tool_text, handle_jsonrpc, line_up, line_up_rpc, rpc_error, tools_json};
use crate::net_proxy::SecretRule;
use crate::preview::Previews;
use crate::world::WorldManager;

const MAX_BODY: usize = 16 << 20;

pub struct ServeConfig {
    pub snap_dir: PathBuf,
    pub ws_dir: Option<PathBuf>,
    pub allow_net: String,
    pub shadow_net: bool,
    pub secrets: Vec<SecretRule>,
    pub listen: String,
    pub token: Option<String>,
    /// Address of the branch preview router (`preview.rs`).
    pub preview: Option<String>,
    /// Database for the main world (see `WorldManager::set_world_db`).
    pub db: Option<String>,
    /// Folder worlds are saved in, so they survive a restart (see `store.rs`).
    pub state: Option<PathBuf>,
    /// How many VMs worlds may have at once.
    pub vms: usize,
}

/// What every connection needs.
struct Server {
    mgr: Arc<WorldManager>,
    ws_dir: Option<PathBuf>,
    token: Option<String>,
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn serve(cfg: ServeConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.listen).map_err(|e| format!("bind {}: {e}", cfg.listen))?;
    // Signals are blocked before any other thread starts, so that all of them inherit that.
    let signals = cfg.state.is_some().then(block_signals);
    let mgr = Arc::new(WorldManager::open(&cfg.snap_dir, cfg.ws_dir.as_deref(), &cfg.allow_net, cfg.shadow_net, cfg.secrets, cfg.vms)?);
    if let Some(d) = &cfg.state {
        mgr.use_state(d)?;
    }
    if let Some(d) = &cfg.db {
        mgr.set_main_db(d)?;
    }
    if let Some(set) = signals {
        save_on_signal(set, Arc::clone(&mgr));
    }

    eprintln!("pataka serve: listening on http://{} (MCP at /mcp, REST at /v1)", cfg.listen);
    match &cfg.state {
        Some(d) => eprintln!("pataka serve: worlds are saved in {}", d.display()),
        None => eprintln!("pataka serve: worlds are kept in memory only; --state=DIR saves them"),
    }
    if let Some(addr) = &cfg.preview {
        match TcpListener::bind(addr) {
            Ok(l) => {
                let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
                eprintln!("pataka serve: previews on http://<world>.pataka.localhost:{port}");
                let previews = Previews::new(Arc::clone(&mgr));
                thread::spawn(move || previews.listen(l));
            }
            Err(e) => eprintln!("pataka serve: no previews, bind {addr}: {e}"),
        }
    }
    let server = Arc::new(Server { mgr, ws_dir: cfg.ws_dir, token: cfg.token.map(|t| format!("Bearer {t}")) });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let server = Arc::clone(&server);
        let _ = thread::Builder::new().name("pataka-http".into()).spawn(move || {
            let _ = handle_conn(stream, &server);
        });
    }
    Ok(())
}

extern "C" {
    fn sigemptyset(set: *mut u64) -> i32;
    fn sigaddset(set: *mut u64, sig: i32) -> i32;
    fn pthread_sigmask(how: i32, set: *const u64, old: *mut u64) -> i32;
    fn sigwait(set: *const u64, sig: *mut i32) -> i32;
}

/// At least as large as any sigset_t.
type SignalSet = [u64; 16];

/// Keep SIGINT and SIGTERM from ending this thread and those started from now on.
fn block_signals() -> SignalSet {
    const SIG_BLOCK: i32 = if cfg!(target_os = "macos") { 1 } else { 0 };
    let mut set = [0u64; 16];
    unsafe {
        sigemptyset(set.as_mut_ptr());
        sigaddset(set.as_mut_ptr(), 2); // SIGINT
        sigaddset(set.as_mut_ptr(), 15); // SIGTERM
        pthread_sigmask(SIG_BLOCK, set.as_ptr(), std::ptr::null_mut());
    }
    set
}

/// On SIGTERM or SIGINT, let running turns end and save the worlds before exiting. A turn
/// that takes longer than 9 s is lost; the turns before it are saved already.
fn save_on_signal(set: SignalSet, mgr: Arc<WorldManager>) {
    thread::spawn(move || {
        let mut sig = 0;
        while unsafe { sigwait(set.as_ptr(), &mut sig) } != 0 {}
        let (done, wait) = mpsc::channel();
        thread::spawn(move || {
            mgr.close(Some(Instant::now() + Duration::from_secs(9)));
            let _ = done.send(());
        });
        let _ = wait.recv_timeout(Duration::from_secs(15));
        std::process::exit(0);
    });
}

fn read_request(r: &mut BufReader<TcpStream>) -> Result<Option<Request>, String> {
    let mut line = String::new();
    if r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).map_err(|e| e.to_string())? == 0 {
            return Ok(None);
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if headers.len() > 100 {
            return Err("too many headers".into());
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let len = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        return Err("body too large".into());
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(Some(Request { method, path, headers, body }))
}

fn respond(w: &mut TcpStream, status: &str, ctype: &str, extra: &[(&str, &str)], body: &[u8]) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes())?;
    w.write_all(body)?;
    w.flush()
}

fn json_reply(w: &mut TcpStream, status: &str, j: &Json) -> std::io::Result<()> {
    respond(w, status, "application/json", &[], j.encode().as_bytes())
}

fn origin_ok(origin: Option<&str>) -> bool {
    match origin {
        None => true,
        Some(o) => {
            let host = o.split("://").nth(1).unwrap_or(o);
            let host = host.split('/').next().unwrap_or(host);
            let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
            host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host.ends_with(".localhost")
        }
    }
}

fn handle_conn(stream: TcpStream, server: &Server) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut w = stream.try_clone().map_err(|e| e.to_string())?;
    let mut r = BufReader::new(stream);
    loop {
        let req = match read_request(&mut r) {
            Ok(Some(q)) => q,
            Ok(None) => return Ok(()),
            Err(e) => {
                let _ = respond(&mut w, "400 Bad Request", "text/plain", &[], e.as_bytes());
                return Ok(());
            }
        };
        let close = req.header("connection").map_or(false, |c| c.eq_ignore_ascii_case("close"));
        route(&req, &mut w, server).map_err(|e| e.to_string())?;
        if close {
            return Ok(());
        }
    }
}

fn route(req: &Request, w: &mut TcpStream, server: &Server) -> std::io::Result<()> {
    if !origin_ok(req.header("origin")) {
        return respond(w, "403 Forbidden", "text/plain", &[], b"origin not allowed");
    }
    let path = req.path.split('?').next().unwrap_or("/");
    if path == "/health" {
        return json_reply(w, "200 OK", &obj(vec![("ok", Json::Bool(true)), ("version", Json::Str(env!("CARGO_PKG_VERSION").into()))]));
    }
    if let Some(t) = server.token.as_deref() {
        if req.header("authorization") != Some(t) {
            return respond(w, "401 Unauthorized", "text/plain", &[("WWW-Authenticate", "Bearer")], b"missing or wrong bearer token");
        }
    }
    let body_json = || -> Result<Json, String> {
        if req.body.is_empty() {
            return Ok(obj(vec![]));
        }
        json::parse(std::str::from_utf8(&req.body).map_err(|e| e.to_string())?)
    };
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (req.method.as_str(), segs.as_slice()) {
        ("POST", ["mcp"]) => {
            let msg = match body_json() {
                Ok(j) => j,
                Err(e) => return json_reply(w, "400 Bad Request", &rpc_error(Json::Null, -32700, e)),
            };
            let ticket = line_up_rpc(&server.mgr, &msg);
            // (`ticket` is dropped after the answer is out.)
            let reply = handle_jsonrpc(&server.mgr, ticket.as_ref(), server.ws_dir.as_deref(), &msg);
            let Some(reply) = reply else {
                return respond(w, "202 Accepted", "text/plain", &[], b"");
            };
            let sse = req.header("accept").map_or(false, |a| a.contains("text/event-stream") && !a.contains("application/json"));
            if sse {
                let body = format!("event: message\ndata: {}\n\n", reply.encode());
                respond(w, "200 OK", "text/event-stream", &[("Cache-Control", "no-cache")], body.as_bytes())
            } else {
                json_reply(w, "200 OK", &reply)
            }
        }
        ("GET", ["mcp"]) | ("DELETE", ["mcp"]) => {
            respond(w, "405 Method Not Allowed", "text/plain", &[("Allow", "POST")], b"")
        }
        ("GET", ["v1", "tools"]) => json_reply(w, "200 OK", &obj(vec![("tools", tools_json())])),
        ("GET", ["v1", "worlds"]) => {
            let mgr = &server.mgr;
            let (n, bytes) = mgr.store_stats();
            json_reply(w, "200 OK", &obj(vec![
                ("worlds", mgr.worlds_json()),
                ("checkpoints", Json::Num(n as f64)),
                ("stored_kib", Json::Num((bytes / 1024) as f64)),
                ("vms", Json::Num(mgr.live_vms() as f64)),
                ("state_dir", mgr.state().map_or(Json::Null, |(d, _)| Json::Str(d.to_string_lossy().into_owned()))),
                ("save_error", mgr.state().and_then(|(_, e)| e).map_or(Json::Null, Json::Str)),
            ]))
        }
        ("POST", ["v1", "tools", name]) => run_tool(w, server, name, body_json()),
        ("POST", ["v1", "worlds", world, action]) => {
            // `main/fix-a` is written main%2Ffix-a here.
            let world = &world.replace("%2F", "/").replace("%2f", "/");
            let tool = match *action {
                "exec" => "world_exec",
                "checkpoint" => "world_checkpoint",
                "rewind" => "world_rewind",
                "diff" => "world_diff",
                "apply" => "world_apply",
                "outbox" => "world_outbox",
                "inspect_crash" => "world_inspect_crash",
                "race" => "world_race",
                "fork" => "world_fork",
                "db" => "world_db",
                "delete" => "world_delete",
                _ => return respond(w, "404 Not Found", "text/plain", &[], b"unknown world action"),
            };
            let args = body_json().map(|j| {
                let mut m = match j {
                    Json::Obj(m) => m,
                    _ => Default::default(),
                };
                let key = if tool == "world_fork" { "src_world" } else { "world" };
                m.insert(key.to_string(), Json::Str(world.to_string()));
                Json::Obj(m)
            });
            run_tool(w, server, tool, args)
        }
        _ => respond(w, "404 Not Found", "text/plain", &[], b"not found"),
    }
}

fn run_tool(w: &mut TcpStream, server: &Server, name: &str, args: Result<Json, String>) -> std::io::Result<()> {
    let args = match args {
        Ok(a) => a,
        Err(e) => return json_reply(w, "400 Bad Request", &obj(vec![("ok", Json::Bool(false)), ("error", Json::Str(e))])),
    };
    let t0 = Instant::now();
    let ticket = line_up(&server.mgr, name, &args);
    let wall = |t: Instant| Json::Num((t.elapsed().as_secs_f64() * 1e6).round() / 1e3);
    match call_tool_text(&server.mgr, &ticket, server.ws_dir.as_deref(), name, args) {
        Ok(text) => json_reply(w, "200 OK", &obj(vec![("ok", Json::Bool(true)), ("text", Json::Str(text)), ("wall_ms", wall(t0))])),
        Err((code, msg)) => {
            let status = if code == -32602 || code == -32601 { "400 Bad Request" } else { "422 Unprocessable Entity" };
            json_reply(w, status, &obj(vec![("ok", Json::Bool(false)), ("error", Json::Str(msg)), ("code", Json::Num(code as f64))]))
        }
    }
}

