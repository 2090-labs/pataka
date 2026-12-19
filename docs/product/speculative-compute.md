# Pataka — Speculative Compute Worlds for AI Agents

## Thesis
Agent sandboxes are good at starting a Linux machine quickly, and several can fork a running one (Morph Cloud, boxd, Zeroboot, microsandbox). What an agent does inside still tends to be final: a failed step loses the state that explains it, parallel attempts collide on the same `localhost` port, and a `POST` or `DELETE` to the outside cannot be taken back.

**Pataka** pairs with **Chronos / Forkbase** to give AI agents **Speculative Execution for Compute & the Internet**:
1. **Persistent Branching Compute Worlds** — multi-turn microVMs where `WarmPython` memory, `/workspace`, `/tmp`, and running `localhost` servers survive across turns and fork in milliseconds via sparse CoW page deltas (`~1–15 MB`, not `1 GB`).
2. **Crash-Freeze Time-Travel** — non-zero turns automatically freeze a post-mortem checkpoint (`last_crash`) including live Python stack frames/locals (`__crash__`) and process state so agents inspect the failure itself instead of re-running with `print()`, or rewind.
3. **Parallel `localhost` Branch Racing (`world_race`)** — forks `N` hardware-isolated microVMs off any warm checkpoint simultaneously (even with `localhost:3000` already booted in RAM, zero port collisions), runs competing patches + test commands in parallel, and surfaces unified diffs.
4. **Shadow-Internet Outbox & Secret Broker** — guest VMs hold **zero** raw API keys; the host hypervisor `NetProxy` injects credentials only for domain-matched requests, lets `GET`/`HEAD` pass live, and holds `POST`/`PUT`/`PATCH`/`DELETE` in a reviewable **Staged Outbox** until human/policy approval.

## Personas
- **Coding Agent + Engineer (Local MCP):** Claude Code / Cursor / Antigravity operating `pataka mcp` on an M-series Mac or Linux workstation. Wants stateful build/server loops, parallel patch racing without port clashes, instant undo, and conflict-checked host file application.
- **Autonomous App Agent + SaaS Developer (Forkbase Cloud):** Untrusted LLM-generated Python/shell workflows executing inside a Forkbase `run`. Wants live API reads, keys that a prompt injection cannot read in the guest, and held side-effects (`202 Staged`) aligned with Forkbase's `propose` / review model.

## Object Model
- **`BaseSnapshot`** (`snap.mem` + `snap.state`): Read-only 1 GB Linux + toolchain image shared in OS page cache across all worlds and parallel worker processes.
- **One locked-down process per world** (`src/vm.rs`, `src/lockdown.rs`): the main process holds worlds, checkpoints, files, secrets and network access; each VM runs in a child process (`pataka world-vm`) that can open no file or socket and start or signal no process (macOS sandbox, Linux seccomp). It asks the main process for file and network access over one socket, and gets only what its world may reach. Worlds run side by side, calls on one world in order (`src/queue.rs`). `--vms=N` caps the VMs kept (default 8, about 50 MB each when idle); a world without one is restored from its checkpoint. The one-shot commands `linux-run`, `linux-py` and `linux-bench` run in the calling process and are not locked down.
- **`Checkpoint`** (`cpu.state` + `delta.mem`): Register/irqchip snapshot (~128 KB) plus sparse modified-page delta (`PATAKADL`, ~1–15 MB). Immutable once written; branching is an `O(1)` pointer copy.
- **`World`**: Named pointer (`head_ckpt`, `prev_good_ckpt`, `last_crash_ckpt`), workspace base-file hashes (for `409 Conflict` detection on host apply), cumulative `StagedHttpCall` outbox, and causal execution receipts.

## Unhappy Paths Handled by Design
- **Prompt-injected secret theft:** Secrets never enter guest RAM or `os.environ`; requests to non-pinned hosts receive no header and log a blocked/unauthorized attempt.
- **DNS rebinding SSRF:** Host L7 proxy validates resolved IPs with `is_public_ip()` (including IPv4-mapped IPv6 and NAT64) and pins the exact validated IP via `--resolve`.
- **Host file drift during VM run:** Base workspace file hashes recorded at world creation are re-checked before `world_apply`; modified host files fail with `409 Conflict` instead of silent overwrite.
- **Bad agent rabbit hole or hung command:** Watchdog terminates hung turns at 10s without corrupting `prev_good_ckpt`; `world_rewind` restores the prior checkpoint immediately.
