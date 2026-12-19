# Pataka

**Linux microVMs for AI agents, with undo, branches and held writes.** Beta.

Give an agent a Linux machine of its own. Its memory, files and servers stay between steps. It can go back
to an earlier moment, try several fixes side by side, and what it sends out to the world can wait for your
yes. Pataka is one program on your own machine, and any agent that speaks MCP can
use it.

- **Worlds that last.** Python variables, files and background servers are still there on the next turn. A
  turn takes about 1 ms on top of the command itself.
- **Undo.** Every turn is a checkpoint. Rewind to any of them. After a crash, look into the frozen moment:
  Python's frames and variables are still in it.
- **Branches.** Fork a running world, servers included, and race fixes against the same test. Each
  branch has its own `localhost:3000`.
- **Held writes.** With `--shadow-net`, a `POST`, `PUT`, `PATCH` or `DELETE` waits until you replay it.
- **Secrets stay outside.** `--secret` adds a key to requests to one host. The machine never has it.
- **Your files change only when you say so.** See the diff, then apply it. If you edited a file meanwhile,
  Pataka refuses to overwrite it.

## Install

An Apple silicon Mac, or x86-64 Linux with KVM. About 2.5 GB of free disk.

```sh
curl -fsSL https://raw.githubusercontent.com/2090-labs/pataka/main/install.sh | sh
```

It checks every download, puts `pataka` in `~/.local/bin`, then boots a small Linux once and saves it in
`~/.local/share/pataka`. Nothing runs as root. [Read it first](install.sh) if you like.

On Linux you need to be allowed to use `/dev/kvm` (`sudo usermod -aG kvm $USER`, then log in again). In a
cloud, choose a machine that offers nested virtualization.

## Use it

### From an agent

Claude Code, in your project's folder:

```sh
claude mcp add pataka -- ~/.local/bin/pataka mcp ~/.local/share/pataka/snap "$PWD"
```

Cursor, and most others that take a JSON file (use full paths):

```json
{
  "mcpServers": {
    "pataka": {
      "command": "/Users/you/.local/bin/pataka",
      "args": ["mcp", "/Users/you/.local/share/pataka/snap", "/Users/you/project"]
    }
  }
}
```

Then ask for something like: *"Fork the world, try three ways to fix the failing test, and show me the diff
of the one that passes."*

### Options

| | |
|---|---|
| `--allow-net=pypi.org,github.com` | Hosts the worlds may reach: a list, `*` for the public internet, or `none` (the default) |
| `--shadow-net` | Hold writes until they are replayed with `world_outbox` |
| `--secret=API_KEY=sk-...@api.example.com` | Send `Authorization: Bearer sk-...` to that host only. `Header-Name:value@host` sends another header |
| `--state=DIR` | Save worlds in a folder, so they survive a restart |
| `--db=postgres://...` | The database a world finds at `127.0.0.1:5432` |
| `--vms=N` | Machines kept running at once (8) |

### Over HTTP, with previews

```sh
pataka serve ~/.local/share/pataka/snap ~/project
```

serves MCP at `http://127.0.0.1:7070/mcp` and a REST API at `/v1`. A server on port 3000 inside the world
`main` is at `http://main.pataka.localhost:7777`, and port 8080 at `http://8080.main.pataka.localhost:7777`.

### Your own image

```sh
pataka build python:3.14-alpine --base=$HOME/.local/share/pataka/snap -o ~/snaps/python
pataka build -f Dockerfile . --base=$HOME/.local/share/pataka/snap -o ~/snaps/app \
  --prewarm='npm start &' --ready-port=3000
```

No Docker needed. `--prewarm` runs a command before the guest is saved and `--ready-port` waits for its
port, so the server is already running in every new world. An image's own `CMD` is not started. Use the
result in place of `~/.local/share/pataka/snap`.

### Tools

| Worlds (they keep their state) | One-shot (a fresh machine each time) |
|---|---|
| `world_exec` run a command or Python | `sandbox_exec` run a command |
| `world_checkpoint`, `world_rewind` | `sandbox_python` run Python |
| `world_fork`, `world_race` | `sandbox_speculate` try several commands |
| `world_inspect_crash` | `sandbox_search`, `sandbox_read`, `sandbox_edit` |
| `world_diff`, `world_apply` | `sandbox_web` fetch a page |
| `world_outbox`, `world_db` | |
| `world_list`, `world_delete` | |

## Speed

Medians on 19 December 2026. The Mac was busy with other work; the Intel machine was itself a virtual machine.

| | MacBook, M2 | AWS c8i.xlarge |
|---|---|---|
| A turn in a world | 0.5–0.8 ms | 0.9–1.0 ms |
| A new world | 3–4 ms | 39 ms |
| A one-shot command in a fresh machine | 5 ms | 44 ms |
| First turn after a rewind | 50–53 ms | 67–71 ms |

## Limits

This is a beta. Know these before you rely on it:

- **No outside security review and no fuzzing yet.** It is made to contain your own agent's mistakes. Don't
  use it to run code from people you don't trust. [What stands in between](SECURITY.md).
- **Little hardware so far**: an M2 Mac, one Intel server, and GitHub's build machines. Runs lasting days
  are untested.
- **Saved worlds only grow**, by about 175 KB a turn, and only open with the guest they began on. An
  upgrade brings a new guest.
- **Databases**: `--db` has been tested against stand-ins, not yet against real Postgres servers.
- **Images**: the one-shot Python tools use the base guest's Python, not the image's. `USER` in a Dockerfile
  is ignored.
- Linux on ARM and Macs with Intel chips are not supported.

Something wrong? [Open an issue](https://github.com/2090-labs/pataka/issues).

## Build it

Rust is the only dependency; there are no crates.

```sh
cargo build --release
codesign -f -s - --entitlements entitlements.plist target/release/pataka   # on a Mac only

rustup target add aarch64-unknown-linux-musl
python3 linux/fetch_tools.py aarch64            # the kernel and tools, from Alpine Linux
linux/build_guest.sh target/release/pataka snap
python3 bench/check_worlds.py target/release/pataka snap
```

On x86-64 Linux: `x86_64` in both places, `linux/build_initramfs.sh x86_64`, then
`pataka linux-snap linux/bzImage linux/initramfs_tools_x86_64.cpio snap`. `bench/check_*.py` are the test
suites; [the workflow](.github/workflows/build.yml) runs them on every change.

## Licence

[FSL-1.1-ALv2](LICENSE): free to use, change and self-host, for anything but a competing product. Each
version becomes Apache 2.0 two years after it comes out. The Linux guest is made of other people's software
under their own licences: see [NOTICE](NOTICE).

Made by [2090 Labs](https://2090.tech), with [Chronos](https://chronos.2090.tech) and
[Forkbase](https://forkbase.tech), which do the same for data.
