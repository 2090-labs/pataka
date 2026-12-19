# Security

Pataka is a beta. It has had no outside security review and no fuzzing.

Please report a vulnerability privately, through **Report a vulnerability** on this repository's
[Security tab](https://github.com/2090-labs/pataka/security), not in a public issue. Fixes go into the
newest release only.

## What stands between an agent and your machine

1. **A virtual machine per world**, on Apple's Hypervisor framework or Linux KVM.
2. **A locked-down process per virtual machine.** It can open no file or socket and can start or signal
   no process (macOS sandbox, Linux seccomp). It asks the main process for files and network, and gets
   only what its world may reach.
3. **Checks in the main process**: the allowed hosts, private addresses refused, writes held with
   `--shadow-net`, secrets added outside the guest, and file changes applied only when asked.

## What to know

- A guest that breaks out of its virtual machine still holds that machine's handle to the kernel, and
  can ask for whatever its own world may reach.
- `pataka linux-run`, `linux-py` and `linux-bench` run the virtual machine in the calling process,
  without the lockdown. They are for trying things out.
- `--secret` takes the secret on the command line, where other programs of yours can see it.
- Saved worlds (`--state`) hold the guest's memory, unencrypted.
- Previews have no login and listen on localhost only.
