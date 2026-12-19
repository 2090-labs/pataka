# Changelog

## 0.1.0-beta.1

The first public beta, for Apple silicon Macs and x86-64 Linux with KVM.

- Worlds: Linux microVMs that keep their memory, files and servers between turns, and can be
  checkpointed, forked, rewound, raced against each other and saved to disk.
- A crash keeps a checkpoint of the moment it happened, with Python's frames and variables.
- Outgoing writes can be held for a person, and secrets stay outside the guest.
- Changes to your files are shown as a diff and applied only when asked.
- MCP over stdin or HTTP, a REST API, previews of servers inside worlds, and guests built from
  container images or Dockerfiles.
- Every world's virtual machine runs in a locked-down process of its own.
