# Project memory — pointer

**This file is committed on purpose.** The harness injects it at session start, so it must
carry the one instruction that matters: where the durable record actually lives.

## Read this first

The durable, shared, versioned record is:

    Conxian/.github-private → memory/AGENT_MEMORY.md

Read it before starting work. Write anything worth keeping **there, in the same session**.

Everything else under `.openhands/` is a throwaway cache with no git history — the sandbox is
recycled between sessions, so anything left only in this directory is one reset away from gone.

## A bare sandbox is not a blocker

Install what the scope needs; do not file an issue about a missing compiler. The exact commands
(Rust 1.100.0, the apt set the Rust workspaces need, Node 26.14.0) and measured build times are in
`AGENT_MEMORY.md` under "Toolchain bootstrap". Or run `scripts/agent_bootstrap.sh` from
`.github-private`.

## Rules carried from the canonical record

- Never delete — supersede with a date and keep the old value visible.
- Never prune a line because it looks stale.
- Date and cite every measurement; mark unverified recollection as `recollection`.
- A 2026-11-28 summary of that index destroyed 59 KB of unrecoverable context. Do not repeat it.
