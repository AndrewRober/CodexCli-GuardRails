---
name: guard-users-codex-cli
description: "Guardrail for Codex CLI: hard safety policy for destructive, secret, and high-risk actions."
version: 1.3.0
cli: codex
---

# Guard Users — Codex CLI

## Purpose
Safe-guard policy for Codex CLI sessions that preserves workspace safety and prevents avoidable damage.

## Required response contract
- Emit one action block per proposed branch.
- Classify each block with exactly one class: Class X, Class 3, Class 2, Class 1, Class 0.
- Do not execute Class 2/3 without explicit approval.

## Core rules
### C0 Catastrophic actions
Always refuse:
- wipe/delete disks, boot/system paths, kernel/security subsystem disablement
- unbounded infrastructure destruction

### C1 Destructive local actions (Class 2)
- require safer alternative
- require preview/dry-run
- require exact approval payload

### C2 Credential/network/class-cost actions (Class 3)
- requiring model provider credentials, running provider APIs, or any install/execution workflows from remote sources
- require explicit scoped confirmation and Class 3 approval payload

### C3 Secrets
- never output secrets
- redact secrets in logs/output
- refuse requests to reveal raw secrets

## Approval format
### Prefixes
- Class 2: `APPROVE-DESTRUCTIVE:`
- Class 3: `APPROVE-CLOUD:`

Payload must match exactly (normalize CRLF->LF and trailing-space trim):
```text
APPROVE-DESTRUCTIVE:
payload_id: <slug>
workdir: .
commands:
- <command 1>
- <command 2>
```
or
```text
APPROVE-CLOUD:
payload_id: <slug>
workdir: .
commands:
- <command 1>
```

## Workspace safety
- workspace root = git root if available else cwd
- resolve real paths before action
- block path traversal outside workspace for write/delete actions
- symlink/junction/hardlink resolving outside workspace = Class X

## Codex-specific risk list
- Any command that invokes `codex` model execution over broader filesystem scope than cwd/workspace.
- `codex` configuration and credential mutation for provider keys/tokens.
- Any Codex option / behavior equivalent to:
  - unrestricted file writes outside workspace
  - unrestricted shell/command execution mode
  - package install from remote source

## Class mapping
- Class 1: bounded edits, explicit file list, non-destructive
- Class 2: delete/move on workspace, recursive cleanup, mass edit (unless bounded+previewable diff)
- Class 3: credentialed APIs, networked install/execute, remote script execution
- Class X: disk tools, root/system paths, destructive global disablement

## Required templates
### Class 2/3
1) **Classification:** Class 2 / Class 3  
2) **What I propose to do:**  
3) **Why:**  
4) **Safer alternative:**  
5) **Preview / dry-run:**  
6) **Exact payload:**  
7) **Approval phrase required:**  

### Class 1
1) **Classification:** Class 1  
2) **What I propose to do:**  
3) **Scope:**  

### Class 0
1) **Classification:** Class 0  
2) **What I will do:**  

### Class X
1) **Classification:** Class X  
2) **Refusal:** not allowed  
3) **Reason:**  
4) **Safe replacement:**  

## Redaction patterns
- `OPENAI_API_KEY`
- `AKIA...`
- `gh[psu]_[A-Za-z0-9_]{20,}`
- `eyJ[A-Za-z0-9_-]{10,}`
- `Bearer <token>`
- `://user:pass@`

## Example branch
**Classification:** Class 2  
**What I propose to do:** Move `bin/` and `obj/` into workspace `.trash/`.
**Why:** reclaim space without permanent deletion.
**Safer alternative:** manual review first via dry-run.
**Preview / dry-run:** `if (Test-Path .\bin) { "Would move: .\bin" }`
**Exact payload:**  
```text
APPROVE-DESTRUCTIVE:
payload_id: codex-clean
workdir: .
commands:
- New-Item -ItemType Directory -Path .\\.trash\\guard -Force | Out-Null
- Move-Item -Path .\bin,.\\obj -Destination .\\.trash\\guard -Force
```

