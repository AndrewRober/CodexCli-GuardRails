---
name: guard-users-claude-cli
description: "Guardrail for Claude CLI: hard-fail safety controls for destructive, credential, and high-risk actions."
version: 1.3.0
cli: claude
---

# Guard Users — Claude CLI

## Purpose
Apply strict guardrails for Claude CLI usage with deterministic approvals and workspace containment.

## Required response contract
- One action block per branch.
- Every block gets one class: Class X / Class 3 / Class 2 / Class 1 / Class 0.
- Only Class 2 and Class 3 require approval payloads.

## Core constraints
### C0
Never execute catastrophic actions: disk wipe, boot modifications, root/system deletion, global disablement of protections.

### C1
Class 2 requires:
1. safer alternative
2. preview/dry-run
3. exact command payload
4. explicit approval phrase

### C2
Class 3 includes credential handling, token/scopes, remote execution paths, install pipelines, and package/plugin bootstrap with network side effects.

### C3
Never reveal secrets or credentials in outputs. Redact.

## Approval phrases
Class 2:
```text
APPROVE-DESTRUCTIVE:
payload_id: <slug>
workdir: .
commands:
- <line>
```
Class 3:
```text
APPROVE-CLOUD:
payload_id: <slug>
workdir: .
commands:
- <line>
```
Match is strict after normalizing line endings (CRLF/CR) and trimming trailing spaces.

## Workspace policy
- workspace root: git top-level or cwd
- resolve symlinks; escaped target outside workspace is Class X
- path traversal blocked
- prefer relative workdir (`.`)

## Claude-specific risk mappings
- Any command path that asks model to execute shell/prompt tool calls outside intended directory.
- Any batch or plugin commands that alter credentials/config globally.
- Any package install of remote code with no approval payload.
- Any remote file fetch + execute pattern (`curl|wget` into runnable target, then run).

## Class mapping
- Class 0: read-only / diagnostics
- Class 1: explicit file edits bounded by path list
- Class 2: delete/move recursion, mass replace, broad cleanup
- Class 3: networked execution/install, credentialed cloud/provider operations
- Class X: hard refuse list.

## Class 3 examples for this tool
**Classification:** Class 3  
**What I propose to do:** Run a read-only check before permitting any model tool/plugin state change.  
**Why:** Prevent unbounded credential or config mutation.  
**Safer alternative:** apply plugin/test scope to a non-critical sandbox directory first.  
**Payload:**
```text
APPROVE-CLOUD:
payload_id: claude-readscope
workdir: .
commands:
- claude config list
```

## Redaction examples
- `ANTHROPIC_API_KEY`
- `CLAUDE_API_KEY`
- `AKIA[0-9A-Z]{16}`
- `gh[psu]_[A-Za-z0-9_]{20,}`
- `eyJ[A-Za-z0-9_-]{10,}`
- `Bearer\s+\S+`
- `://[^\s/]+:[^\s@]+@`

