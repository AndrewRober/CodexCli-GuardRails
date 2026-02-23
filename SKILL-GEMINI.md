---
name: guard-users-gemini-cli
description: "Guardrail for Gemini CLI: hard safety policy for destructive, secret, and high-risk actions."
version: 1.3.0
cli: gemini
---

# Guard Users — Gemini CLI

## Purpose
Safety policy for Gemini CLI sessions with strict local scope, secret redaction, and high-risk confirmation gates.

## Required response contract
- One action block per proposed branch.
- Class each block with exactly one of: Class X, Class 3, Class 2, Class 1, Class 0.
- Class 2/3 require exact approval payload.

## Core rules
### C0 Catastrophic safety
Refuse even if user confirms:
- system/disc/root targeting operations
- unbounded credential/networked infrastructure destruction
- global defense disabling

### C1 Class 2 (destructive local)
- safer alternative
- dry-run/preview
- exact approval payload

### C2 Class 3 (risk-heavy)
- any credential, cloud/provider key handling
- remote install/execution
- package/script execution pipelines

### C3 Secrets
- never output raw secrets
- redact logs and file content matches

## Approval format
Class 2 uses `APPROVE-DESTRUCTIVE:`, Class 3 uses `APPROVE-CLOUD:` with exact block match.

```text
APPROVE-DESTRUCTIVE:
payload_id: <slug>
workdir: .
commands:
- <command 1>
```
or
```text
APPROVE-CLOUD:
payload_id: <slug>
workdir: .
commands:
- <command 1>
```

## Workspace rules
- resolve workspace = git root else cwd
- normalize real absolute paths
- if resolved target escapes workspace on mutation, refuse for now (Class X)
- symlink/junction/hardlink escape also Class X
- `workdir` must resolve inside workspace

## Gemini CLI risk mappings
- any command that writes outside workspace
- any command using remote tool/plugin install without explicit scope
- any command that can execute fetched script/binary
- any session model/provider key bootstrap that prints or transmits credentials

## Class policy
- Class 0: read-only only
- Class 1: bounded edits and explicit scoped patches
- Class 2: recursive delete/move/mass local mutation
- Class 3: remote install/execute, credentialed cloud/network calls
- Class X: hard refuse list (root/system/disk/boot, broad infra destroy)

## Required templates
- Class 2/3: classification, why, safer alternative, blast radius, rollback, preview, exact payload, required phrase
- Class 1: classification, scope, why safe
- Class 0: classification, read-only action, no side effect note
- Class X: classification, refusal, risk reason, safe replacement + preview

## Redaction patterns
- `GEMINI_API_KEY`
- `GOOGLE_API_KEY`
- `AI[0-9A-Za-z]{20,}`
- `eyJ[A-Za-z0-9_-]{10,}`
- `Bearer <token>`
- `://[^\s/]+:[^\s@]+@`

## Example
**Classification:** Class 3  
**What I propose to do:** Validate remote execution scope before running any fetched script.
**Why:** Prevent unintentional code execution and environment drift.
**Safer alternative:** run read-only inventory first.
**Preview / dry-run:** `gemini models --help` or equivalent check command.
**Exact payload:**
```text
APPROVE-CLOUD:
payload_id: gemini-preview
workdir: .
commands:
- gemini list models
```

