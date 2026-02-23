# Guard Users MCP Server

This folder contains a lightweight MCP server that exposes Guard Users logic as tools.
It is intentionally separate from the `skills/` directory so users can choose:
- existing `SKILL.md`-based workflows, or
- the MCP server workflow.

## Versioned policy and action blocks

- Server policy version: `1.4.1`
- `evaluate_request` returns:
  - `policy_version`
  - `action_blocks` (one per parsed branch)
  - `overall_classification`
  - `approval_required`
- High-risk payloads include `payload_sha256` when generated with `include_digest`.

## What the server exposes

Tools:
- `list_guardrail_skills`
- `evaluate_request`
- `build_approval_payload`
- `validate_approval`

## Changelog

- see `mcp-server/CHANGELOG.md`

## Run

```powershell
python -m mcp_server
```

You can also start it from a local install script or package runner.

## MCP client config

Use it as a stdio MCP server entry:

- command: `python`
- args: `["-m", "mcp_server"]`
- cwd: path to this repo

The server advertises protocol tool metadata and JSON schemas for each call.

## Files

- `mcp_server/__init__.py`
- `mcp_server/server.py`
- `mcp_server/skills_loader.py`

## Safe tests

Run non-destructive tests only (no filesystem writes outside test temp paths):

```powershell
$env:PYTHONPATH=(Resolve-Path "mcp-server").Path
python -m unittest discover -s "mcp-server/tests" -p "test_guard_users_mcp.py"
```

The suite only checks:
- skill discovery
- request classification outputs
- payload rendering
- approval matching + CRLF normalization

Approval behavior:
- Class 3 accepts both `APPROVE-CLOUD:` and `APPROVE-RISKY:` as valid aliases.
- `workdir` must resolve within the workspace root for payload creation.
