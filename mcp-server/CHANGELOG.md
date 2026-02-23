# Guard Users MCP Server Changelog

## 1.4.1
- Added policy/versioned responses from `evaluate_request` (schema + action blocks + denial code).
- Added chain-aware command classification with overall-class synthesis.
- Added workspace-root-safe payload validation for `workdir`.
- Added payload digest support (`payload_sha256`) and deterministic validation.
- Added Class 3 alias support: `APPROVE-RISKY:`.
- Added secret redaction output in classification responses.
- Added regression tests for:
  - action blocks
  - digest + alias approval flows
  - workspace escape checks
  - regex edge cases

## 1.0.0
- Initial MCP server implementation (`list_guardrail_skills`, `evaluate_request`, `build_approval_payload`, `validate_approval`).

