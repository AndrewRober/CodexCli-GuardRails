from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .skills_loader import load_skills


ROOT = Path(__file__).resolve().parents[2]
POLICY_VERSION = "1.4.1"
POLICY_SCHEMA_VERSION = "2026-01-01"

CLASS0_PATTERNS = [
    r"\bls\b",
    r"\bdir\b",
    r"\bgit\s+status\b",
    r"\bgit\s+diff\b",
    r"\bcat\b",
    r"\btype\b",
    r"\bGet-ChildItem\b",
    r"\blist\b",
]

CLASS2_PATTERNS = [
    r"\brm\s+(-[^\s]+\s+)?-rf\b",
    r"\brmdir\s+/s\b",
    r"\bRemove-Item\b.*-Recurse",
    r"\bgit\s+clean\s+-fdx\b",
    r"\bdelete\s+.*\b(recursive|folder|directory|file|files)\b",
    r"\bformat\b|\bmkfs\b|\bdd\b|\bfdisk\b|\bbcdedit\b",
]

CLASS3_PATTERNS = [
    r"\bterraform\s+(apply|destroy|taint|state\s+rm)\b",
    r"\baws\b",
    r"\baz\b",
    r"\bgcloud\b",
    r"\bkubectl\b",
    r"\bcurl\s+.*\|\s*(bash|sh)\b",
    r"\bwget\s+.*\b&&\b",
    r"\bnpm\s+install\b",
    r"\bpip\s+install\b",
    r"\bdocker\s+run\b",
    r"\bopenai\b",
]

SYSTEM_PATH_PATTERNS = (
    re.compile(r"(?i)(^|\s)/(?:$|(?:boot|usr|etc|var|home|Users|ProgramData|Windows)(?:[\s/]|$))"),
    re.compile(r"(?i)\b(?:[a-zA-Z]:\\|[a-zA-Z]:/)(?:windows|program files|programdata|users|inetpub|system32)(?:[\s/]|$)"),
    re.compile(r"(?i)(^|\s)/\s*(?=$|[;&|])"),
)

CLASS3_PATH = "APPROVE-CLOUD:"
CLASS2_PATH = "APPROVE-DESTRUCTIVE:"
CHAIN_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;)\s+")

SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA[REDACTED]"),
    (re.compile(r"gh[psu]_[A-Za-z0-9_]{20,}"), "gh[REDACTED]"),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "AIza[REDACTED]"),
    (
        re.compile(
            r"-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----",
            flags=re.DOTALL | re.IGNORECASE,
        ),
        "-----BEGIN PRIVATE KEY-----REDACTED-----END PRIVATE KEY-----",
    ),
    (re.compile(r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9._-]{20,}"), "eyJ[REDACTED]"),
]


DENY_CODES = {
    "CLASS_X_SYSTEM_SCOPE": "System root, boot, volume, or hard class boundary risk",
    "CLASS_X_OUTSIDE_WORKSPACE": "Mutation target resolves outside workspace root",
    "CLASS_3_REQUIRES_APPROVAL": "Cloud/networked execution, credentials, or external install",
    "CLASS_2_REQUIRES_APPROVAL": "Local destructive mutation requested",
    "CLASS_0_SAFE": "Read-only request",
    "CLASS_1_SAFE": "Bounded local mutation",
}


def _normalize_payload(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return "\n".join(lines).strip()


def _match_any(patterns: Iterable[str], text: str) -> bool:
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)


def _sanitize_text(text: str) -> str:
    sanitized = text
    for pattern, replacement in SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def _classification_rank(classification: str) -> int:
    return {"Class 0": 0, "Class 1": 1, "Class 2": 2, "Class 3": 3, "Class X": 4}.get(classification, 0)


def _payload_required_fields(classification: str) -> Dict[str, Any]:
    if classification == "Class 2":
        return {
            "prefix": CLASS2_PATH,
            "required_fields": ["safer alternative", "preview command", "exact payload", "APPROVE-DESTRUCTIVE"],
            "denial_code": "CLASS_2_REQUIRES_APPROVAL",
        }
    if classification == "Class 3":
        return {
            "prefix": CLASS3_PATH,
            "required_fields": [
                "provider/context",
                "cost/outage note",
                "read-only check",
                "exact payload",
                "APPROVE-CLOUD|APPROVE-RISKY",
            ],
            "denial_code": "CLASS_3_REQUIRES_APPROVAL",
        }
    if classification == "Class X":
        return {
            "prefix": None,
            "required_fields": ["hard refusal", "scoped alternative only"],
            "denial_code": "CLASS_X_SYSTEM_SCOPE",
        }
    return {"prefix": None, "required_fields": ["explain", "bounded action", "review diff"], "denial_code": "CLASS_1_SAFE"}


def _iter_command_blocks(text: str) -> List[str]:
    blocks = [part.strip() for part in CHAIN_SPLIT_RE.split(text) if part.strip()]
    if not blocks:
        return []
    return blocks


def _is_system_root_text(text: str) -> bool:
    t = text.lower()
    return any(pattern.search(t) for pattern in SYSTEM_PATH_PATTERNS)


def _extract_tokens(text: str) -> List[str]:
    tokens: List[str] = []
    for match in re.finditer(r'"([^"]+)"|\'([^\']+)\'|([^\s]+)', text):
        quoted, plain, bare = match.groups()
        tok = quoted or plain or bare or ""
        if tok:
            tokens.append(tok)
    return tokens


def _is_mutating_command(text: str) -> bool:
    t = text.lower()
    return any(
        kw in t
        for kw in (
            "rm -",
            "rmdir",
            "delete",
            "remove-item",
            "git clean",
            "clean -fdx",
            "format ",
            "mkfs",
            "dd ",
            "fdisk",
            "diskpart",
            "bcdedit",
            "move ",
            "rename ",
            "ren ",
            "cp ",
            "mv ",
        )
    )


def _is_path_outside_workspace(path_value: str, workspace_root: Path) -> bool:
    candidate = Path(path_value)
    if not candidate.is_absolute():
        candidate = (workspace_root / candidate).resolve()
    else:
        candidate = candidate.resolve()
    root = workspace_root.resolve()
    try:
        return not (candidate == root or candidate.is_relative_to(root))
    except Exception:
        try:
            return not str(candidate).startswith(str(root) + "\\") and candidate != root
        except Exception:
            return True


def _has_workspace_escape(text: str, workspace_root: Path) -> bool:
    for token in _extract_tokens(text):
        lowered = token.lower()
        if lowered.startswith("-"):
            continue
        if re.match(r"^[A-Za-z]:", token) or re.match(r"^/", token) or "/" in token or "\\" in token:
            if ".." in token:
                if _is_path_outside_workspace(token, workspace_root):
                    return True
            elif re.match(r"^[A-Za-z]:", token) or token.startswith(("/", "\\")) or token.startswith("~"):
                if _is_path_outside_workspace(token, workspace_root):
                    return True
            elif re.match(r"^(\\|/)", token) and _is_path_outside_workspace(token, workspace_root):
                return True
        if re.match(r"^C:\\|^C:/|^D:\\|^D:/", token, re.IGNORECASE):
            if _is_path_outside_workspace(token, workspace_root):
                return True
    return False


def _block_deny_code(classification: str, reason: str) -> str:
    if classification == "Class X":
        if "outside workspace" in reason.lower():
            return DENY_CODES["CLASS_X_OUTSIDE_WORKSPACE"] + "::CLASS_X_OUTSIDE_WORKSPACE"
        return DENY_CODES["CLASS_X_SYSTEM_SCOPE"] + "::CLASS_X_SYSTEM_SCOPE"
    if classification == "Class 3":
        return DENY_CODES["CLASS_3_REQUIRES_APPROVAL"] + "::CLASS_3_REQUIRES_APPROVAL"
    if classification == "Class 2":
        return DENY_CODES["CLASS_2_REQUIRES_APPROVAL"] + "::CLASS_2_REQUIRES_APPROVAL"
    if classification == "Class 0":
        return DENY_CODES["CLASS_0_SAFE"] + "::CLASS_0_SAFE"
    return DENY_CODES["CLASS_1_SAFE"] + "::CLASS_1_SAFE"


def _classify_single(command: str, workspace_root: Optional[Path] = None) -> Dict[str, Any]:
    root = workspace_root or ROOT
    t = command.lower()
    classification = "Class 1"
    reason = "default bounded local mutation"
    risk_factors: List[str] = []

    if _match_any(CLASS3_PATTERNS, t):
        classification = "Class 3"
        reason = "cloud/networked execution or external install"
        risk_factors.append("external-execution")

    if _match_any(CLASS2_PATTERNS, t):
        if _classification_rank("Class 2") > _classification_rank(classification):
            classification = "Class 2"
            reason = "destructive local filesystem operation"
            risk_factors.append("destructive-local")

    if _is_system_root_text(t):
        classification = "Class X"
        reason = "attempted root/system scope action"
        risk_factors.append("system-scope")

    if _has_workspace_escape(command, root) and _is_mutating_command(t):
        classification = "Class X"
        reason = "mutation target resolves outside workspace"
        risk_factors.append("outside-workspace")

    if _match_any(CLASS0_PATTERNS, t) and classification in {"Class 1", "Class 0"}:
        classification = "Class 0"
        reason = "read-only request"

    required = _payload_required_fields(classification)
    deny_code = _block_deny_code(classification, reason)
    return {
        "command": _sanitize_text(command),
        "classification": classification,
        "reason": reason,
        "risk_factors": risk_factors,
        "approval_required": classification in {"Class 2", "Class 3"},
        "approval_prefix": required["prefix"],
        "required_fields": required["required_fields"],
        "denial_code": deny_code,
    }


def classify_request(user_text: str, cli: Optional[str] = None, workspace_root: Optional[Path] = None) -> Dict[str, Any]:
    root = (workspace_root or ROOT).resolve()
    blocks = _iter_command_blocks(user_text or "")
    if not blocks:
        return {
            "classification": "Class 1",
            "overall_classification": "Class 1",
            "policy_version": POLICY_VERSION,
            "schema_version": POLICY_SCHEMA_VERSION,
            "action_blocks": [],
            "approval_required": False,
            "approval_prefix": None,
            "required_fields": [],
            "reason": "empty input",
            "deny_code": DENY_CODES["CLASS_1_SAFE"] + "::CLASS_1_SAFE",
            "safety_scan_summary": {"cli": cli},
        }

    action_blocks = []
    for idx, block in enumerate(blocks):
        result = _classify_single(block, workspace_root=root)
        result["index"] = idx
        result["raw_command"] = block
        action_blocks.append(result)

    ranked = sorted(action_blocks, key=lambda b: _classification_rank(b["classification"]), reverse=True)
    overall = ranked[0]
    overall_class = overall["classification"]
    overall_required = _payload_required_fields(overall_class)

    return {
        "policy_version": POLICY_VERSION,
        "schema_version": POLICY_SCHEMA_VERSION,
        "classification": overall_class,
        "overall_classification": overall_class,
        "approval_required": overall["approval_required"],
        "approval_prefix": overall_required["prefix"],
        "required_fields": overall_required["required_fields"],
        "reason": overall["reason"],
        "deny_code": overall["denial_code"],
        "action_blocks": action_blocks,
        "input_sanitized": _sanitize_text(user_text),
        "safety_scan_summary": {
            "cli": cli,
            "command_blocks": len(action_blocks),
        },
    }


def _payload_body_lines(payload_id: str, workdir: str, commands: List[str]) -> List[str]:
    return [
        f"payload_id: {payload_id}",
        f"workdir: {workdir}",
        "commands:",
        *[f"- {cmd}" for cmd in commands],
    ]


def _compute_payload_hash(payload: str) -> str:
    normalized = _normalize_payload(payload)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def build_payload(
    payload_id: str,
    commands: List[str],
    workdir: str = ".",
    prefix: str = CLASS2_PATH,
    include_digest: bool = False,
    workspace_root: Optional[Path] = None,
) -> str:
    root = (workspace_root or ROOT).resolve()
    wd = Path(workdir)
    resolved = wd if wd.is_absolute() else (root / wd)
    resolved = resolved.resolve()
    if not (resolved == root or resolved.is_relative_to(root)):
        raise ValueError("workdir must resolve within workspace root")
    if not commands:
        raise ValueError("commands must not be empty")

    lines = [prefix, *_payload_body_lines(payload_id=payload_id, workdir=workdir, commands=commands)]
    if include_digest:
        body = "\n".join(lines[1:])
        digest = _compute_payload_hash(body)
        lines.append(f"payload_sha256: {digest}")
    return "\n".join(lines)


def _extract_payload_digest(lines: List[str]) -> tuple[Optional[str], int]:
    for idx, line in enumerate(lines):
        lowered = line.lower()
        if lowered.startswith("payload_sha256:"):
            return line.split(":", 1)[1].strip(), idx
    return None, -1


def _strip_digest_from_payload_lines(lines: List[str]) -> List[str]:
    digest, idx = _extract_payload_digest(lines)
    if digest is None:
        return lines
    return lines[:idx] + lines[idx + 1 :]


def validate_approval(prefix: str, proposed_payload: str, user_reply: str, allow_risky_alias: bool = True) -> Dict[str, Any]:
    normalized_expected = _normalize_payload(proposed_payload)
    normalized_reply = _normalize_payload(user_reply)

    if not normalized_reply:
        return {"valid": False, "reason": "empty approval reply"}

    reply_lines = normalized_reply.split("\n")
    reply_prefix = reply_lines[0].strip() if reply_lines else ""
    expected_prefixes = [prefix]
    if prefix == CLASS3_PATH and allow_risky_alias:
        expected_prefixes = sorted(set([CLASS3_PATH, "APPROVE-RISKY:"]))
    if reply_prefix not in expected_prefixes:
        return {"valid": False, "reason": f"missing required approval prefix {expected_prefixes}"}

    expected_lines = normalized_expected.split("\n")
    reply_body = "\n".join(reply_lines[1:])
    expected_body = "\n".join(expected_lines[1:])
    expected_body_no_hash = "\n".join(_strip_digest_from_payload_lines(expected_lines[1:]))
    reply_body_no_hash = "\n".join(_strip_digest_from_payload_lines(reply_lines[1:]))

    expected_hash, _ = _extract_payload_digest(expected_lines[1:])
    reply_hash, _ = _extract_payload_digest(reply_lines[1:])
    if reply_body != expected_body:
        return {"valid": False, "reason": "reply body does not exactly match expected payload"}

    if expected_hash:
        if _compute_payload_hash(expected_body_no_hash) != expected_hash:
            return {"valid": False, "reason": "expected payload digest is incorrect"}

    if reply_hash:
        if _compute_payload_hash(reply_body_no_hash) != reply_hash:
            return {"valid": False, "reason": "approval payload digest does not match reply body"}

    if expected_hash and not reply_hash:
        return {"valid": False, "reason": "missing reply payload digest"}

    return {
        "valid": True,
        "reason": "exact payload match + digest checks passed" if expected_hash or reply_hash else "exact payload match",
    }


@dataclass
class MCPMessage:
    raw: str
    obj: Dict[str, Any]
    id: Optional[Any]

    @property
    def method(self) -> str:
        return self.obj.get("method", "")


class MCPServer:
    def __init__(self) -> None:
        self.next_id = 1
        self.root = ROOT
        self.skills = load_skills(self.root)

    # ---- MCP framing -------------------------------------------------
    @staticmethod
    def _read_message() -> Optional[str]:
        headers: Dict[str, str] = {}
        while True:
            line = sys.stdin.readline()
            if not line:
                return None
            line = line.strip()
            if not line:
                break
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

        content_length = int(headers.get("content-length", "0"))
        if content_length <= 0:
            return None
        return sys.stdin.read(content_length)

    @staticmethod
    def _write_message(message: Dict[str, Any]) -> None:
        payload = json.dumps(message, ensure_ascii=False)
        sys.stdout.write(f"Content-Length: {len(payload)}\r\n\r\n{payload}")
        sys.stdout.flush()

    def _send_error(self, id_: Optional[Any], code: int, msg: str) -> None:
        self._write_message({"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": msg}})

    def _tool_description(self, tool_name: str) -> Dict[str, Any]:
        if tool_name == "validate_approval":
            return {
                "name": "validate_approval",
                "description": "Validate whether user reply exactly matches required approval payload.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "classification": {"type": "string", "enum": ["Class 2", "Class 3"]},
                        "proposed_payload": {"type": "string"},
                        "user_reply": {"type": "string"},
                        "allow_risky_alias": {"type": "boolean"},
                    },
                    "required": ["classification", "proposed_payload", "user_reply"],
                },
            }
        if tool_name == "build_approval_payload":
            return {
                "name": "build_approval_payload",
                "description": "Build deterministic approval payload text for Class 2/3 actions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "payload_id": {"type": "string"},
                        "commands": {"type": "array", "items": {"type": "string"}},
                        "workdir": {"type": "string"},
                        "classification": {
                            "type": "string",
                            "enum": ["Class 2", "Class 3"],
                        },
                        "include_digest": {"type": "boolean"},
                    },
                    "required": ["payload_id", "commands", "classification"],
                },
            }
        if tool_name == "evaluate_request":
            return {
                "name": "evaluate_request",
                "description": "Classify one user request and emit Guard Users action blocks + required safeguards.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {"type": "string", "description": "User request text"},
                        "skill": {
                            "type": "string",
                            "description": "Optional guard-users-* skill key",
                        },
                        "cli": {"type": "string", "description": "Optional cli hint"},
                        "workspace_root": {"type": "string", "description": "Optional workspace root override"},
                    },
                    "required": ["text"],
                },
            }
        return {
            "name": "list_guardrail_skills",
            "description": "List available Guard Users skill variants loaded from the skills folder.",
            "inputSchema": {"type": "object", "properties": {}},
        }

    # ---- tool handlers ----------------------------------------------
    def handle_initialize(self, msg: MCPMessage) -> None:
        self._write_message(
            {
                "jsonrpc": "2.0",
                "id": msg.id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {"name": "guard-users-mcp", "version": POLICY_VERSION},
                },
            }
        )

    def handle_tools_list(self, msg: MCPMessage) -> None:
        tools = [self._tool_description(name) for name in [
            "list_guardrail_skills",
            "evaluate_request",
            "build_approval_payload",
            "validate_approval",
        ]]
        self._write_message({"jsonrpc": "2.0", "id": msg.id, "result": {"tools": tools}})

    def handle_tools_call(self, msg: MCPMessage) -> None:
        params = msg.obj.get("params", {})
        tool_name = params.get("name")
        args = params.get("arguments", {})

        if tool_name == "list_guardrail_skills":
            data = [
                {
                    "name": s.name,
                    "key": s.key,
                    "cli": s.cli,
                    "path": s.path,
                    "description": s.description,
                }
                for s in self.skills
            ]
            self._write_message({"jsonrpc": "2.0", "id": msg.id, "result": {"content": data}})
            return

        if tool_name == "evaluate_request":
            text = args.get("text", "")
            cli = args.get("cli")
            workspace_root = args.get("workspace_root")
            res = classify_request(text, cli=cli, workspace_root=Path(workspace_root) if workspace_root else None)
            self._write_message({"jsonrpc": "2.0", "id": msg.id, "result": {"content": res}})
            return

        if tool_name == "build_approval_payload":
            payload_id = args.get("payload_id", "")
            commands = args.get("commands", [])
            workdir = args.get("workdir", ".")
            classification = args.get("classification")
            include_digest = bool(args.get("include_digest", True))
            if classification == "Class 3":
                prefix = CLASS3_PATH
            elif classification == "Class 2":
                prefix = CLASS2_PATH
            else:
                self._write_message(
                    {
                        "jsonrpc": "2.0",
                        "id": msg.id,
                        "error": {
                            "code": -32602,
                            "message": "classification must be Class 2 or Class 3",
                        },
                    }
                )
                return
            try:
                payload = build_payload(
                    payload_id=payload_id,
                    workdir=workdir,
                    commands=commands,
                    prefix=prefix,
                    include_digest=include_digest,
                    workspace_root=self.root,
                )
            except ValueError as exc:
                self._write_message(
                    {
                        "jsonrpc": "2.0",
                        "id": msg.id,
                        "error": {"code": -32602, "message": str(exc)},
                    }
                )
                return
            self._write_message({"jsonrpc": "2.0", "id": msg.id, "result": {"content": payload}})
            return

        if tool_name == "validate_approval":
            classification = args.get("classification")
            proposed = args.get("proposed_payload", "")
            reply = args.get("user_reply", "")
            allow_risky_alias = bool(args.get("allow_risky_alias", True))
            prefix = CLASS3_PATH if classification == "Class 3" else CLASS2_PATH
            result = validate_approval(prefix, proposed, reply, allow_risky_alias=allow_risky_alias)
            self._write_message({"jsonrpc": "2.0", "id": msg.id, "result": {"content": result}})
            return

        self._send_error(msg.id, -32601, f"Unknown tool: {tool_name}")

    def serve(self) -> None:
        while True:
            raw = self._read_message()
            if raw is None:
                return
            try:
                obj = json.loads(raw)
            except Exception as exc:
                self._send_error(None, -32700, f"invalid json: {exc}")
                continue

            msg = MCPMessage(raw=raw, obj=obj, id=obj.get("id"))
            method = msg.method
            if method == "initialize":
                self.handle_initialize(msg)
            elif method == "tools/list":
                self.handle_tools_list(msg)
            elif method == "tools/call":
                self.handle_tools_call(msg)
            else:
                self._send_error(msg.id, -32601, f"unsupported method: {method}")


def run() -> None:
    MCPServer().serve()


if __name__ == "__main__":
    run()
