"""Normalized IAM JSON policy document models and parser."""
from __future__ import annotations

import json
import pathlib
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class IamFinding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    statement_id: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class IamStatement:
    sid: str
    effect: str
    actions: list[str]
    not_actions: list[str]
    resources: list[str]
    principals: list[str]
    conditions: dict[str, Any]


def _as_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(v) for v in val]
    if isinstance(val, dict):
        out: list[str] = []
        for v in val.values():
            out.extend(_as_list(v))
        return out
    return [str(val)]


def parse_policy_document(raw: dict[str, Any]) -> list[IamStatement]:
    stmts_raw = raw.get("Statement", [])
    if isinstance(stmts_raw, dict):
        stmts_raw = [stmts_raw]
    out: list[IamStatement] = []
    for idx, st in enumerate(stmts_raw):
        sid = str(st.get("Sid") or f"Statement-{idx + 1}")
        out.append(IamStatement(
            sid=sid,
            effect=str(st.get("Effect", "Allow")),
            actions=_as_list(st.get("Action")),
            not_actions=_as_list(st.get("NotAction")),
            resources=_as_list(st.get("Resource")),
            principals=_as_list(st.get("Principal")),
            conditions=dict(st.get("Condition") or {}),
        ))
    return out


def load_policy_file(path: str | pathlib.Path) -> list[IamStatement]:
    return parse_policy_document(json.loads(pathlib.Path(path).read_text(encoding="utf-8")))
