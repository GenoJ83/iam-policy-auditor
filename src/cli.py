"""CLI entrypoint (`iam-audit`) for static cloud IAM policy auditing."""
from __future__ import annotations

import argparse
import json
import sys

from src import __version__
from src.core.policy import load_policy_file
from src.engine.auditor import SEVERITY_RANK, IamPolicyAuditor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="iam-audit", description="Cloud IAM Least-Privilege & Escalation Auditor")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--input", "-i", required=True, help="Path to IAM JSON policy file")
    parser.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-level", choices=["low", "medium", "high", "critical", "none"], default="high")
    args = parser.parse_args(argv)

    stmts = load_policy_file(args.input)
    findings = IamPolicyAuditor.audit(stmts)
    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(json.dumps({"file": args.input, "statement_count": len(stmts), "finding_count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    elif fmt == "sarif":
        print(json.dumps(IamPolicyAuditor.to_sarif(findings, args.input), indent=2))
    else:
        print(f"IAM Policy Audit ({args.input} — {len(stmts)} statement(s))")
        if not findings:
            print("  PASSED: 0 least-privilege or escalation issues found.")
        else:
            for f in findings:
                print(f"  [{f.severity:8s}] {f.rule_id} ({f.statement_id}) {f.message}")

    if args.fail_level != "none":
        min_r = SEVERITY_RANK[args.fail_level.upper()]
        if any(SEVERITY_RANK[f.severity] >= min_r for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
