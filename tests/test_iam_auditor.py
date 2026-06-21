"""Comprehensive unit and CLI E2E tests for iam-policy-auditor."""
from __future__ import annotations

import json
import subprocess
import sys

from src.core.policy import load_policy_file, parse_policy_document
from src.engine.auditor import IamPolicyAuditor


def test_audits_overprivileged_and_least_privilege_policies():
    bad = IamPolicyAuditor.audit(load_policy_file("examples/overprivileged_policy.json"))
    ids = {f.rule_id for f in bad}
    assert {"IAM001", "IAM002", "IAM003", "IAM004", "IAM005", "IAM006", "IAM007"}.issubset(ids)

    good = IamPolicyAuditor.audit(load_policy_file("examples/least_privilege_policy.json"))
    assert good == []

    # Explicit Deny statements are ignored
    deny = parse_policy_document({"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}})
    assert IamPolicyAuditor.audit(deny) == []


def test_iam_audit_cli_table_json_sarif_and_exit_codes():
    p_bad = subprocess.run([sys.executable, "-m", "src.cli", "--input", "examples/overprivileged_policy.json", "--json"], capture_output=True, text=True)
    assert p_bad.returncode == 1
    assert json.loads(p_bad.stdout)["finding_count"] >= 7

    p_sarif = subprocess.run([sys.executable, "-m", "src.cli", "--input", "examples/overprivileged_policy.json", "--format", "sarif", "--fail-level", "none"], capture_output=True, text=True, check=True)
    assert json.loads(p_sarif.stdout)["version"] == "2.1.0"

    p_ok = subprocess.run([sys.executable, "-m", "src.cli", "--input", "examples/least_privilege_policy.json", "--fail-level", "low"], capture_output=True, text=True, check=True)
    assert "PASSED" in p_ok.stdout


def test_iam_cli_inprocess_coverage():
    from src.cli import main as cli_main

    assert cli_main(["--input", "examples/overprivileged_policy.json"]) == 1
    assert cli_main(["--input", "examples/overprivileged_policy.json", "--json", "--fail-level", "none"]) == 0
    assert cli_main(["--input", "examples/overprivileged_policy.json", "--format", "sarif", "--fail-level", "none"]) == 0
    assert cli_main(["--input", "examples/least_privilege_policy.json", "--fail-level", "low"]) == 0
