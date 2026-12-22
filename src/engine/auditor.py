"""Cloud IAM least-privilege & privilege-escalation rule engine (IAM001–IAM008)."""
from __future__ import annotations

from typing import Any

from src.core.policy import IamFinding, IamStatement

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
PRIVESC_ACTIONS = frozenset({
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:updateassumerolepolicy",
})
DATA_EXFIL_WILDCARDS = ("s3:*", "secretsmanager:*", "kms:*", "ssm:*")


def _has_mfa_condition(conditions: dict[str, Any]) -> bool:
    blob = str(conditions).lower()
    return "aws:multifactorauthpresent" in blob or "aws:multifactorauthage" in blob


class IamPolicyAuditor:
    @staticmethod
    def audit(statements: list[IamStatement]) -> list[IamFinding]:
        findings: list[IamFinding] = []
        for st in statements:
            if st.effect.lower() != "allow":
                continue
            acts_lower = {a.lower() for a in st.actions}
            has_star_res = "*" in st.resources

            if ("*" in acts_lower or "*:*" in acts_lower) and has_star_res:
                findings.append(IamFinding("IAM001", "CRITICAL", st.sid, "Full administrator wildcard Action '*' on Resource '*'", "Scope actions and resources strictly to required ARNs."))

            if st.not_actions:
                findings.append(IamFinding("IAM002", "HIGH", st.sid, f"Allow statement uses NotAction ({st.not_actions}), implicitly granting future services", "Replace Allow+NotAction with explicit Action allow-lists."))

            if "*" in st.principals:
                findings.append(IamFinding("IAM003", "CRITICAL", st.sid, "Public wildcard Principal '*' allows unauthenticated cross-account access", "Restrict Principal to explicit AWS account or role ARNs."))

            if "iam:passrole" in acts_lower and has_star_res:
                findings.append(IamFinding("IAM004", "CRITICAL", st.sid, "Unscoped iam:PassRole on Resource '*' enables privilege escalation via compute services", "Restrict iam:PassRole to explicit role ARNs and aws:PassedToService condition."))

            matched_privesc = sorted(acts_lower & PRIVESC_ACTIONS)
            if matched_privesc:
                findings.append(IamFinding("IAM005", "HIGH", st.sid, f"Direct IAM policy mutation privilege(s) granted: {', '.join(matched_privesc)}", "Limit IAM mutation actions to dedicated break-glass roles with MFA."))

            for svc_wild in DATA_EXFIL_WILDCARDS:
                if svc_wild in acts_lower and has_star_res:
                    findings.append(IamFinding("IAM006", "HIGH", st.sid, f"Broad service wildcard '{svc_wild}' on Resource '*'", f"Replace '{svc_wild}' with explicit read/write actions scoped to target ARNs."))

            if any(a.endswith(":*") for a in acts_lower) and not _has_mfa_condition(st.conditions):
                findings.append(IamFinding("IAM007", "MEDIUM", st.sid, "Broad service wildcard granted without MFA condition guard", "Add Bool condition aws:MultiFactorAuthPresent = true."))

            if has_star_res and not st.conditions and not ("*" in acts_lower or "*:*" in acts_lower):
                findings.append(IamFinding("IAM008", "LOW", st.sid, "Statement applies to Resource '*' with no Condition constraints", "Add resource ARN scoping or aws:PrincipalTag / aws:SourceVpc conditions."))
        return findings

    @staticmethod
    def to_sarif(findings: list[IamFinding], target_file: str) -> dict[str, Any]:
        lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "iam-policy-auditor", "version": "1.0.0"}},
                    "results": [
                        {
                            "ruleId": f.rule_id,
                            "level": lvl.get(f.severity, "warning"),
                            "message": {"text": f"[{f.statement_id}] {f.message} ({f.remediation})"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_file}}}],
                        }
                        for f in findings
                    ],
                }
            ],
        }
