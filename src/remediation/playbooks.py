"""Domain-specific incident response playbook lookup and Markdown brief renderer for iam-policy-auditor."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1078.004': PlaybookStep('T1078.004', 'Enforce Least-Privilege Cloud IAM', 'Replace Action:* / Resource:* statements with scoped service actions and explicit resource ARNs.'),
    'T1098': PlaybookStep('T1098', 'Lock Down IAM Policy Mutation', 'Restrict iam:AttachRolePolicy and iam:CreatePolicyVersion to break-glass roles requiring MFA.'),
    'T1548': PlaybookStep('T1548', 'Constrain iam:PassRole Escalation', 'Bind iam:PassRole to specific target role ARNs with aws:PassedToService conditions.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
