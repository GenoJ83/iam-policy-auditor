"""Unit tests for MITRE ATT&CK Navigator layer generator."""
from __future__ import annotations

from src.threat_intel.attack_navigator import build_attack_layer


def test_builds_valid_attack_navigator_v45_layer() -> None:
    layer = build_attack_layer(['T1078.004', 'T1098', 'T1548'] + ['T1078.004', 'T1078.004'])
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id['T1078.004']["score"] == 3
    assert by_id['T1078.004']["color"] == "#dc2626"
