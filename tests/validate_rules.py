"""
Automated Detection Engineering Validation Suite for Home Lab SOC.
Validates:
1. Sysmon XML configuration well-formedness & required EventFiltering blocks.
2. Wazuh local_rules.xml syntax, rule IDs, and MITRE ATT&CK metadata.
3. Simulated rule evaluation against sample Sysmon and Windows Security JSON telemetry.
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYSMON_CONFIG = ROOT / "configs" / "sysmon" / "sysmon-config.xml"
WAZUH_RULES = ROOT / "configs" / "wazuh" / "local_rules.xml"
SAMPLE_LOGS_DIR = ROOT / "telemetry" / "sample-logs"


def get_nested(data: dict, dotted_path: str) -> str:
    current = data.get("data", {})
    for part in dotted_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return ""
    return str(current)


def validate_sysmon_xml() -> None:
    tree = ET.parse(SYSMON_CONFIG)
    root = tree.getroot()
    assert root.tag == "Sysmon", "Root tag must be <Sysmon>"
    event_filtering = root.find("EventFiltering")
    assert event_filtering is not None, "Missing <EventFiltering> section"
    groups = event_filtering.findall("RuleGroup")
    assert len(groups) >= 5, f"Expected >=5 Sysmon RuleGroups, found {len(groups)}"
    print(f"[PASS] Sysmon XML valid ({len(groups)} RuleGroups configured)")


def load_wazuh_rules() -> list[dict]:
    tree = ET.parse(WAZUH_RULES)
    root = tree.getroot()
    rules = []
    for rule_el in root.findall("rule"):
        rule_id = rule_el.attrib["id"]
        level = int(rule_el.attrib["level"])
        if_sid = rule_el.findtext("if_sid", "")
        mitre_ids = [m.text for m in rule_el.findall("./mitre/id") if m.text]
        fields = []
        for f in rule_el.findall("field"):
            fields.append(
                {
                    "name": f.attrib["name"],
                    "pattern": f.text or "",
                    "negate": f.attrib.get("negate", "no").lower() == "yes",
                }
            )
        rules.append(
            {
                "id": rule_id,
                "level": level,
                "if_sid": [s.strip() for s in if_sid.split(",") if s.strip()],
                "mitre": mitre_ids,
                "description": rule_el.findtext("description", ""),
                "fields": fields,
            }
        )
    assert len(rules) >= 7, f"Expected >=7 Wazuh rules, found {len(rules)}"
    for r in rules:
        assert r["mitre"], f"Rule {r['id']} is missing MITRE ATT&CK mapping"
    print(f"[PASS] Wazuh local_rules.xml valid ({len(rules)} rules, all MITRE-mapped)")
    return rules


def evaluate_log(rules: list[dict], log_path: Path) -> list[str]:
    event = json.loads(log_path.read_text(encoding="utf-8"))
    parent_sid = str(event.get("rule", {}).get("id", ""))
    matched = []
    for rule in rules:
        if not rule["fields"]:
            continue
        if parent_sid not in rule["if_sid"]:
            continue
        all_ok = True
        for f in rule["fields"]:
            val = get_nested(event, f["name"])
            hit = bool(re.search(f["pattern"], val))
            if f["negate"]:
                hit = not hit
            if not hit:
                all_ok = False
                break
        if all_ok:
            matched.append(rule["id"])
    return matched


def main() -> int:
    validate_sysmon_xml()
    rules = load_wazuh_rules()

    expectations = {
        "sysmon-encoded-powershell.json": "100101",
        "windows-4769-kerberoasting.json": "100104",
        "sysmon-lsass-access.json": "100103",
    }

    for filename, expected_rule in expectations.items():
        log_file = SAMPLE_LOGS_DIR / filename
        triggered = evaluate_log(rules, log_file)
        assert expected_rule in triggered, (
            f"Expected rule {expected_rule} to trigger on {filename}, got {triggered}"
        )
        print(f"[PASS] {filename} -> triggered Wazuh Rule {expected_rule}")

    print("\nAll SOC detection engineering checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
