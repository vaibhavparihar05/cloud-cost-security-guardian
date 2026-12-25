"""Compare two scan reports: what is new, what got fixed, what remains.

Input is the JSON produced by `guardian scan --format json`, so diffing
works on saved reports from any provider/inventory. A finding's identity
is (rule_id, resource_id): the same rule on the same resource across two
scans is the same finding, even if its detail text changed.
"""

from __future__ import annotations

import json


def _key(finding: dict) -> tuple[str, str]:
    return (str(finding.get("rule_id", "")), str(finding.get("resource_id", "")))


def diff_reports(old: dict, new: dict) -> dict:
    old_map = {_key(f): f for f in old.get("findings", [])}
    new_map = {_key(f): f for f in new.get("findings", [])}
    introduced = [new_map[k] for k in sorted(new_map.keys() - old_map.keys())]
    resolved = [old_map[k] for k in sorted(old_map.keys() - new_map.keys())]
    unchanged = [new_map[k] for k in sorted(new_map.keys() & old_map.keys())]
    return {
        "old_account": old.get("account"),
        "new_account": new.get("account"),
        "old_scanned_at": old.get("scanned_at"),
        "new_scanned_at": new.get("scanned_at"),
        "score_before": old.get("security_score"),
        "score_after": new.get("security_score"),
        "saving_before": old.get("estimated_monthly_saving"),
        "saving_after": new.get("estimated_monthly_saving"),
        "introduced": introduced,
        "resolved": resolved,
        "unchanged": unchanged,
    }


def diff_to_text(diff: dict) -> str:
    lines = [
        "Cloud Cost & Security Guardian — scan diff",
        f"Before: {diff['old_scanned_at']}  score {diff['score_before']}/100  "
        f"est. saving {diff['saving_before']}/month",
        f"After:  {diff['new_scanned_at']}  score {diff['score_after']}/100  "
        f"est. saving {diff['saving_after']}/month",
        "",
        f"New findings ({len(diff['introduced'])}):",
    ]
    for f in diff["introduced"]:
        lines.append(f"  + [{f['severity'].upper()}] {f['rule_id']} "
                     f"{f['title']} ({f['resource_id']})")
    lines.append(f"Resolved findings ({len(diff['resolved'])}):")
    for f in diff["resolved"]:
        lines.append(f"  - [{f['severity'].upper()}] {f['rule_id']} "
                     f"{f['title']} ({f['resource_id']})")
    lines.append(f"Unchanged findings: {len(diff['unchanged'])}")
    if not diff["introduced"] and not diff["resolved"]:
        lines.append("No change between the two scans.")
    return "\n".join(lines) + "\n"


def diff_to_json(diff: dict) -> str:
    return json.dumps(diff, indent=2)
