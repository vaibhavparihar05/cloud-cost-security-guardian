"""Scanner: run every rule over an inventory and collect findings."""

from __future__ import annotations

from datetime import datetime, timezone

from .models import ScanResult
from .rules import ALL_RULES


def scan_inventory(inventory: dict, today=None) -> ScanResult:
    """inventory = {"account": str, "resources": [resource, ...]}"""
    resources = inventory.get("resources", []) or []
    findings = []
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        for rule in ALL_RULES:
            try:
                result = rule(resource, today) if rule.__name__ == "expiring_certificate" \
                    else rule(resource)
            except Exception:
                # A malformed resource must never crash the whole scan.
                continue
            if result is None:
                continue
            if isinstance(result, list):
                findings.extend(result)
            else:
                findings.append(result)
    return ScanResult(
        account=str(inventory.get("account", "unknown")),
        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        resources_scanned=len(resources),
        findings=findings,
    )
