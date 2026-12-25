"""Alerting: console summary, append-only log file, optional webhook.

The webhook URL comes from the GUARDIAN_WEBHOOK_URL environment variable
(never from code). It receives a small JSON summary — counts, score and
estimated saving, plus the top findings — suitable for Slack/Discord-style
incoming webhooks or your own endpoint. No credentials are ever sent.
"""

from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone

from .models import ScanResult, Severity


def alert_summary(result: ScanResult, min_severity: Severity = Severity.HIGH) -> dict:
    top = [f.to_dict() for f in result.sorted_findings()
           if f.severity.rank >= min_severity.rank][:10]
    return {
        "account": result.account,
        "scanned_at": result.scanned_at,
        "security_score": result.security_score,
        "counts_by_severity": result.counts_by_severity,
        "estimated_monthly_saving": result.estimated_monthly_saving,
        "top_findings": top,
    }


def send_webhook(result: ScanResult, url: str | None = None,
                 timeout: float = 10.0) -> bool:
    """POST the alert summary. Returns True on HTTP 2xx, False otherwise.

    Never raises: alerting must not fail a scan that otherwise succeeded.
    """
    url = url or os.environ.get("GUARDIAN_WEBHOOK_URL", "")
    if not url:
        return False
    payload = json.dumps({"text": _headline(result),
                          "guardian": alert_summary(result)}).encode()
    request = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except Exception:
        return False


def append_log(result: ScanResult, path: str) -> None:
    entry = {"logged_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             **alert_summary(result)}
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _headline(result: ScanResult) -> str:
    c = result.counts_by_severity
    return (f"Guardian scan of {result.account}: score "
            f"{result.security_score}/100, {c['critical']} critical, "
            f"{c['high']} high, est. saving "
            f"{result.estimated_monthly_saving:.2f}/month.")
