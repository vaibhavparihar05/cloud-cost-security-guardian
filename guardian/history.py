"""Saved scan history: keep every scheduled scan, then read the trend.

A single scan says what is wrong today; history says whether things are
getting better. `guardian scan --history-dir DIR` writes the full JSON
report into DIR under a timestamped name (never overwriting an earlier
scan), and `guardian history DIR` summarises the saved reports oldest to
newest: score, finding counts and estimated saving per scan, plus the
overall movement. Pair it with cron / Task Scheduler for scheduled scans
at zero cloud cost — the reports are plain JSON files you own.

Only files that look like Guardian JSON reports are read; anything else in
the directory (notes, half-written files, other tools' output) is skipped
rather than crashing the summary.
"""

from __future__ import annotations

import json
import os
import re

# Characters that are unsafe or awkward in a filename across platforms.
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _slug(text: str) -> str:
    return _UNSAFE.sub("-", str(text)).strip("-") or "scan"


def save_report(report: dict, history_dir: str) -> str:
    """Write `report` (a ScanResult.to_dict()) into `history_dir`.

    The filename carries the scan timestamp and account, e.g.
    ``2026-12-26T12-25-38+00-00_demo-account.json``. An existing file is
    never overwritten: a numeric suffix is added instead, so two scans in
    the same second both survive. Returns the path written.
    """
    os.makedirs(history_dir, exist_ok=True)
    stamp = _slug(report.get("scanned_at") or "undated")
    account = _slug(report.get("account") or "account")
    base = f"{stamp}_{account}"
    path = os.path.join(history_dir, base + ".json")
    suffix = 2
    while os.path.exists(path):
        path = os.path.join(history_dir, f"{base}-{suffix}.json")
        suffix += 1
    # Write via a temp file in the same directory, then rename, so a scan
    # killed mid-write never leaves a truncated report in the history.
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")
    os.replace(tmp_path, path)
    return path


def _summarise(report: dict, filename: str) -> dict | None:
    """One history row from a report dict, or None if it is not a report."""
    if not isinstance(report, dict) or "security_score" not in report \
            or not isinstance(report.get("findings"), list):
        return None
    counts = report.get("counts_by_severity") or {}
    return {
        "file": filename,
        "account": report.get("account"),
        "scanned_at": report.get("scanned_at"),
        "resources_scanned": report.get("resources_scanned"),
        "security_score": report.get("security_score"),
        "findings": len(report["findings"]),
        "critical": counts.get("critical", 0),
        "high": counts.get("high", 0),
        "estimated_monthly_saving":
            report.get("estimated_monthly_saving", 0.0),
    }


def load_history(history_dir: str) -> list[dict]:
    """Summaries of every saved report in `history_dir`, oldest first.

    Ordering is by the report's own `scanned_at` timestamp (ISO strings
    sort chronologically), falling back to filename. A missing directory
    is an empty history, not an error.
    """
    if not os.path.isdir(history_dir):
        return []
    rows = []
    for name in sorted(os.listdir(history_dir)):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(history_dir, name), encoding="utf-8") as fh:
                report = json.load(fh)
        except (OSError, ValueError):
            continue  # unreadable or malformed: skip, never crash
        row = _summarise(report, name)
        if row is not None:
            rows.append(row)
    rows.sort(key=lambda r: (str(r["scanned_at"] or ""), r["file"]))
    return rows


def trend(rows: list[dict]) -> dict:
    """Overall movement across history rows (oldest first)."""
    if not rows:
        return {"scans": 0}
    first, last = rows[0], rows[-1]
    scores = [r["security_score"] for r in rows
              if isinstance(r["security_score"], (int, float))]
    return {
        "scans": len(rows),
        "first_scanned_at": first["scanned_at"],
        "last_scanned_at": last["scanned_at"],
        "score_first": first["security_score"],
        "score_last": last["security_score"],
        "score_change": (last["security_score"] - first["security_score"]
                         if scores else None),
        "score_best": max(scores) if scores else None,
        "score_worst": min(scores) if scores else None,
        "findings_first": first["findings"],
        "findings_last": last["findings"],
        "findings_change": last["findings"] - first["findings"],
        "saving_first": first["estimated_monthly_saving"],
        "saving_last": last["estimated_monthly_saving"],
        "saving_change": round(
            last["estimated_monthly_saving"]
            - first["estimated_monthly_saving"], 2),
    }


def history_to_text(rows: list[dict]) -> str:
    if not rows:
        return ("No saved scans found. Save one with:\n"
                "  python3 -m guardian scan --demo "
                "--history-dir guardian-history\n")
    lines = ["Cloud Cost & Security Guardian — scan history",
             f"{'Scanned at':<28} {'Score':>6} {'Findings':>9} "
             f"{'Crit':>5} {'High':>5} {'Est. saving/mo':>15}"]
    for r in rows:
        lines.append(
            f"{str(r['scanned_at'] or r['file']):<28} "
            f"{r['security_score']:>5}/100 {r['findings']:>9} "
            f"{r['critical']:>5} {r['high']:>5} "
            f"{r['estimated_monthly_saving']:>15.2f}")
    t = trend(rows)
    if t["scans"] > 1:
        lines += [
            "",
            f"Trend over {t['scans']} scans: score "
            f"{t['score_first']} -> {t['score_last']} "
            f"({t['score_change']:+d}, best {t['score_best']}, "
            f"worst {t['score_worst']}), findings "
            f"{t['findings_first']} -> {t['findings_last']} "
            f"({t['findings_change']:+d}), estimated saving "
            f"{t['saving_first']:.2f} -> {t['saving_last']:.2f}/month "
            f"({t['saving_change']:+.2f}). Savings are estimates.",
        ]
    return "\n".join(lines) + "\n"


def history_to_json(rows: list[dict]) -> str:
    return json.dumps({"scans": rows, "trend": trend(rows)}, indent=2)
