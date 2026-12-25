"""Report renderers: text, JSON, Markdown and a self-contained HTML dashboard."""

from __future__ import annotations

import html
import json

from .models import ScanResult

_SEVERITY_COLORS = {"critical": "#c0392b", "high": "#e67e22", "medium": "#d4ac0d",
                    "low": "#2e86c1", "info": "#7f8c8d"}


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def to_text(result: ScanResult) -> str:
    lines = [
        "Cloud Cost & Security Guardian — scan report",
        f"Account: {result.account}   Scanned: {result.scanned_at}",
        f"Resources scanned: {result.resources_scanned}   "
        f"Security score: {result.security_score}/100",
        f"Findings: {len(result.findings)}   "
        f"Estimated saving: {result.estimated_monthly_saving:.2f}/month "
        f"({result.estimated_monthly_saving * 12:.2f}/year, estimate)",
        "",
    ]
    for f in result.sorted_findings():
        saving = (f"  saves ~{f.estimated_monthly_saving:.2f}/month"
                  if f.estimated_monthly_saving else "")
        lines.append(f"[{f.severity.value.upper()}] {f.rule_id} {f.title} "
                     f"({f.resource_type}: {f.resource_id}){saving}")
        lines.append(f"    {f.detail}")
        lines.append(f"    Fix: {f.recommendation}")
    if not result.findings:
        lines.append("No findings. Nothing to fix in this inventory.")
    return "\n".join(lines) + "\n"


def to_markdown(result: ScanResult) -> str:
    counts = result.counts_by_severity
    lines = [
        "# Cloud Cost & Security Guardian — scan report",
        "",
        f"- **Account:** {result.account}",
        f"- **Scanned:** {result.scanned_at}",
        f"- **Resources scanned:** {result.resources_scanned}",
        f"- **Security score:** {result.security_score}/100",
        f"- **Findings:** {len(result.findings)} "
        f"(critical {counts['critical']}, high {counts['high']}, "
        f"medium {counts['medium']}, low {counts['low']})",
        f"- **Estimated saving:** {result.estimated_monthly_saving:.2f}/month "
        f"({result.estimated_monthly_saving * 12:.2f}/year) — estimate based "
        "on the inventory's monthly_cost fields, not a billing guarantee.",
        "",
        "| Severity | Rule | Finding | Resource | Est. saving/mo |",
        "|---|---|---|---|---|",
    ]
    for f in result.sorted_findings():
        saving = f"{f.estimated_monthly_saving:.2f}" if f.estimated_monthly_saving else "—"
        lines.append(f"| {f.severity.value} | {f.rule_id} | {f.title} | "
                     f"`{f.resource_id}` | {saving} |")
    lines += ["", "## Details", ""]
    for f in result.sorted_findings():
        lines += [f"### [{f.severity.value.upper()}] {f.rule_id} — {f.title}",
                  f"- **Resource:** `{f.resource_id}` ({f.resource_type})",
                  f"- **Why it matters:** {f.detail}",
                  f"- **Fix:** {f.recommendation}", ""]
    return "\n".join(lines)


def to_html(result: ScanResult) -> str:
    counts = result.counts_by_severity
    score = result.security_score
    score_color = "#27ae60" if score >= 80 else "#e67e22" if score >= 50 else "#c0392b"
    cards = "".join(
        f'<div class="card"><div class="num" style="color:{_SEVERITY_COLORS[s]}">'
        f'{counts[s]}</div><div class="label">{s}</div></div>'
        for s in ("critical", "high", "medium", "low"))
    rows = ""
    for f in result.sorted_findings():
        color = _SEVERITY_COLORS[f.severity.value]
        saving = (f"~{f.estimated_monthly_saving:.2f}/mo"
                  if f.estimated_monthly_saving else "—")
        rows += (
            f'<tr><td><span class="badge" style="background:{color}">'
            f'{html.escape(f.severity.value)}</span></td>'
            f'<td>{html.escape(f.rule_id)}</td>'
            f'<td><strong>{html.escape(f.title)}</strong><br>'
            f'<span class="muted">{html.escape(f.detail)}</span><br>'
            f'<span class="fix">Fix: {html.escape(f.recommendation)}</span></td>'
            f'<td><code>{html.escape(f.resource_id)}</code><br>'
            f'<span class="muted">{html.escape(f.resource_type)}</span></td>'
            f'<td>{saving}</td></tr>')
    if not rows:
        rows = '<tr><td colspan="5">No findings. Nothing to fix.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloud Cost &amp; Security Guardian — report</title>
<style>
 body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;
 background:#0f172a;color:#e2e8f0}}
 .wrap{{max-width:1080px;margin:0 auto;padding:28px 20px 48px}}
 h1{{font-size:26px;margin:0 0 4px}} .muted{{color:#94a3b8;font-size:13px}}
 .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
 gap:14px;margin:22px 0}}
 .card{{background:#1e293b;border:1px solid #334155;border-radius:14px;
 padding:18px;text-align:center}}
 .num{{font-size:34px;font-weight:700}} .label{{text-transform:uppercase;
 letter-spacing:.08em;font-size:12px;color:#94a3b8}}
 table{{width:100%;border-collapse:collapse;background:#1e293b;
 border:1px solid #334155;border-radius:14px;overflow:hidden}}
 th,td{{text-align:left;padding:12px 14px;border-bottom:1px solid #334155;
 vertical-align:top;font-size:14px}}
 th{{color:#94a3b8;text-transform:uppercase;font-size:11px;letter-spacing:.08em}}
 .badge{{color:#fff;padding:2px 9px;border-radius:999px;font-size:11px;
 font-weight:700;text-transform:uppercase}}
 .fix{{color:#7dd3fc}} code{{color:#fbbf24}}
 footer{{margin-top:18px;color:#64748b;font-size:12px}}
</style></head><body><div class="wrap">
<h1>Cloud Cost &amp; Security Guardian</h1>
<div class="muted">Account: {html.escape(result.account)} · Scanned:
{html.escape(result.scanned_at)} · {result.resources_scanned} resources</div>
<div class="grid">
 <div class="card"><div class="num" style="color:{score_color}">{score}/100</div>
 <div class="label">security score</div></div>
 {cards}
 <div class="card"><div class="num" style="color:#27ae60">
 {result.estimated_monthly_saving:.2f}</div>
 <div class="label">est. saving / month</div></div>
</div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th>
<th>Resource</th><th>Saving</th></tr></thead><tbody>{rows}</tbody></table>
<footer>Savings are estimates from the inventory's monthly_cost fields, not
billing guarantees. Generated locally by Cloud Cost &amp; Security Guardian;
no data left this machine.</footer>
</div></body></html>
"""
