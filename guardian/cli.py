"""Command-line interface.

Examples:
    python -m guardian scan --demo
    python -m guardian scan --inventory examples/sample_inventory.json --format html -o report.html
    python -m guardian scan --demo --fail-on critical        # CI gate
    python -m guardian serve --demo --port 8765              # local dashboard
    python -m guardian diff old.json new.json --fail-on-new critical
    python -m guardian scan --demo --history-dir guardian-history
    python -m guardian history guardian-history   # score/findings trend
    python -m guardian serve --demo --history-dir guardian-history
    python -m guardian scan --aws --region ap-south-1        # read-only, beta
    python -m guardian scan --gcp --project my-project-id    # read-only, beta
    python -m guardian scan --terraform-plan plan.json       # terraform show -json
    python -m guardian scan --tfstate terraform.tfstate      # state file
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import alerts, dashboard, history, report, terraform
from .diff import diff_reports, diff_to_json, diff_to_text
from .models import Severity
from .providers.mock import demo_inventory
from .scanner import scan_inventory

_FORMATS = {"text": report.to_text, "json": report.to_json,
            "markdown": report.to_markdown, "html": report.to_html}


def _load_inventory(args) -> dict:
    if args.demo:
        return demo_inventory()
    if args.aws:
        from .providers.aws import collect_inventory
        inventory = collect_inventory(region=args.region)
        for note in inventory.get("notes", []):
            print(f"note: {note}", file=sys.stderr)
        return inventory
    if args.gcp:
        if not args.project:
            raise SystemExit("--gcp needs --project PROJECT_ID.")
        from .providers.gcp import collect_inventory
        inventory = collect_inventory(project=args.project)
        for note in inventory.get("notes", []):
            print(f"note: {note}", file=sys.stderr)
        return inventory
    if args.terraform_plan or args.tfstate:
        path = args.terraform_plan or args.tfstate
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except OSError as exc:
            raise SystemExit(f"Cannot read {path}: {exc.strerror or exc}")
        except ValueError as exc:
            raise SystemExit(f"{path} is not valid JSON: {exc}")
        source = os.path.basename(path)
        try:
            return (terraform.inventory_from_plan(data, source)
                    if args.terraform_plan
                    else terraform.inventory_from_state(data, source))
        except ValueError as exc:
            raise SystemExit(f"{path}: {exc}")
    if args.inventory:
        with open(args.inventory, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, list):  # bare list of resources is accepted
            data = {"account": args.inventory, "resources": data}
        return data
    raise SystemExit("Choose an input: --demo, --inventory FILE, "
                     "--terraform-plan FILE, --tfstate FILE, --aws, or --gcp.")


def _add_input_args(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--demo", action="store_true",
                       help="scan the built-in synthetic demo inventory")
    group.add_argument("--inventory", metavar="FILE",
                       help="scan an inventory JSON file (see examples/)")
    group.add_argument("--aws", action="store_true",
                       help="collect a read-only inventory from AWS (beta, "
                            "needs boto3 + read-only credentials)")
    group.add_argument("--gcp", action="store_true",
                       help="collect a read-only inventory from GCP (beta, "
                            "needs google-cloud libs + ADC credentials)")
    group.add_argument("--terraform-plan", metavar="FILE",
                       help="scan Terraform plan JSON (output of "
                            "`terraform show -json plan.tfplan`); mapped "
                            "AWS resource types only, no HCL parsing")
    group.add_argument("--tfstate", metavar="FILE",
                       help="scan a Terraform .tfstate JSON file; mapped "
                            "AWS resource types only")
    parser.add_argument("--region", default="ap-south-1",
                        help="AWS region for --aws (default ap-south-1)")
    parser.add_argument("--project", metavar="PROJECT_ID",
                        help="GCP project id for --gcp")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardian",
        description="Scan a cloud inventory for security risks and cost waste.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="run a scan and print/write a report")
    _add_input_args(scan)
    scan.add_argument("--format", choices=sorted(_FORMATS), default="text")
    scan.add_argument("-o", "--output", metavar="FILE",
                      help="write the report to FILE instead of stdout")
    scan.add_argument("--min-severity", choices=[s.value for s in Severity],
                      help="only show findings at or above this severity")
    scan.add_argument("--fail-on", choices=[s.value for s in Severity],
                      help="exit 1 if any finding is at or above this "
                           "severity (CI gate)")
    scan.add_argument("--alert-log", metavar="FILE",
                      help="append a JSON alert summary line to FILE")
    scan.add_argument("--webhook", action="store_true",
                      help="POST an alert summary to $GUARDIAN_WEBHOOK_URL")
    scan.add_argument("--history-dir", metavar="DIR",
                      help="also save the full JSON report into DIR "
                           "(timestamped, never overwritten) for "
                           "`guardian history` trend reporting; pair with "
                           "cron for scheduled scans")

    diff = sub.add_parser("diff", help="compare two saved JSON scan reports")
    diff.add_argument("old", metavar="OLD.json")
    diff.add_argument("new", metavar="NEW.json")
    diff.add_argument("--format", choices=["text", "json"], default="text")
    diff.add_argument("--fail-on-new", choices=[s.value for s in Severity],
                      help="exit 1 if a NEW finding is at or above this severity")

    hist = sub.add_parser("history",
                          help="summarise saved scan reports in a directory")
    hist.add_argument("directory", metavar="DIR",
                      help="directory written by scan --history-dir")
    hist.add_argument("--format", choices=["text", "json"], default="text")
    hist.add_argument("--limit", type=int, metavar="N",
                      help="only show the most recent N scans")

    serve = sub.add_parser("serve", help="serve the local dashboard")
    _add_input_args(serve)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--history-dir", metavar="DIR",
                       help="also show the saved-scan trend (score, "
                            "findings, estimated saving) from DIR, "
                            "written by scan --history-dir; served in "
                            "the page and at /api/history")

    args = parser.parse_args(argv)

    if args.command == "diff":
        with open(args.old, encoding="utf-8") as fh:
            old = json.load(fh)
        with open(args.new, encoding="utf-8") as fh:
            new = json.load(fh)
        diff = diff_reports(old, new)
        sys.stdout.write(diff_to_json(diff) + "\n" if args.format == "json"
                         else diff_to_text(diff))
        if args.fail_on_new:
            floor = Severity(args.fail_on_new).rank
            if any(Severity(f["severity"]).rank >= floor
                   for f in diff["introduced"]):
                return 1
        return 0

    if args.command == "history":
        rows = history.load_history(args.directory)
        if args.limit:
            rows = rows[-args.limit:]
        sys.stdout.write(history.history_to_json(rows) + "\n"
                         if args.format == "json"
                         else history.history_to_text(rows))
        return 0

    result = scan_inventory(_load_inventory(args))

    if args.command == "serve":
        dashboard.serve(result, host=args.host, port=args.port,
                        history_dir=args.history_dir)
        return 0

    if args.history_dir:
        # Save before --min-severity filtering: history must hold the
        # complete report, or trends/diffs against it would lie.
        saved = history.save_report(result.to_dict(), args.history_dir)
        print(f"Scan saved to history: {saved}", file=sys.stderr)

    if args.min_severity:
        floor = Severity(args.min_severity).rank
        result.findings = [f for f in result.findings
                           if f.severity.rank >= floor]

    output = _FORMATS[args.format](result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Report written to {args.output} "
              f"({len(result.findings)} findings, "
              f"score {result.security_score}/100, est. saving "
              f"{result.estimated_monthly_saving:.2f}/month)")
    else:
        sys.stdout.write(output)

    if args.alert_log:
        alerts.append_log(result, args.alert_log)
    if args.webhook:
        ok = alerts.send_webhook(result)
        print("Webhook alert sent." if ok else
              "Webhook alert not sent (check GUARDIAN_WEBHOOK_URL).",
              file=sys.stderr)

    if args.fail_on:
        floor = Severity(args.fail_on).rank
        if any(f.severity.rank >= floor for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
