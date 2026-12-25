# Changelog

All notable changes to this project are documented here, updated with
every commit/release. Format follows Keep a Changelog; versions follow
Semantic Versioning.

## [0.1.0] — 2026-12-25

First working release. Built and verified locally with synthetic data at
zero cost; no real cloud account has been scanned yet.

### Added
- Scanner core: provider-neutral inventory model, `Finding`/`ScanResult`,
  0–100 security score with per-severity caps.
- 13 rules: SEC001–SEC010 (public bucket, open SSH/RDP, open database
  ports, open non-web ports, unencrypted storage, public database, IAM
  without MFA, IAM admin policy, old access keys, expiring/expired TLS
  certificates), COST001–COST006 (idle, oversized, unattached volume,
  unused IP, old snapshot, long-stopped instance), GOV001 (missing
  env/owner tags). Every finding carries severity, explanation, fix and,
  for cost rules, an estimated monthly saving.
- CLI (`python -m guardian scan|serve`): text/JSON/Markdown/HTML reports,
  `--min-severity`, `--fail-on` CI gate, `--alert-log`, `--webhook`.
- Local dashboard (stdlib HTTP server): HTML report at `/`, JSON at
  `/api/findings`, `/healthz`; binds to 127.0.0.1 by default.
- Alerts: append-only JSON log + optional webhook via
  `GUARDIAN_WEBHOOK_URL`.
- Synthetic demo inventory (13 resources) and
  `examples/sample_inventory.json` + generated `examples/sample_report.md`.
- AWS provider (beta): read-only boto3 collector for S3, EC2 and IAM;
  not yet verified against a real account.
- 23 unit tests (stdlib `unittest`, pytest-compatible), GitHub Actions CI
  (Python 3.10–3.12), Dockerfile, `.env.example`, MIT license.
- README with problem, architecture diagram, rules catalogue, honest
  limitations and roadmap; INSTRUCTIONS with schema and contributor guide.
