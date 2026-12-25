# Instructions — Cloud Cost & Security Guardian

Updated with every release/commit alongside CHANGELOG.md.

## Requirements

- Python 3.10 or newer. The core has **zero third-party dependencies**.
- Optional: `boto3` (only for `--aws`), `pytest` (tests also run on the
  standard-library `unittest`).

## Run it

```bash
python3 -m guardian scan --demo                 # text report, synthetic data
python3 -m guardian scan --demo --format json   # machine-readable
python3 -m guardian scan --demo --format html -o report.html
python3 -m guardian serve --demo                # http://127.0.0.1:8765
python3 -m guardian scan --inventory examples/sample_inventory.json
```

Exit codes: `0` success; `1` when `--fail-on <severity>` is set and a
finding at/above that severity exists (use this as a CI gate).

## Verify it

```bash
python3 -m unittest discover -s tests -v   # expect: Ran 23 tests ... OK
python3 -m guardian scan --demo --fail-on critical; echo $?   # expect 1
```

## Inventory schema (input format)

```json
{
  "account": "my-account",
  "resources": [
    {"id": "bucket-1", "type": "storage_bucket", "public_access": true,
     "encrypted": true, "monthly_cost": 6.20,
     "tags": {"env": "prod", "owner": "backend"}},
    {"id": "sg-1", "type": "security_group",
     "ingress_rules": [{"port": 22, "cidr": "0.0.0.0/0"}]},
    {"id": "i-1", "type": "compute_instance", "state": "running",
     "avg_cpu_percent_14d": 2.0, "avg_memory_percent_14d": 12.0,
     "monthly_cost": 74.0, "tags": {"env": "dev", "owner": "backend"}}
  ]
}
```

Supported `type` values and the fields rules read:

| type | fields |
|---|---|
| `storage_bucket` | `public_access`, `encrypted` |
| `security_group` | `ingress_rules: [{port, cidr}]` |
| `compute_instance` | `state`, `avg_cpu_percent_14d`, `avg_memory_percent_14d`, `stopped_days`, `monthly_cost` |
| `block_volume` | `attached_to`, `encrypted`, `monthly_cost` |
| `database` | `publicly_accessible`, `encrypted`, `monthly_cost` |
| `iam_user` | `console_access`, `mfa_enabled`, `attached_policies`, `access_key_age_days` |
| `elastic_ip` | `associated_with`, `monthly_cost` |
| `snapshot` | `age_days`, `monthly_cost` |
| `tls_certificate` | `expires_on` (ISO date) |

Every resource may carry `name`, `region`, `monthly_cost` and
`tags: {env, owner}`. Unknown/missing fields are ignored; a malformed
resource never crashes the scan.

## AWS mode (beta, read-only)

```bash
pip install -r requirements-aws.txt
# Credentials via the standard AWS chain (env vars / ~/.aws / role).
# Use a READ-ONLY IAM policy. Never commit keys to this repo.
python3 -m guardian scan --aws --region ap-south-1
```

Status: implemented against boto3, **not yet verified against a real
account**. Only list/describe/get calls are used; nothing is created or
modified. Verify the collected inventory against your console before
trusting findings, and do not run it against production first.

## Alerts

```bash
cp .env.example .env   # then set GUARDIAN_WEBHOOK_URL in your shell/env
GUARDIAN_WEBHOOK_URL=https://... python3 -m guardian scan --demo --webhook
python3 -m guardian scan --demo --alert-log alerts.jsonl
```

The webhook receives a JSON summary (score, counts, estimated saving, top
findings). No credentials are sent. Alerting failures never fail the scan.

## Add a rule

1. Write a pure function in `guardian/rules.py`: resource dict in,
   `Finding` / list of findings / `None` out. Use the next free rule ID
   in its family (SEC/COST/GOV) and write the fix recommendation for a
   human, not for the scanner.
2. Add it to `ALL_RULES`.
3. Add tests in `tests/test_guardian.py` (fires when it should, silent
   when healthy).
4. Update the README rules table, this file if the schema changed, and
   CHANGELOG.md — in the same commit.

## Project layout

```
guardian/
  models.py        Finding, ScanResult, severity/category, scoring
  rules.py         13 detection rules (pure functions)
  scanner.py       runs rules over an inventory
  report.py        text / JSON / Markdown / HTML renderers
  dashboard.py     local dashboard server (stdlib only)
  alerts.py        alert log + webhook
  cli.py           argparse CLI (scan / serve)
  providers/
    mock.py        synthetic demo inventory
    aws.py         boto3 read-only collector (beta)
tests/             23 unit tests (unittest; pytest-compatible)
examples/          sample inventory + generated sample report
docs/screenshots/  demo summary image + generated dashboard HTML
```

## Safety rules for contributors (including future me)

- No secrets in code, commits or issues — environment variables only.
- Demo data stays clearly labelled synthetic; never present it as a real
  account, and never invent metrics, screenshots or deployment claims.
- Savings are estimates; label them that way everywhere.
- Read-only cloud access only, unless a change explicitly designs and
  documents a safe remediation flow with human approval.
