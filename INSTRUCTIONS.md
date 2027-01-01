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
python3 -m guardian serve --demo --history-dir guardian-history  # + trend
python3 -m guardian scan --inventory examples/sample_inventory.json
python3 -m guardian scan --terraform-plan examples/sample_terraform_plan.json  # synthetic
```

Exit codes: `0` success; `1` when `--fail-on <severity>` is set and a
finding at/above that severity exists (use this as a CI gate).

## Verify it

```bash
python3 -m unittest discover -s tests -v   # expect: Ran 117 tests ... OK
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
| `storage_bucket` | `public_access`, `encrypted`, `versioning_enabled`, `access_logging_enabled`, `public_access_guardrail_enabled`, `acl_access_disabled`, `lifecycle_policy_enabled` |
| `security_group` | `ingress_rules: [{port, cidr}]` |
| `compute_instance` | `state`, `avg_cpu_percent_14d`, `avg_memory_percent_14d`, `stopped_days`, `monthly_cost`, `has_public_ip` / `public_ip_address`, `imdsv2_required`, `termination_protection_enabled` |
| `block_volume` | `attached_to`, `encrypted`, `monthly_cost` |
| `database` | `publicly_accessible`, `encrypted`, `backup_retention_days`, `deletion_protection_enabled`, `monthly_cost` |
| `iam_user` | `console_access`, `mfa_enabled`, `attached_policies`, `access_key_age_days`, `last_activity_days_ago` |
| `elastic_ip` | `associated_with`, `monthly_cost` |
| `snapshot` | `age_days`, `public_access`, `encrypted`, `monthly_cost` |
| `load_balancer` | `healthy_targets`, `monthly_cost` |
| `tls_certificate` | `expires_on` (ISO date) |
| `machine_image` | `public_access`, `encrypted` (AMI / cloud image) |
| `root_account` | `mfa_enabled`, `access_keys_active` (bool or count), `last_used_days_ago` |

Every resource may carry `name`, `region`, `monthly_cost` and
`tags: {env, owner}`. Unknown/missing fields are ignored; a malformed
resource never crashes the scan.

## Diff two scans

```bash
python3 -m guardian scan --demo --format json -o today.json
python3 -m guardian diff yesterday.json today.json
python3 -m guardian diff yesterday.json today.json --fail-on-new critical
```

A finding's identity is `(rule_id, resource_id)`. The diff reports new,
resolved and unchanged findings plus score/saving movement; `--fail-on-new`
exits 1 when a new finding at/above that severity appeared (regression gate).

## Scan history (scheduled scans)

```bash
python3 -m guardian scan --inventory inventory.json --history-dir guardian-history
python3 -m guardian history guardian-history            # table + trend
python3 -m guardian history guardian-history --format json --limit 7
```

Each scan saves its full JSON report into the directory under a
timestamped name; an existing report is never overwritten (a numeric
suffix is added instead), and the save happens before `--min-severity`
filtering so history always holds the complete report. `history` reads
only files that look like Guardian reports — malformed or foreign files
are skipped, and a missing directory is an empty history, not an error.
For scheduled scans, run the scan line from cron (Linux/macOS) or Task
Scheduler (Windows), e.g. daily at 09:00:

```cron
0 9 * * * cd /path/to/cloud-cost-security-guardian && python3 -m guardian scan --inventory inventory.json --history-dir guardian-history
```

To see the trend in the dashboard instead of the terminal:

```bash
python3 -m guardian serve --demo --history-dir guardian-history
# http://127.0.0.1:8765/            trend charts + per-scan table
# http://127.0.0.1:8765/api/history same data as JSON (scans + trend)
```

The trend section charts security score, findings and estimated saving
oldest-to-newest as inline SVG (no external dependencies), with a
per-scan table underneath. History is re-read on every request, so a
scan saved by cron while the dashboard runs appears on the next reload.
A missing, empty or malformed history directory shows an explanatory
empty state — never an error page — and malformed numbers in a
hand-edited report render as 0 rather than crashing the page. Savings
stay labelled estimates; demo history is synthetic data.

Saved reports can also be fed to `guardian diff` to see exactly which
findings appeared or were resolved between two dates. The default
`guardian-history/` directory is git-ignored; history is your data, not
something to commit by accident.

## Terraform / IaC mode

```bash
terraform plan -out plan.tfplan
terraform show -json plan.tfplan > plan.json
python3 -m guardian scan --terraform-plan plan.json --fail-on critical
python3 -m guardian scan --tfstate terraform.tfstate
```

Plan mode reads `planned_values.root_module.resources` (recursing into
child modules, skipping `data` resources), falling back to
`resource_changes[].change.after` when `planned_values` is absent.
State mode reads `resources[].instances[].attributes` from a `.tfstate`
file. Both map into the inventory schema above; resource IDs are the
Terraform addresses (e.g. `aws_s3_bucket.customer_uploads`), and
`Environment`/`Owner` tags are normalised to `env`/`owner`.

Mapped types: `aws_s3_bucket` (public ACL or wildcard-principal policy,
versioning, encryption and access-logging configuration),
`aws_security_group`,
`aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`
(ingress only; a wide range such as protocol `-1` expands to the
sensitive ports inside it), `aws_instance`
(`associate_public_ip_address` / `public_ip` → SEC019,
`metadata_options.http_tokens` → SEC022,
`disable_api_termination` → SEC026; an inline canned `acl` on
`aws_s3_bucket` → SEC024, inline `lifecycle_rule` → COST008 stays
silent — absent rules stay unknown since a companion
`aws_s3_bucket_lifecycle_configuration` is not merged),
`aws_db_instance` (`publicly_accessible`, `storage_encrypted`,
`backup_retention_period`, `deletion_protection` → SEC020),
`aws_ebs_volume`, `aws_ebs_snapshot` (`encrypted` → SEC005),
`aws_eip`, `aws_iam_user`,
`aws_lb`/`aws_alb`, `aws_ami`, `aws_acm_certificate`.

Coverage limits — read before trusting a clean scan:

- **No HCL parsing.** `.tf` files are not read; export JSON first.
- Unmapped resource types and other providers are skipped safely.
- Companion resources (`aws_s3_bucket_acl`,
  `aws_s3_bucket_versioning`, `aws_volume_attachment`, ...) are **not**
  merged into their parent, so a risk set only through a companion can
  be missed. Unknown fields stay unknown and rules stay silent rather
  than guessing (e.g. a volume with no `attachment` field is not
  reported unattached; an explicitly empty list is).
- Plan values that are unknown until apply are absent, so some
  findings only appear when scanning state after apply.
- Terraform JSON has no cost or utilisation data, so cost rules that
  need `monthly_cost`/CPU stay silent; estimated saving reads 0.
- Malformed JSON, a missing file, or JSON that is not plan/state
  output exits with a clear error message, never a traceback or a
  silently empty scan.

Try it on the synthetic example (6 mapped resources, 12 findings,
score 20/100; the `aws_sqs_queue` is skipped as unmapped):

```bash
python3 -m guardian scan --terraform-plan examples/sample_terraform_plan.json
```

## AWS mode (beta, read-only)

```bash
pip install -r requirements-aws.txt
# Credentials via the standard AWS chain (env vars / ~/.aws / role).
# Use a READ-ONLY IAM policy. Never commit keys to this repo.
python3 -m guardian scan --aws --region ap-south-1
```

Status: beta. Mapping functions and the collector are unit-tested
offline against synthetic boto3-shaped responses and fake clients
(no live AWS in tests); **not yet verified against a real account**.
Only list/describe/get calls are used, plus IAM credential-report
generation (report only); nothing is created or modified.

Collected: S3 buckets (public policy status, default encryption,
versioning, access logging via `get_bucket_logging` → SEC021, Block
Public Access via `get_public_access_block` → SEC023 — no
configuration at all counts as known-off, Object Ownership via
`get_bucket_ownership_controls` → SEC024, lifecycle configuration
via `get_bucket_lifecycle_configuration` → COST008 — no
configuration counts as known-off), EC2
security groups (IPv4+IPv6; wide port ranges expand to the sensitive
ports inside them), instances (incl. `has_public_ip` → SEC019,
`MetadataOptions.HttpTokens` → SEC022 — a disabled metadata endpoint
stays silent — and termination protection via
`describe_instance_attribute` → SEC026),
volumes, Elastic IPs,
owned AMIs (`machine_image`, so SEC015/SEC005 can fire), owned EBS
snapshots (age from `StartTime`, encryption, public access via
`describe_snapshot_attribute` create-volume permission, so SEC011/
COST005/SEC005 can fire), IAM users
(console access via login profile, MFA, attached policies), the
root account (`root_account`: MFA/access keys from
`get_account_summary`, last-used from the credential report, so
SEC016–SEC018 can fire), RDS databases (`database`: public access,
storage encryption, backup retention, deletion protection and tags,
so SEC006/SEC005/SEC013/SEC020/SEC025 can fire), ELBv2 load balancers
(`load_balancer`: healthy targets counted across target groups via
`describe_target_health`, so COST007 can fire — no target groups is a
known 0, a failed health call stays unknown) and ACM certificates
(`tls_certificate`: issued and expired certificates with expiry from
`describe_certificate`, so SEC010 can fire). Running instances also get
`avg_cpu_percent_14d` from CloudWatch `CPUUtilization` (daily
averages), enabling COST001 on live data; EC2 has no standard memory
metric, so `avg_memory_percent_14d` is never set and COST002 stays
silent on live scans.

Graceful degradation: S3/EC2/IAM/RDS/ELBv2/ACM are collected
independently (snapshots degrade separately inside EC2). If a
call fails (usually missing read permission), that section is skipped,
a `note: ... skipped (...)` line is printed to stderr, and the rest
of the scan still runs. Fields an API does not report are omitted —
never guessed — so rules stay silent on unknowns instead of firing on
invented data. Verify the collected inventory against your console
before trusting findings, and do not run it against production first.

## GCP mode (beta, read-only)

```bash
pip install -r requirements-gcp.txt
# Credentials via Application Default Credentials (gcloud auth
# application-default login, GOOGLE_APPLICATION_CREDENTIALS, or workload
# identity) with a read-only role such as roles/viewer. Never commit keys.
python3 -m guardian scan --gcp --project my-project-id
```

Status: beta. Mapping functions and the collector are unit-tested
offline against synthetic API-shaped objects and fake clients (no live
GCP in tests); **not yet verified against a real GCP project**. Only
list/get calls are used; nothing is created or modified.

Collected: Cloud Storage buckets (public-access via IAM bindings,
versioning, public access prevention → SEC023 only when `enforced`
since `inherited` may be enforced above the bucket, uniform
bucket-level access → SEC024, lifecycle rules → COST008), Compute
instances (deletion protection → SEC026), VPC firewall rules (mapped to security
groups; port ranges expand to the sensitive ports inside them, disabled
rules ignored), persistent disks, reserved addresses, snapshots
(age + public-access via IAM, so COST005/SEC011 can fire), images
(public-access via IAM, so SEC015 can fire), SSL certificates (expiry,
so SEC010 can fire), Cloud SQL instances (public IPv4 with an open
authorized network → SEC006; automated backups disabled → SEC013 —
retained-backup count is not days, so enabled backups report no
retention number rather than a guessed one; deletion protection →
SEC020) and service accounts
(oldest enabled user-managed key age → SEC009; project
`roles/owner`/`roles/editor` → SEC008; service accounts have no console
sign-in/MFA or reported last activity, so SEC007/SEC012 stay silent).
Instances report `has_public_ip` from their network interfaces
(SEC019; omitted when interfaces are not reported). Running
instances also get `avg_cpu_percent_14d` from Cloud Monitoring
`instance/cpu/utilization` (a 0.0–1.0 fraction, scaled to percent),
enabling COST001 on live data. GKE clusters are not collected yet — no
existing inventory type/rule maps to them cleanly.

Graceful degradation: storage/compute/Cloud SQL/IAM sections are
collected independently. If a call fails (usually missing read
permission or a disabled API), that section is skipped, a
`note: ... skipped (...)` line is printed to stderr, and the rest of
the scan still runs. Fields an API does not report — or a policy that
cannot be read — are omitted, never guessed, so rules stay silent on
unknowns instead of firing on invented data. Verify the collected
inventory against the console before trusting findings, sandbox
project first.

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
  rules.py         35 checks in 29 rule functions (pure)
  diff.py          compare two saved JSON reports (new/resolved/unchanged)
  history.py       saved scan history + score/findings/saving trend
  scanner.py       runs rules over an inventory
  report.py        text / JSON / Markdown / HTML renderers + trend charts
  dashboard.py     local dashboard server (stdlib only, /api/history)
  alerts.py        alert log + webhook
  terraform.py     Terraform plan/state JSON -> inventory (mapped AWS types)
  cli.py           argparse CLI (scan / serve / diff / history)
  providers/
    mock.py        synthetic demo inventory
    aws.py         boto3 read-only collector (beta, mappers tested)
    gcp.py         google-cloud read-only collector (beta, mappers tested)
tests/             117 unit tests (unittest; pytest-compatible)
examples/          sample inventory, synthetic Terraform plan, sample report
docs/screenshots/  demo summary image + generated dashboard HTML
```

## Safety rules for contributors (including future me)

- No secrets in code, commits or issues — environment variables only.
- Demo data stays clearly labelled synthetic; never present it as a real
  account, and never invent metrics, screenshots or deployment claims.
- Savings are estimates; label them that way everywhere.
- Read-only cloud access only, unless a change explicitly designs and
  documents a safe remediation flow with human approval.
