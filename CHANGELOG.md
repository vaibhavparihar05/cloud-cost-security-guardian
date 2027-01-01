# Changelog

All notable changes to this project are documented here, updated with
every commit/release. Format follows Keep a Changelog; versions follow
Semantic Versioning.

## [0.13.0] — 2027-01-01

### Added
- Three new checks (35 checks total, SEC001–SEC026 /
  COST001–COST008 / GOV001): SEC025 database backup retention under
  7 days (medium — 0 days stays SEC013; a problem noticed after a
  long weekend may have no clean backup left), SEC026 instance
  termination/deletion protection disabled (medium), COST008
  storage bucket has no lifecycle policy (low; no saving claimed,
  since the reclaimable amount depends on the objects, which the
  inventory does not report). Each fires only on an explicitly
  reported field; unknown stays silent.
- Wiring so the new checks fire from real inputs: AWS buckets
  report lifecycle configuration via
  `get_bucket_lifecycle_configuration` (no configuration is a
  known "off"), instances report termination protection via
  `describe_instance_attribute` (disableApiTermination), and RDS
  backup retention already collected now also feeds SEC025; GCP
  buckets report lifecycle rules and instances report
  `deletionProtection` (Cloud SQL retention is a count, not days,
  so SEC025 stays silent there); Terraform reads
  `disable_api_termination` and inline `lifecycle_rule` (absent
  inline rules stay unknown — a companion lifecycle-configuration
  resource is not merged). AWS/GCP providers remain beta and
  unverified against real accounts/projects.
- Sample inventory extended so all three new checks fire there
  (18 synthetic resources, 36 findings, score 7/100, ~181/month
  estimated waste) and `examples/sample_report.md` regenerated.
  The `--demo` inventory is unchanged (15 resources, 22 findings,
  score 11/100). 8 new tests (117 total); a duplicate unreachable
  `unittest.main()` at the end of the test file was removed.

## [0.12.0] — 2026-12-31

### Added
- AWS provider completion (beta, still unverified against a real
  account): the collector now also emits RDS databases
  (`describe_db_instances` + tags — SEC006 public, SEC005
  unencrypted, SEC013 no backups, SEC020 deletion protection off),
  ELBv2 load balancers (healthy targets counted across target
  groups via `describe_target_health` — COST007; no target groups
  is a known 0, a failed health call stays unknown, never a
  guessed 0), owned EBS snapshots (age from `StartTime`, encryption,
  public access via `describe_snapshot_attribute`
  create-volume permission — SEC011/COST005/SEC005) and ACM
  certificates (issued + expired, expiry via `describe_certificate`
  — SEC010). Until now those checks could only fire on AWS from
  inventory files, while GCP already collected the equivalents.
  Each new service (RDS/ELBv2/ACM, and snapshots inside EC2)
  degrades independently: a permission failure skips that section
  with a printed note, and unknown fields are omitted, never
  guessed. Pure mappers plus fake-client collector tests, offline
  as before.
- SEC005 (storage not encrypted at rest) now also covers `snapshot`
  resources, and the Terraform mapper reads `encrypted` on
  `aws_ebs_snapshot`. Check count unchanged: 32 checks
  (SEC001–SEC024 / COST001–COST007 / GOV001).
- 7 new tests (109 total). Demo unchanged: 15 synthetic resources,
  22 findings, score 11/100, ~181/month estimated waste; sample
  inventory unchanged (33 findings, score 7/100). AWS/GCP providers
  remain beta and unverified against real accounts/projects.

## [0.11.0] — 2026-12-30

### Added
- Three new security checks (32 checks total, SEC001–SEC024 /
  COST001–COST007 / GOV001): SEC022 instance allows IMDSv1, IMDSv2
  not required (high — the SSRF credential-theft path), SEC023 bucket
  public-access guardrail not enforced (high — private today, one
  policy change from public), SEC024 bucket still allows legacy
  ACL-based access (medium — a second permission system beside
  IAM/policy). Each fires only on an explicitly reported field
  (`imdsv2_required`, `public_access_guardrail_enabled`,
  `acl_access_disabled`); unknown stays silent, as with every other
  rule.
- Wiring so the new checks fire from real inputs, not just inventory
  files: AWS instances report `imdsv2_required` from
  `MetadataOptions.HttpTokens` (a disabled metadata endpoint stays
  silent), S3 buckets report Block Public Access via
  `get_public_access_block` (all four settings must be on;
  `NoSuchPublicAccessBlockConfiguration` is a known "off", not a
  guess) and Object Ownership via `get_bucket_ownership_controls`
  (`BucketOwnerEnforced` disables ACLs; no ownership controls at all
  means ACLs were never disabled); GCP buckets report public access
  prevention (SEC023 only when `enforced` — `inherited` may be
  enforced by an org policy above the bucket, so it stays unknown)
  and uniform bucket-level access (SEC024); Terraform mapping reads
  `metadata_options.http_tokens` and treats an inline canned `acl`
  on `aws_s3_bucket` as ACL-based access in use. AWS/GCP providers
  remain beta and unverified against real accounts/projects.
- Sample inventory extended so all three new checks fire there
  (17 synthetic resources, 33 findings, score 7/100, ~181/month
  estimated waste) and `examples/sample_report.md` regenerated.
  The `--demo` inventory is unchanged (15 resources, 22 findings,
  score 11/100). The synthetic Terraform plan now also fires SEC024
  on both buckets (inline canned ACLs): 12 findings, score 20/100.
  8 new tests (102 total).

## [0.10.0] — 2026-12-29

### Added
- Three new security checks (29 checks total, SEC001–SEC021 /
  COST001–COST007 / GOV001): SEC019 compute instance has a public IP
  address (medium — sometimes intentional, always worth confirming),
  SEC020 database deletion protection disabled (medium), SEC021
  storage bucket access logging disabled (low). Each fires only on an
  explicitly reported field (`has_public_ip`/`public_ip_address`,
  `deletion_protection_enabled`, `access_logging_enabled`); unknown
  stays silent, as with every other rule.
- Wiring so the new checks fire from real inputs, not just inventory
  files: AWS instances report `has_public_ip` from `PublicIpAddress`
  and S3 buckets report access logging via `get_bucket_logging`
  (per-bucket failure becomes a note, scan continues); GCP instances
  report `has_public_ip` from network-interface access configs
  (omitted when interfaces are not reported) and Cloud SQL reports
  `deletionProtectionEnabled`; Terraform mapping reads
  `associate_public_ip_address`/`public_ip`, `deletion_protection`
  and the S3 `logging` block. AWS/GCP providers remain beta and
  unverified against real accounts/projects.
- Sample inventory extended so all three new checks fire there
  (17 synthetic resources, 30 findings, score 7/100, ~181/month
  estimated waste) and `examples/sample_report.md` regenerated.
  The `--demo` inventory is unchanged (15 resources, 22 findings,
  score 11/100).

### Fixed
- `tests/test_guardian.py` contained an exact duplicate of its first
  ~790 lines (the second copy shadowed the first, so those tests ran
  once, not twice). Duplicate removed; test count unchanged by the
  removal itself, then 8 new tests added (94 total).

## [0.9.0] — 2026-12-28

### Added
- GCP provider hardening (beta, still unverified against a real
  project), mirroring the v0.8.0 AWS work: the collector is refactored
  into pure, unit-tested mappers plus injectable client adapters
  (synthetic GCP-shaped responses, fake clients in tests — no live
  GCP) and now also emits Compute snapshots (age from
  `creationTimestamp`, public-access via IAM — SEC011/COST005) and
  images (public-access via IAM — SEC015), SSL certificates (expiry —
  SEC010), Cloud SQL instances as `database` (public IPv4 + open
  authorized networks — SEC006; automated backups disabled — SEC013;
  retained-backup count is not days, so enabled backups report no
  retention number), and service accounts as `iam_user` (oldest
  enabled user-managed key age — SEC009; project `roles/owner` /
  `roles/editor` — SEC008, which now recognises those GCP roles;
  no console/MFA or last-activity fields exist for service accounts,
  so SEC007/SEC012 stay silent). Running instances get
  `avg_cpu_percent_14d` from Cloud Monitoring CPU utilization,
  enabling COST001 live. Disabled firewall rules are ignored, and
  unknown fields are omitted, never guessed — a bucket/image/snapshot
  whose IAM policy cannot be read now reports no public-access
  verdict instead of a guessed "private". GKE is deliberately not
  collected: no existing inventory type/rule maps to it cleanly.
- Graceful per-service failure: storage/compute/Cloud SQL/IAM collect
  independently; a permission failure or disabled API skips that
  section, adds a note (printed to stderr by the CLI, like AWS), and
  the scan continues with partial data instead of crashing.
- `google-cloud-monitoring` and `google-api-python-client` added to
  the optional GCP requirements (Cloud SQL/IAM/project-policy list
  calls use the discovery APIs); each library is imported
  independently, so a missing one skips only its sections.
- 13 new unit tests (86 total). Demo unchanged: 15 synthetic
  resources, 22 findings, score 11/100, ~181/month estimated waste;
  20 rules; AWS/GCP providers still beta/unverified; verifying GCP
  against a real sandbox project remains a roadmap item needing
  explicit approval before any project/billing exposure.

## [0.8.0] — 2026-12-28

### Added
- AWS provider hardening (beta, still unverified against a real
  account): the boto3 collector is refactored into pure, unit-tested
  mappers (synthetic boto3-shaped responses, fake clients in tests —
  no live AWS) and now emits `machine_image` for owned AMIs
  (`describe_images Owners=["self"]`, public flag + block-device
  encryption) and `root_account` (MFA/access keys from
  `get_account_summary`, last-used parsed from the IAM credential
  report), so SEC015–SEC018 fire from live scans. Running instances
  get `avg_cpu_percent_14d` from CloudWatch `CPUUtilization`, enabling
  COST001 live; memory is not a standard EC2 metric, so
  `avg_memory_percent_14d` is never set and COST002 stays silent.
  Security groups now include IPv6 ranges and expand wide port
  ranges to the sensitive ports inside them; S3 versioning and IAM
  console access (login profile) are collected; unknown fields are
  omitted, never guessed.
- Graceful per-service failure: S3/EC2/IAM collect independently; a
  permission failure skips that section, adds a note (printed to
  stderr by the CLI), and the scan continues with partial data
  instead of crashing. No root resource is invented when IAM is
  denied.
- 9 new unit tests (73 total). Demo unchanged: 15 synthetic
  resources, 22 findings, score 11/100, ~181/month estimated waste;
  20 rules; AWS/GCP providers still beta/unverified; verifying AWS
  against a real sandbox account remains a roadmap item needing
  explicit approval before any account/billing exposure.

## [0.7.0] — 2026-12-28

### Added
- Terraform/IaC scanning mode (roadmap item): `guardian scan
  --terraform-plan FILE` parses `terraform show -json` plan output
  (`planned_values`, recursing into child modules, `data` resources
  skipped; `resource_changes[].change.after` fallback) and
  `guardian scan --tfstate FILE` parses `.tfstate` JSON, mapping AWS
  resources into the existing inventory so all 20 rules and the
  `--fail-on` CI gate work pre-apply. Mapped: S3 buckets (public ACL
  or wildcard-principal policy, versioning, encryption config),
  security groups + standalone ingress rules (wide ranges expand to
  the sensitive ports inside them), EC2 instances, RDS instances
  (public/unencrypted/no backups), EBS volumes/snapshots, Elastic IPs,
  IAM users, load balancers, AMIs, ACM certificates.
  `Environment`/`Owner` tags normalise to `env`/`owner`; resource IDs
  are Terraform addresses. Honest limits, documented in README and
  INSTRUCTIONS: no HCL parsing, unmapped types/providers skipped,
  companion resources (e.g. `aws_s3_bucket_acl`) not merged, unknown
  fields stay silent instead of guessing, and no cost/utilisation
  data exists in Terraform JSON so those cost rules stay silent.
  Malformed/missing/non-Terraform JSON exits with a clear error.
- Synthetic example `examples/sample_terraform_plan.json` (6 mapped
  resources, 10 findings, score 26/100; unmapped queue skipped).
- 9 new unit tests for plan/state mapping, range expansion, public
  policy detection, unknown-field silence, malformed input and CLI
  wiring (64 total). Demo unchanged: 15 synthetic resources, 22
  findings, score 11/100, ~181/month estimated waste; 20 rules;
  AWS/GCP providers still beta/unverified.

## [0.6.0] — 2026-12-28

### Added
- Dashboard cost/score trend from saved scan history (roadmap item):
  `guardian serve --history-dir DIR` adds a trend section to the local
  dashboard — inline-SVG charts for security score, findings and
  estimated saving (oldest to newest, zero external dependencies) plus
  a per-scan table — and serves the same data as JSON at
  `/api/history` (`configured`, `scans`, `trend`). History is re-read
  on every request, so scheduled scans saved while the dashboard runs
  appear without a restart. Missing/empty/malformed history renders an
  explanatory empty state instead of erroring; malformed numbers in a
  hand-edited report render as 0, and history text is HTML-escaped.
  Savings stay labelled estimates and demo history synthetic.
- 7 new unit tests for trend rendering (multi/empty/single/malformed)
  and the dashboard history API (55 total). Demo unchanged: 15
  synthetic resources, 22 findings, score 11/100, ~181/month estimated
  waste; 20 rules; AWS/GCP providers still beta/unverified.

## [0.5.0] — 2026-12-27

### Added
- Machine-image and root-account rules: SEC015 public machine image
  (AMI, critical), SEC016 root account without MFA (critical), SEC017
  root account with active access keys (critical), SEC018 root account
  used within 30 days (high). SEC005 (unencrypted at rest) now also
  covers `machine_image` resources. New inventory types `machine_image`
  and `root_account` are documented in INSTRUCTIONS.md; unknown root
  fields stay silent rather than guessing. The AWS/GCP beta collectors
  do not emit these types yet — they arrive via inventory files for now.
- Sample inventory/report extended with a public unencrypted image and
  an at-risk root account (17 synthetic resources, 27 findings, score
  11/100, ~181/month estimated waste); the `--demo` inventory is
  unchanged (15 resources, 22 findings).
- 6 new unit tests for the image/root rules (48 total).

## [0.4.0] — 2026-12-26

### Added
- Scan history: `guardian scan --history-dir DIR` saves the full JSON
  report under a timestamped name (atomic write, never overwrites an
  existing report; saved before `--min-severity` filtering so history
  is always complete). `guardian history DIR [--format json] [--limit N]`
  lists saved scans oldest-first with score, findings, critical/high
  counts and estimated saving, plus the overall trend. Malformed or
  foreign files in the directory are skipped; a missing directory is an
  empty history. Pair with cron/Task Scheduler for scheduled scans at
  zero cloud cost. `guardian-history/` is git-ignored.
- 6 new unit tests for history save/load/trend and the CLI wiring
  (42 total).

## [0.3.0] — 2026-12-26

### Added
- GCP provider (beta): pure, unit-tested mapping functions for Cloud
  Storage buckets (public access via allUsers/allAuthenticatedUsers IAM
  bindings), Compute instances, VPC firewall rules (ingress allow rules
  mapped to security groups; port ranges expanded to sensitive ports),
  persistent disks, snapshots and reserved addresses — plus an optional
  read-only live collector (`guardian scan --gcp --project ID`,
  `requirements-gcp.txt`). Live collector not yet verified against a
  real GCP project; developed at zero cost with synthetic data.
- 6 new unit tests for the GCP mappers (36 total).

## [0.2.0] — 2026-12-25

### Added
- 5 new rules (18 total): SEC011 public snapshot (critical), SEC012 IAM
  user inactive >90 days, SEC013 database with no automated backups,
  SEC014 bucket versioning disabled, COST007 load balancer with no
  healthy targets. Demo inventory extended to 15 synthetic resources
  (22 findings, score 11/100, ~181/month estimated waste).
- Scan diffing: `guardian diff OLD.json NEW.json` reports new, resolved
  and unchanged findings plus score/saving movement, with
  `--fail-on-new <severity>` as a CI regression gate (text or JSON).
- 7 new unit tests (30 total).

### Changed
- Security-score per-severity caps now sum to 100 (critical 45, high 30,
  medium 15, low 10) so no single severity family can dominate the score.
- Sample inventory/report, dashboard HTML and demo summary image
  regenerated from the v0.2.0 demo scan.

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
