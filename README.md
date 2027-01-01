# Cloud Cost & Security Guardian

**Status: v0.13.0 — working scanner with synthetic demo data; real-cloud providers are beta (see below).**

A Python tool that scans a cloud inventory and reports two things engineers
usually find out about too late:

1. **Security risks** — public storage buckets, SSH/database ports open to
   the internet, unencrypted storage, public databases, IAM users without
   MFA or with full admin, expiring TLS certificates.
2. **Money waste** — idle and oversized instances, unattached volumes,
   unused reserved IPs, stale snapshots, long-stopped instances — each with
   an estimated monthly saving.

Every finding comes with a severity, a plain-English explanation of why it
matters, and a concrete fix. The scan also produces a 0–100 security score.

> Built by [Vaibhav Parihar](https://github.com/vaibhavparihar05), Pune —
> full-stack developer (Java/Spring Boot, Python, SQL) building toward
> cloud/DevOps/security engineering. AWS/GCP exposure; this project is how
> I am learning cloud security and cost engineering by building, in public.

## Demo (30 seconds, zero cost, no cloud account)

```bash
git clone https://github.com/vaibhavparihar05/cloud-cost-security-guardian.git
cd cloud-cost-security-guardian
python3 -m guardian scan --demo            # text report on synthetic data
python3 -m guardian serve --demo           # dashboard at http://127.0.0.1:8765
```

The demo inventory is **synthetic** (invented resources, illustrative
costs) and deliberately unhealthy, so you can see every rule family fire:
22 findings, score 11/100, ~181/month estimated waste. A healthy inventory
scores 100 with no findings (covered by tests).

![Demo scan summary](docs/screenshots/demo-summary.png)

*Summary card generated from the actual demo scan output above. The full
interactive dashboard is the HTML report: `python3 -m guardian scan --demo
--format html -o report.html`.*

## What works today (v0.13.0)

- **35 checks** across security (SEC001–SEC026), cost (COST001–COST008)
  and governance (GOV001), in 29 small pure rule functions, unit-tested
  offline. Each fires only on an explicitly reported field; unknown
  stays silent. New in v0.13.0: SEC025 database backup retention under
  7 days, SEC026 instance termination/deletion protection disabled,
  COST008 bucket without a lifecycle policy (no saving claimed — the
  reclaimable amount depends on the objects).
- **CLI** with text / JSON / Markdown / HTML reports, `--min-severity`
  filtering, and `--fail-on critical` as a CI gate (exit code 1).
- **Local dashboard** (standard library only, no dependencies) serving the
  HTML report at `/`, machine-readable JSON at `/api/findings`, and —
  with `serve --history-dir DIR` — the saved-scan trend at `/` and
  `/api/history`.
- **Scan diffing**: `guardian diff old.json new.json` shows new, resolved
  and unchanged findings plus score/saving movement, with
  `--fail-on-new critical` as a regression gate.
- **Scan history**: `scan --history-dir DIR` saves the full JSON report
  (timestamped, never overwritten; saved before `--min-severity`
  filtering so history is always complete), and `guardian history DIR`
  shows score/findings/estimated-saving per scan plus the overall trend.
  Pair with cron for scheduled scans at zero cloud cost.
- **Dashboard trend**: `serve --history-dir DIR` adds inline-SVG charts
  (score, findings, estimated saving — oldest to newest, no external
  dependencies) and a per-scan table to the dashboard, plus the same
  data as JSON at `/api/history`. History is re-read on every request,
  so newly saved scheduled scans appear without a restart; a missing,
  empty or malformed history directory renders an explanatory empty
  state instead of erroring.
- **Alerts**: append-only JSON alert log and an optional webhook POST
  (URL from `GUARDIAN_WEBHOOK_URL`, never from code).
- **Inventory-file input**: scan any JSON inventory matching the documented
  schema (`examples/sample_inventory.json`), so the core is provider-neutral.
- **Terraform/IaC scanning**: `scan --terraform-plan plan.json` (output of
  `terraform show -json plan.tfplan`) and `scan --tfstate terraform.tfstate`
  map Terraform resources into the same inventory, so risks are found
  before deploy and `--fail-on critical` works as a pre-apply CI gate.
  Mapped AWS types: S3 buckets (public ACL/policy, versioning, encryption
  and access-logging config), security groups and standalone ingress
  rules (port ranges expanded to the sensitive ports inside them), EC2
  instances (incl. public-IP association, `metadata_options`
  IMDSv2 requirement and `disable_api_termination`), RDS instances (public,
  unencrypted, no backups, deletion protection), EBS volumes/snapshots,
  Elastic IPs, IAM users, load balancers, AMIs and ACM certificates.
  Honest limits: this is **not** an HCL parser (`.tf` files are not read),
  unmapped types/providers are skipped, companion resources such as
  `aws_s3_bucket_acl` are not merged into their parent, unknown-until-apply
  values stay unknown, and Terraform JSON carries no cost/utilisation
  data, so cost rules needing those fields stay silent. Synthetic
  example: `examples/sample_terraform_plan.json` (6 mapped resources,
  12 findings, score 20/100).
- **117 unit tests**, zero-dependency core (Python 3.10+ standard library),
  GitHub Actions CI on every push/PR, Dockerfile included.
- **AWS provider (beta)**: read-only boto3 collector for S3 (public
  policy, encryption, versioning), EC2 security groups (IPv4+IPv6, port
  ranges expanded), instances, volumes, IPs, **AMIs**, **EBS snapshots**
  (age, encryption, public via create-volume permission — SEC011/
  COST005/SEC005), IAM users, plus the **root account** (MFA/access
  keys from the account summary, last-used from the credential report)
  — so SEC015–SEC018 fire from a live scan, not just inventory files.
  It also collects **RDS databases** (public, encryption, backup
  retention, deletion protection, tags — SEC006/SEC005/SEC013/SEC020),
  **ELBv2 load balancers** (healthy targets counted across target
  groups — COST007; a failed health call stays unknown, never a
  guessed 0) and **ACM certificates** (issued + expired, expiry —
  SEC010). Running instances get 14-day
  average CPU from CloudWatch, so the idle rule (COST001) works on live
  data; memory is not a standard EC2 metric, so COST002 stays silent.
  Instances report `has_public_ip` (SEC019) and IMDSv2 requirement
  (SEC022, from `MetadataOptions`); buckets report access logging
  (SEC021, via `get_bucket_logging`), Block Public Access (SEC023,
  via `get_public_access_block`; no configuration at all is a known
  "off", not a guess), Object Ownership (SEC024,
  `BucketOwnerEnforced` disables ACLs) and lifecycle configuration
  (COST008, via `get_bucket_lifecycle_configuration`; no
  configuration is a known "off"). Instances also report termination
  protection (SEC026, via `describe_instance_attribute`
  disableApiTermination), and RDS backup retention under 7 days
  fires SEC025. Each service is
  collected independently: a permission failure skips
  that section with a printed note instead of crashing the scan, and
  unknown fields are omitted, never guessed. The mapping layer and
  collector are unit-tested offline against synthetic boto3-shaped
  responses and fake clients, but it is **not yet verified against a
  real AWS account** — developed at zero cost. Run it first on a sandbox
  account with a read-only policy and sanity-check the inventory.
- **GCP provider (beta)**: read-only collector for Cloud Storage buckets
  (public-access via IAM bindings), Compute instances, VPC firewall rules
  (mapped to security groups, port ranges expanded; disabled rules
  ignored), persistent disks, reserved addresses, **snapshots and images**
  (public-access via IAM, so SEC011/SEC015 fire from a live scan), **SSL
  certificates** (SEC010), **Cloud SQL** instances (public IPv4 + open
  authorized networks → SEC006, backups disabled → SEC013) and **service
  accounts** (user-managed key age → SEC009, `roles/owner`/`roles/editor`
  → SEC008). Instances report `has_public_ip` from their network
  interfaces (SEC019), deletion protection (SEC026) and Cloud SQL
  reports deletion protection (SEC020). Buckets report public access
  prevention (SEC023 only when `enforced` — `inherited` may be
  enforced by an org policy above the bucket, so it stays unknown),
  uniform bucket-level access (SEC024) and lifecycle rules
  (COST008). Cloud SQL backup retention is a count, not days, so
  SEC025 stays silent there rather than guessing. Running instances get 14-day average CPU from Cloud
  Monitoring, so the idle rule (COST001) works on live data. Each service
  is collected independently: a permission failure or disabled API skips
  that section with a printed note instead of crashing the scan, and
  unknown fields are omitted, never guessed (e.g. a bucket whose IAM
  policy cannot be read reports no public-access verdict at all). The
  mapping layer and collector are unit-tested offline against synthetic
  API-shaped objects and fake clients, but it is **not yet verified
  against a real GCP project** — developed at zero cost. Same
  sandbox-first advice. GKE clusters are not collected yet: no existing
  inventory type/rule maps to them cleanly, so they are left out rather
  than forced into a wrong shape.

## Rules catalogue

| Rule | Severity | Finds |
|---|---|---|
| SEC001 | critical | Publicly accessible storage bucket |
| SEC002 | critical | SSH/RDP open to `0.0.0.0/0` |
| SEC003 | high | Database/cache port open to the internet |
| SEC004 | medium | Other non-web port open to the internet |
| SEC005 | high | Storage not encrypted at rest |
| SEC006 | critical | Publicly accessible database |
| SEC007 | high | IAM console user without MFA |
| SEC008 | high | IAM user with full administrator policy |
| SEC009 | medium | IAM access key older than 90 days |
| SEC010 | medium/critical | TLS certificate expiring ≤30 days / expired |
| COST001 | medium | Idle instance (avg CPU <5% over 14 days) |
| COST002 | low | Oversized instance (low CPU + memory) |
| COST003 | medium | Unattached block volume |
| COST004 | low | Unused reserved public IP |
| COST005 | low | Snapshot older than 90 days |
| COST006 | low | Instance stopped >30 days |
| SEC011 | critical | Publicly accessible snapshot |
| SEC012 | medium | IAM user inactive >90 days |
| SEC013 | high | Database with no automated backups |
| SEC014 | medium | Storage bucket versioning disabled |
| SEC015 | critical | Publicly accessible machine image (AMI) |
| SEC016 | critical | Root account without MFA |
| SEC017 | critical | Root account with active access keys |
| SEC018 | high | Root account used within 30 days |
| COST007 | medium | Load balancer with no healthy targets |
| GOV001 | low | Missing `env`/`owner` tags (cost attribution) |
| SEC019 | medium | Compute instance has a public IP address |
| SEC020 | medium | Database deletion protection disabled |
| SEC021 | low | Storage bucket access logging disabled |
| SEC022 | high | Instance allows IMDSv1 (IMDSv2 not required) |
| SEC023 | high | Bucket public-access guardrail not enforced |
| SEC024 | medium | Bucket still allows legacy ACL-based access |
| SEC025 | medium | Database backup retention under 7 days |
| SEC026 | medium | Instance termination/deletion protection disabled |
| COST008 | low | Storage bucket has no lifecycle policy |

Savings are **estimates** derived from each resource's `monthly_cost`
field in the inventory (oversized = roughly half, assuming one size down).
They are not billing guarantees.

## Architecture

```mermaid
flowchart LR
    A[Demo inventory<br/>synthetic] --> D[Scanner]
    B[Inventory JSON file<br/>any provider] --> D
    C[AWS / GCP providers<br/>read-only, beta] --> D
    T[Terraform plan / state JSON<br/>mapped AWS types] --> D
    D --> E[35 checks<br/>security · cost · governance]
    E --> F[ScanResult<br/>score · findings · savings]
    F --> G[Reports<br/>text · JSON · Markdown · HTML]
    F --> H[Local dashboard<br/>/ · /api/findings · /api/history]
    F --> I[Alerts<br/>log file · webhook]
    D --> J[History<br/>saved reports / trend]
```

Design choice: the core never talks to a cloud API. Providers only have to
emit the inventory shape, so every rule is testable offline, scans are
reproducible, and adding GCP/Azure later means writing one collector, not
touching the rules.

## Usage

```bash
# Scan your own inventory file
python3 -m guardian scan --inventory examples/sample_inventory.json

# Terraform/IaC: find the risk before it is deployed (pre-apply CI gate)
terraform show -json plan.tfplan > plan.json
python3 -m guardian scan --terraform-plan plan.json --fail-on critical
python3 -m guardian scan --tfstate terraform.tfstate
python3 -m guardian scan --terraform-plan examples/sample_terraform_plan.json  # synthetic

# Reports
python3 -m guardian scan --demo --format json
python3 -m guardian scan --demo --format markdown -o report.md
python3 -m guardian scan --demo --format html -o report.html

# CI gate: fail the build on critical findings
python3 -m guardian scan --inventory inventory.json --fail-on critical

# What changed since the last scan? (regression gate on new criticals)
python3 -m guardian scan --demo --format json -o today.json
python3 -m guardian diff yesterday.json today.json --fail-on-new critical

# Scheduled scans + history trend (e.g. daily from cron)
python3 -m guardian scan --inventory inventory.json --history-dir guardian-history
python3 -m guardian history guardian-history
python3 -m guardian serve --demo --history-dir guardian-history  # trend charts + /api/history

# Alerts
GUARDIAN_WEBHOOK_URL=https://hooks.example.com/... \
  python3 -m guardian scan --demo --webhook --alert-log alerts.jsonl

# AWS (beta, read-only): needs boto3 and read-only credentials in the
# standard AWS credential chain — never commit keys.
pip install -r requirements-aws.txt
python3 -m guardian scan --aws --region ap-south-1

# GCP (beta, read-only): needs google-cloud libs + Application Default
# Credentials with a read-only role. Never commit service-account keys.
pip install -r requirements-gcp.txt
python3 -m guardian scan --gcp --project my-project-id

# Docker
docker build -t guardian . && docker run --rm guardian scan --demo
```

See [INSTRUCTIONS.md](INSTRUCTIONS.md) for setup, the inventory schema,
how to add a rule, and how to verify everything. Change history is in
[CHANGELOG.md](CHANGELOG.md).

## Tests

```bash
python3 -m unittest discover -s tests -v   # 117 tests, no dependencies
# or: pip install pytest && pytest -q
```

## Roadmap

- [ ] Verify the AWS provider against a real (sandbox) account
      (needs Vaibhav's approval before any account/billing exposure);
      CloudWatch CPU for the idle rule landed in v0.8.0, memory needs
      the CloudWatch agent so COST002 stays inventory-only for now
- [x] GCP provider (read-only, beta) emitting the same inventory shape (v0.3.0)
- [x] More rules: public snapshots, unused IAM users, load balancers
      with no healthy targets, DB backups, bucket versioning (v0.2.0)
- [x] Scan diffing — new/resolved/unchanged findings (v0.2.0)
- [x] More rules: public/unencrypted machine images (AMI), root-account
      MFA/access-key/recent-use risks (v0.5.0)
- [x] Scheduled scans with saved report history (v0.4.0)
- [x] Cost/score trend history in the dashboard (v0.6.0)
- [x] Terraform/IaC scanning mode — plan/state JSON, mapped AWS types (v0.7.0)
- [x] AWS provider hardening — AMI/root-account emission, CloudWatch
      CPU, per-service failure notes, offline mapper tests (v0.8.0)
- [x] GCP provider hardening — Cloud SQL, images/snapshots, service
      accounts, SSL certificates, Cloud Monitoring CPU, per-service
      failure notes, offline mapper tests (v0.9.0)
- [x] More rules: public-IP instances, DB deletion protection, bucket
      access logging, wired into AWS/GCP/Terraform mappers (v0.10.0)
- [x] More rules: IMDSv1 allowed, bucket public-access guardrail,
      legacy ACL access, wired into AWS/GCP/Terraform mappers (v0.11.0)
- [x] AWS provider completion — RDS databases, ELBv2 load balancers,
      EBS snapshots, ACM certificates; SEC005 covers snapshots (v0.12.0)
- [x] More rules: short DB backup retention, termination protection,
      bucket lifecycle policy, wired into AWS/GCP/Terraform (v0.13.0)
- [ ] Verify the GCP provider against a real (sandbox) project
      (needs Vaibhav's approval before any project/billing exposure)

## Honest limitations

- Demo/sample data is synthetic; costs are illustrative.
- The AWS and GCP providers are beta and unverified against real
  cloud accounts/projects; their mapping layers are unit-tested offline.
- Savings are estimates from inventory fields, not provider billing data.
- Terraform mode reads plan/state JSON only (no HCL parsing), maps the
  listed AWS types/fields only, does not merge companion resources, and
  has no cost data — a clean Terraform scan is not proof the deployed
  account is clean.
- The dashboard is a local viewing tool (binds to 127.0.0.1); do not
  expose it to the internet as-is.
- This is a learning/portfolio project, not a replacement for a
  commercial CSPM tool.

## License

MIT — see [LICENSE](LICENSE).
