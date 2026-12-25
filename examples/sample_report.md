# Cloud Cost & Security Guardian — scan report

- **Account:** sample-inventory (synthetic example)
- **Scanned:** 2026-12-25T13:20:22+00:00
- **Resources scanned:** 15
- **Security score:** 11/100
- **Findings:** 22 (critical 4, high 5, medium 7, low 6)
- **Estimated saving:** 181.00/month (2172.00/year) — estimate based on the inventory's monthly_cost fields, not a billing guarantee.

| Severity | Rule | Finding | Resource | Est. saving/mo |
|---|---|---|---|---|
| critical | SEC001 | Publicly accessible storage bucket | `bucket-customer-uploads` | — |
| critical | SEC002 | SSH open to the internet | `sg-web` | — |
| critical | SEC006 | Database is publicly accessible | `db-main` | — |
| critical | SEC011 | Snapshot is publicly accessible | `snap-public-copy` | — |
| high | SEC003 | MySQL open to the internet | `sg-web` | — |
| high | SEC005 | Storage is not encrypted at rest | `vol-orphan-1` | — |
| high | SEC007 | IAM user has console access without MFA | `user-deploy-bot` | — |
| high | SEC008 | IAM user has full administrator policy | `user-deploy-bot` | — |
| high | SEC013 | Database has no automated backups | `db-main` | — |
| medium | COST001 | Idle compute instance | `i-old-test-box` | 74.00 |
| medium | COST007 | Load balancer with no healthy targets | `lb-old-marketing` | 18.00 |
| medium | COST003 | Unattached block volume | `vol-orphan-1` | 9.60 |
| medium | SEC009 | IAM access key older than 90 days | `user-deploy-bot` | — |
| medium | SEC010 | TLS certificate expires within 30 days | `cert-main-site` | — |
| medium | SEC012 | IAM user inactive for over 90 days | `user-deploy-bot` | — |
| medium | SEC014 | Storage bucket versioning is disabled | `bucket-customer-uploads` | — |
| low | COST002 | Oversized compute instance | `i-api-oversized` | 60.00 |
| low | COST006 | Instance stopped for over 30 days | `i-stopped-legacy` | 11.00 |
| low | COST005 | Snapshot older than 90 days | `snap-ancient` | 4.80 |
| low | COST004 | Unused reserved public IP | `eip-unused` | 3.60 |
| low | GOV001 | Resource missing cost/governance tags | `i-old-test-box` | — |
| low | GOV001 | Resource missing cost/governance tags | `vol-orphan-1` | — |

## Details

### [CRITICAL] SEC001 — Publicly accessible storage bucket
- **Resource:** `bucket-customer-uploads` (storage_bucket)
- **Why it matters:** Bucket allows public access; anyone on the internet may be able to list or read its objects.
- **Fix:** Block public access, audit the bucket policy/ACL, and serve public content through a CDN or signed URLs.

### [CRITICAL] SEC002 — SSH open to the internet
- **Resource:** `sg-web` (security_group)
- **Why it matters:** Port 22 (SSH) accepts traffic from 0.0.0.0/0; this is the most scanned and brute-forced exposure on cloud VMs.
- **Fix:** Restrict the source to your office/VPN CIDR, or remove direct access and use a bastion/SSM-style session manager.

### [CRITICAL] SEC006 — Database is publicly accessible
- **Resource:** `db-main` (database)
- **Why it matters:** Database endpoint is reachable from the public internet.
- **Fix:** Disable public accessibility, place the database in private subnets, and connect only from the app tier.

### [CRITICAL] SEC011 — Snapshot is publicly accessible
- **Resource:** `snap-public-copy` (snapshot)
- **Why it matters:** Snapshot can be copied by anyone; it may contain full disk/database contents including secrets and user data.
- **Fix:** Make the snapshot private immediately and audit who may have copied it while it was public.

### [HIGH] SEC003 — MySQL open to the internet
- **Resource:** `sg-web` (security_group)
- **Why it matters:** Port 3306 (MySQL) accepts traffic from 0.0.0.0/0. Databases and caches should never be reachable from the public internet.
- **Fix:** Move the service to a private subnet and allow only the application security group as the source.

### [HIGH] SEC005 — Storage is not encrypted at rest
- **Resource:** `vol-orphan-1` (block_volume)
- **Why it matters:** block_volume has encryption at rest disabled.
- **Fix:** Enable provider-managed or KMS encryption; for existing volumes, snapshot, copy with encryption, and swap.

### [HIGH] SEC007 — IAM user has console access without MFA
- **Resource:** `user-deploy-bot` (iam_user)
- **Why it matters:** A human IAM user can sign in with only a password.
- **Fix:** Require MFA for console access, or move humans to SSO/federation.

### [HIGH] SEC008 — IAM user has full administrator policy
- **Resource:** `user-deploy-bot` (iam_user)
- **Why it matters:** User has unrestricted administrator permissions.
- **Fix:** Replace with least-privilege policies scoped to the job, and grant admin through a break-glass role instead.

### [HIGH] SEC013 — Database has no automated backups
- **Resource:** `db-main` (database)
- **Why it matters:** Automated backup retention is 0 days; a bad deploy, deletion or corruption would be unrecoverable.
- **Fix:** Enable automated backups with at least 7 days retention (more for production) and test a restore.

### [MEDIUM] COST001 — Idle compute instance
- **Resource:** `i-old-test-box` (compute_instance)
- **Why it matters:** Average CPU over 14 days is 1.8% while the instance keeps running and billing.
- **Fix:** Stop or terminate it if unused, or downsize/schedule it to run only when needed.

### [MEDIUM] COST007 — Load balancer with no healthy targets
- **Resource:** `lb-old-marketing` (load_balancer)
- **Why it matters:** Load balancer bills hourly but routes traffic to zero healthy targets — either an outage or forgotten infra.
- **Fix:** Fix the targets if it should serve traffic; otherwise delete the load balancer and its listeners.

### [MEDIUM] COST003 — Unattached block volume
- **Resource:** `vol-orphan-1` (block_volume)
- **Why it matters:** Volume is not attached to any instance but still bills for its provisioned size.
- **Fix:** Snapshot it if the data matters, then delete the volume.

### [MEDIUM] SEC009 — IAM access key older than 90 days
- **Resource:** `user-deploy-bot` (iam_user)
- **Why it matters:** Access key is 214 days old.
- **Fix:** Rotate the key and prefer short-lived role credentials.

### [MEDIUM] SEC010 — TLS certificate expires within 30 days
- **Resource:** `cert-main-site` (tls_certificate)
- **Why it matters:** Certificate expires in 12 day(s) (2027-01-06).
- **Fix:** Renew now and automate renewal so expiry is not manual.

### [MEDIUM] SEC012 — IAM user inactive for over 90 days
- **Resource:** `user-deploy-bot` (iam_user)
- **Why it matters:** No activity for 160 days; dormant credentials are a quiet entry point if leaked.
- **Fix:** Disable the user's credentials, confirm with the owner, then delete the user if it is no longer needed.

### [MEDIUM] SEC014 — Storage bucket versioning is disabled
- **Resource:** `bucket-customer-uploads` (storage_bucket)
- **Why it matters:** Overwrites and deletes are permanent without versioning; ransomware or a bad script can destroy the only copy.
- **Fix:** Enable versioning plus a lifecycle rule to expire old versions, so protection does not become unbounded cost.

### [LOW] COST002 — Oversized compute instance
- **Resource:** `i-api-oversized` (compute_instance)
- **Why it matters:** Average CPU 9.0% and memory 22.0% over 14 days suggest the instance is larger than the workload needs.
- **Fix:** Rightsize one step down and monitor; estimate assumes roughly half the current monthly cost.

### [LOW] COST006 — Instance stopped for over 30 days
- **Resource:** `i-stopped-legacy` (compute_instance)
- **Why it matters:** Instance has been stopped 67 days; its attached volumes and IPs usually keep billing.
- **Fix:** Image/snapshot what you need, then terminate; or document why it must be kept.

### [LOW] COST005 — Snapshot older than 90 days
- **Resource:** `snap-ancient` (snapshot)
- **Why it matters:** Snapshot is 240 days old and still billing for storage.
- **Fix:** Apply a retention policy (e.g. keep 30 days) and delete snapshots beyond it after confirming recovery needs.

### [LOW] COST004 — Unused reserved public IP
- **Resource:** `eip-unused` (elastic_ip)
- **Why it matters:** Reserved public IP is not associated with any resource; providers bill idle reserved IPs.
- **Fix:** Release the IP if nothing depends on it.

### [LOW] GOV001 — Resource missing cost/governance tags
- **Resource:** `i-old-test-box` (compute_instance)
- **Why it matters:** Missing tag(s): env, owner. Untagged resources cannot be attributed in cost reports.
- **Fix:** Tag with at least env and owner (and project) so spend and responsibility are traceable.

### [LOW] GOV001 — Resource missing cost/governance tags
- **Resource:** `vol-orphan-1` (block_volume)
- **Why it matters:** Missing tag(s): owner. Untagged resources cannot be attributed in cost reports.
- **Fix:** Tag with at least env and owner (and project) so spend and responsibility are traceable.
