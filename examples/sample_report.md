# Cloud Cost & Security Guardian — scan report

- **Account:** sample-inventory (synthetic example)
- **Scanned:** 2027-01-01T12:29:53+00:00
- **Resources scanned:** 18
- **Security score:** 7/100
- **Findings:** 36 (critical 7, high 9, medium 12, low 8)
- **Estimated saving:** 181.00/month (2172.00/year) — estimate based on the inventory's monthly_cost fields, not a billing guarantee.

| Severity | Rule | Finding | Resource | Est. saving/mo |
|---|---|---|---|---|
| critical | SEC001 | Publicly accessible storage bucket | `bucket-customer-uploads` | — |
| critical | SEC002 | SSH open to the internet | `sg-web` | — |
| critical | SEC006 | Database is publicly accessible | `db-main` | — |
| critical | SEC011 | Snapshot is publicly accessible | `snap-public-copy` | — |
| critical | SEC015 | Machine image is publicly accessible | `ami-legacy-public` | — |
| critical | SEC016 | Root account has no MFA | `root-account` | — |
| critical | SEC017 | Root account has active access keys | `root-account` | — |
| high | SEC003 | MySQL open to the internet | `sg-web` | — |
| high | SEC005 | Storage is not encrypted at rest | `ami-legacy-public` | — |
| high | SEC005 | Storage is not encrypted at rest | `vol-orphan-1` | — |
| high | SEC007 | IAM user has console access without MFA | `user-deploy-bot` | — |
| high | SEC008 | IAM user has full administrator policy | `user-deploy-bot` | — |
| high | SEC013 | Database has no automated backups | `db-main` | — |
| high | SEC018 | Root account used recently | `root-account` | — |
| high | SEC022 | Instance allows IMDSv1 (IMDSv2 not required) | `i-web-1` | — |
| high | SEC023 | Bucket public-access guardrail is not enforced | `bucket-customer-uploads` | — |
| medium | COST001 | Idle compute instance | `i-old-test-box` | 74.00 |
| medium | COST007 | Load balancer with no healthy targets | `lb-old-marketing` | 18.00 |
| medium | COST003 | Unattached block volume | `vol-orphan-1` | 9.60 |
| medium | SEC009 | IAM access key older than 90 days | `user-deploy-bot` | — |
| medium | SEC010 | TLS certificate expires within 30 days | `cert-main-site` | — |
| medium | SEC012 | IAM user inactive for over 90 days | `user-deploy-bot` | — |
| medium | SEC014 | Storage bucket versioning is disabled | `bucket-customer-uploads` | — |
| medium | SEC019 | Compute instance has a public IP address | `i-web-1` | — |
| medium | SEC020 | Database deletion protection is disabled | `db-main` | — |
| medium | SEC024 | Bucket still allows legacy ACL-based access | `bucket-customer-uploads` | — |
| medium | SEC025 | Database backup retention is under 7 days | `db-reporting-replica` | — |
| medium | SEC026 | Instance termination protection is disabled | `i-web-1` | — |
| low | COST002 | Oversized compute instance | `i-api-oversized` | 60.00 |
| low | COST006 | Instance stopped for over 30 days | `i-stopped-legacy` | 11.00 |
| low | COST005 | Snapshot older than 90 days | `snap-ancient` | 4.80 |
| low | COST004 | Unused reserved public IP | `eip-unused` | 3.60 |
| low | COST008 | Storage bucket has no lifecycle policy | `bucket-customer-uploads` | — |
| low | GOV001 | Resource missing cost/governance tags | `i-old-test-box` | — |
| low | GOV001 | Resource missing cost/governance tags | `vol-orphan-1` | — |
| low | SEC021 | Storage bucket access logging is disabled | `bucket-customer-uploads` | — |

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

### [CRITICAL] SEC015 — Machine image is publicly accessible
- **Resource:** `ami-legacy-public` (machine_image)
- **Why it matters:** Anyone can launch/copy this image (AMI); baked-in credentials, keys and application data go with it.
- **Fix:** Make the image private, share it only with named accounts/projects, and rebuild it without embedded secrets if it was ever public.

### [CRITICAL] SEC016 — Root account has no MFA
- **Resource:** `root-account` (root_account)
- **Why it matters:** The root/superuser account can sign in with only a password and cannot be restricted by IAM policies.
- **Fix:** Enable MFA on the root account, store the credentials offline, and use named IAM/SSO users for daily work.

### [CRITICAL] SEC017 — Root account has active access keys
- **Resource:** `root-account` (root_account)
- **Why it matters:** Long-lived root access keys exist; a leak gives unrestricted account control with no policy boundary.
- **Fix:** Delete the root access keys and use short-lived role credentials for automation instead.

### [HIGH] SEC003 — MySQL open to the internet
- **Resource:** `sg-web` (security_group)
- **Why it matters:** Port 3306 (MySQL) accepts traffic from 0.0.0.0/0. Databases and caches should never be reachable from the public internet.
- **Fix:** Move the service to a private subnet and allow only the application security group as the source.

### [HIGH] SEC005 — Storage is not encrypted at rest
- **Resource:** `ami-legacy-public` (machine_image)
- **Why it matters:** machine_image has encryption at rest disabled.
- **Fix:** Enable provider-managed or KMS encryption; for existing volumes, snapshot, copy with encryption, and swap.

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

### [HIGH] SEC018 — Root account used recently
- **Resource:** `root-account` (root_account)
- **Why it matters:** Root account was used 3 day(s) ago; routine root use hides who did what and bypasses least privilege.
- **Fix:** Confirm the use was intentional, alert on future root sign-ins, and move the work to a named admin role.

### [HIGH] SEC022 — Instance allows IMDSv1 (IMDSv2 not required)
- **Resource:** `i-web-1` (compute_instance)
- **Why it matters:** The instance metadata service answers unauthenticated IMDSv1 requests, so an SSRF bug or any local process can steal the instance role's temporary credentials with a plain HTTP GET.
- **Fix:** Require IMDSv2 (session tokens) on the instance, set the metadata hop limit to 1, and disable the metadata endpoint entirely if nothing on the instance needs it.

### [HIGH] SEC023 — Bucket public-access guardrail is not enforced
- **Resource:** `bucket-customer-uploads` (storage_bucket)
- **Why it matters:** No account/bucket-level block stops this bucket from being made public; a single mistaken policy or ACL change exposes its objects to the internet.
- **Fix:** Turn on S3 Block Public Access (all four settings) or enforce GCS public access prevention, at the account/project level where possible.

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
- **Why it matters:** Certificate expires in 5 day(s) (2027-01-06).
- **Fix:** Renew now and automate renewal so expiry is not manual.

### [MEDIUM] SEC012 — IAM user inactive for over 90 days
- **Resource:** `user-deploy-bot` (iam_user)
- **Why it matters:** No activity for 160 days; dormant credentials are a quiet entry point if leaked.
- **Fix:** Disable the user's credentials, confirm with the owner, then delete the user if it is no longer needed.

### [MEDIUM] SEC014 — Storage bucket versioning is disabled
- **Resource:** `bucket-customer-uploads` (storage_bucket)
- **Why it matters:** Overwrites and deletes are permanent without versioning; ransomware or a bad script can destroy the only copy.
- **Fix:** Enable versioning plus a lifecycle rule to expire old versions, so protection does not become unbounded cost.

### [MEDIUM] SEC019 — Compute instance has a public IP address
- **Resource:** `i-web-1` (compute_instance)
- **Why it matters:** Instance is directly reachable from the internet at a public IP; any open port or unpatched service on it is exposed without a load balancer or NAT in between.
- **Fix:** Confirm the exposure is intentional. Prefer private subnets behind a load balancer/NAT, and restrict security groups to the ports that must be public.

### [MEDIUM] SEC020 — Database deletion protection is disabled
- **Resource:** `db-main` (database)
- **Why it matters:** The database can be deleted by a single API call or console click; one mistaken script or compromised credential can destroy it (backups may still save you, but recovery takes time).
- **Fix:** Enable deletion protection on production databases and require a deliberate two-step change to remove it.

### [MEDIUM] SEC024 — Bucket still allows legacy ACL-based access
- **Resource:** `bucket-customer-uploads` (storage_bucket)
- **Why it matters:** Access can be granted through ACLs as well as IAM/policy, so auditing the policy alone does not show who can actually read the objects.
- **Fix:** Disable ACLs (S3 Object Ownership: BucketOwnerEnforced; GCS: uniform bucket-level access) and manage access only through IAM/bucket policy.

### [MEDIUM] SEC025 — Database backup retention is under 7 days
- **Resource:** `db-reporting-replica` (database)
- **Why it matters:** Automated backups are kept for 3 day(s); a problem noticed late (long weekend, slow corruption) may have no clean backup left to restore.
- **Fix:** Raise automated backup retention to at least 7 days (more for production) and test a restore.

### [MEDIUM] SEC026 — Instance termination protection is disabled
- **Resource:** `i-web-1` (compute_instance)
- **Why it matters:** The instance can be terminated/deleted by a single API call or console click, with no confirmation step standing in the way of a mistake.
- **Fix:** Enable termination/deletion protection on instances that matter, so removal is a deliberate two-step change.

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

### [LOW] COST008 — Storage bucket has no lifecycle policy
- **Resource:** `bucket-customer-uploads` (storage_bucket)
- **Why it matters:** Nothing expires or transitions old objects to cheaper storage, so stale data and old versions keep billing at full price indefinitely.
- **Fix:** Add a lifecycle rule: expire old versions/logs after a set age and move cold data to an archive class.

### [LOW] GOV001 — Resource missing cost/governance tags
- **Resource:** `i-old-test-box` (compute_instance)
- **Why it matters:** Missing tag(s): env, owner. Untagged resources cannot be attributed in cost reports.
- **Fix:** Tag with at least env and owner (and project) so spend and responsibility are traceable.

### [LOW] GOV001 — Resource missing cost/governance tags
- **Resource:** `vol-orphan-1` (block_volume)
- **Why it matters:** Missing tag(s): owner. Untagged resources cannot be attributed in cost reports.
- **Fix:** Tag with at least env and owner (and project) so spend and responsibility are traceable.

### [LOW] SEC021 — Storage bucket access logging is disabled
- **Resource:** `bucket-customer-uploads` (storage_bucket)
- **Why it matters:** No access log is recorded for this bucket, so reads and writes cannot be audited after an incident.
- **Fix:** Enable server access logging to a separate log bucket with a lifecycle rule, or the provider's audit-log equivalent.
