"""Detection rules.

Each rule is a small pure function: inventory resource dict in, Finding or
None out. Rules never call a cloud API and never mutate the resource, so
the whole catalogue is testable offline with synthetic data.

Inventory resource shape (all fields optional unless a rule needs them):
    {
      "id": "i-0abc", "type": "compute_instance", "name": "web-1",
      "region": "ap-south-1", "monthly_cost": 42.0, "tags": {"env": "prod"},
      ... type-specific fields documented per rule below ...
    }

Supported types: storage_bucket, security_group, compute_instance,
block_volume, database, iam_user, elastic_ip, snapshot, tls_certificate,
load_balancer, machine_image (AMI / cloud image), root_account.
"""

from __future__ import annotations

from datetime import date

from .models import Category, Finding, Severity

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
                   27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}


def _f(rule_id, title, severity, category, resource, detail, recommendation,
       saving=0.0):
    return Finding(rule_id=rule_id, title=title, severity=severity,
                   category=category,
                   resource_id=str(resource.get("id", "unknown")),
                   resource_type=str(resource.get("type", "unknown")),
                   detail=detail, recommendation=recommendation,
                   estimated_monthly_saving=float(saving or 0.0))


# --- Security rules -------------------------------------------------------

def public_storage_bucket(r):
    if r.get("type") != "storage_bucket":
        return None
    if r.get("public_access"):
        return _f("SEC001", "Publicly accessible storage bucket",
                  Severity.CRITICAL, Category.SECURITY, r,
                  "Bucket allows public access; anyone on the internet may "
                  "be able to list or read its objects.",
                  "Block public access, audit the bucket policy/ACL, and "
                  "serve public content through a CDN or signed URLs.")
    return None


def open_security_group(r):
    if r.get("type") != "security_group":
        return None
    findings = []
    for rule in r.get("ingress_rules", []) or []:
        if rule.get("cidr") not in ("0.0.0.0/0", "::/0"):
            continue
        port = rule.get("port")
        if port in (22, 3389):
            findings.append(_f(
                "SEC002", f"{SENSITIVE_PORTS[port]} open to the internet",
                Severity.CRITICAL, Category.SECURITY, r,
                f"Port {port} ({SENSITIVE_PORTS[port]}) accepts traffic "
                f"from {rule['cidr']}; this is the most scanned and "
                "brute-forced exposure on cloud VMs.",
                "Restrict the source to your office/VPN CIDR, or remove "
                "direct access and use a bastion/SSM-style session manager."))
        elif port in SENSITIVE_PORTS:
            findings.append(_f(
                "SEC003", f"{SENSITIVE_PORTS[port]} open to the internet",
                Severity.HIGH, Category.SECURITY, r,
                f"Port {port} ({SENSITIVE_PORTS[port]}) accepts traffic "
                f"from {rule['cidr']}. Databases and caches should never "
                "be reachable from the public internet.",
                "Move the service to a private subnet and allow only the "
                "application security group as the source."))
        elif port not in (80, 443):
            findings.append(_f(
                "SEC004", "Non-web port open to the internet",
                Severity.MEDIUM, Category.SECURITY, r,
                f"Port {port} accepts traffic from {rule['cidr']}.",
                "Confirm this exposure is intentional; restrict the CIDR "
                "or close the port if it is not."))
    return findings or None


def unencrypted_storage(r):
    if r.get("type") not in ("block_volume", "database", "storage_bucket",
                             "machine_image", "snapshot"):
        return None
    if r.get("encrypted") is False:
        return _f("SEC005", "Storage is not encrypted at rest",
                  Severity.HIGH, Category.SECURITY, r,
                  f"{r['type']} has encryption at rest disabled.",
                  "Enable provider-managed or KMS encryption; for existing "
                  "volumes, snapshot, copy with encryption, and swap.")
    return None


def public_database(r):
    if r.get("type") != "database":
        return None
    if r.get("publicly_accessible"):
        return _f("SEC006", "Database is publicly accessible",
                  Severity.CRITICAL, Category.SECURITY, r,
                  "Database endpoint is reachable from the public internet.",
                  "Disable public accessibility, place the database in "
                  "private subnets, and connect only from the app tier.")
    return None


def iam_user_risks(r):
    if r.get("type") != "iam_user":
        return None
    findings = []
    if r.get("console_access") and not r.get("mfa_enabled"):
        findings.append(_f(
            "SEC007", "IAM user has console access without MFA",
            Severity.HIGH, Category.SECURITY, r,
            "A human IAM user can sign in with only a password.",
            "Require MFA for console access, or move humans to SSO/federation."))
    policies = [str(p).lower() for p in (r.get("attached_policies") or [])]
    if any("administratoraccess" in p or p == "admin"
           or p in ("roles/owner", "roles/editor") for p in policies):
        findings.append(_f(
            "SEC008", "IAM user has full administrator policy",
            Severity.HIGH, Category.SECURITY, r,
            "User has unrestricted administrator permissions.",
            "Replace with least-privilege policies scoped to the job, and "
            "grant admin through a break-glass role instead."))
    if (r.get("access_key_age_days") or 0) > 90:
        findings.append(_f(
            "SEC009", "IAM access key older than 90 days",
            Severity.MEDIUM, Category.SECURITY, r,
            f"Access key is {r['access_key_age_days']} days old.",
            "Rotate the key and prefer short-lived role credentials."))
    return findings or None


def expiring_certificate(r, today=None):
    if r.get("type") != "tls_certificate":
        return None
    expiry = r.get("expires_on")
    if not expiry:
        return None
    try:
        expiry_date = date.fromisoformat(str(expiry)[:10])
    except ValueError:
        return None
    days = (expiry_date - (today or date.today())).days
    if days < 0:
        return _f("SEC010", "TLS certificate has expired",
                  Severity.CRITICAL, Category.SECURITY, r,
                  f"Certificate expired {-days} day(s) ago ({expiry}).",
                  "Renew and redeploy the certificate immediately; automate "
                  "renewal (e.g. ACM/Let's Encrypt) to prevent recurrence.")
    if days <= 30:
        return _f("SEC010", "TLS certificate expires within 30 days",
                  Severity.MEDIUM, Category.SECURITY, r,
                  f"Certificate expires in {days} day(s) ({expiry}).",
                  "Renew now and automate renewal so expiry is not manual.")
    return None


# --- Cost rules -----------------------------------------------------------

def idle_instance(r):
    if r.get("type") != "compute_instance":
        return None
    cpu = r.get("avg_cpu_percent_14d")
    if cpu is not None and cpu < 5 and r.get("state", "running") == "running":
        return _f("COST001", "Idle compute instance",
                  Severity.MEDIUM, Category.COST, r,
                  f"Average CPU over 14 days is {cpu}% while the instance "
                  "keeps running and billing.",
                  "Stop or terminate it if unused, or downsize/schedule it "
                  "to run only when needed.",
                  saving=r.get("monthly_cost", 0))
    return None


def oversized_instance(r):
    if r.get("type") != "compute_instance":
        return None
    cpu, mem = r.get("avg_cpu_percent_14d"), r.get("avg_memory_percent_14d")
    if cpu is None or mem is None:
        return None
    if 5 <= cpu < 15 and mem < 30 and r.get("state", "running") == "running":
        # Conservative estimate: one size down typically halves compute cost.
        return _f("COST002", "Oversized compute instance",
                  Severity.LOW, Category.COST, r,
                  f"Average CPU {cpu}% and memory {mem}% over 14 days "
                  "suggest the instance is larger than the workload needs.",
                  "Rightsize one step down and monitor; estimate assumes "
                  "roughly half the current monthly cost.",
                  saving=(r.get("monthly_cost", 0) or 0) * 0.5)
    return None


def unattached_volume(r):
    if r.get("type") != "block_volume":
        return None
    if not r.get("attached_to"):
        return _f("COST003", "Unattached block volume",
                  Severity.MEDIUM, Category.COST, r,
                  "Volume is not attached to any instance but still bills "
                  "for its provisioned size.",
                  "Snapshot it if the data matters, then delete the volume.",
                  saving=r.get("monthly_cost", 0))
    return None


def unused_elastic_ip(r):
    if r.get("type") != "elastic_ip":
        return None
    if not r.get("associated_with"):
        return _f("COST004", "Unused reserved public IP",
                  Severity.LOW, Category.COST, r,
                  "Reserved public IP is not associated with any resource; "
                  "providers bill idle reserved IPs.",
                  "Release the IP if nothing depends on it.",
                  saving=r.get("monthly_cost", 0))
    return None


def old_snapshot(r):
    if r.get("type") != "snapshot":
        return None
    age = r.get("age_days") or 0
    if age > 90:
        return _f("COST005", "Snapshot older than 90 days",
                  Severity.LOW, Category.COST, r,
                  f"Snapshot is {age} days old and still billing for storage.",
                  "Apply a retention policy (e.g. keep 30 days) and delete "
                  "snapshots beyond it after confirming recovery needs.",
                  saving=r.get("monthly_cost", 0))
    return None


def stopped_instance_with_volume(r):
    if r.get("type") != "compute_instance":
        return None
    if r.get("state") == "stopped" and (r.get("stopped_days") or 0) > 30:
        return _f("COST006", "Instance stopped for over 30 days",
                  Severity.LOW, Category.COST, r,
                  f"Instance has been stopped {r['stopped_days']} days; its "
                  "attached volumes and IPs usually keep billing.",
                  "Image/snapshot what you need, then terminate; or document "
                  "why it must be kept.",
                  saving=r.get("monthly_cost", 0))
    return None


# --- Governance rules -----------------------------------------------------

def untagged_resource(r):
    if r.get("type") in ("iam_user", "tls_certificate", "security_group",
                         "root_account"):
        return None
    tags = r.get("tags") or {}
    missing = [k for k in ("env", "owner") if not tags.get(k)]
    if missing:
        return _f("GOV001", "Resource missing cost/governance tags",
                  Severity.LOW, Category.GOVERNANCE, r,
                  f"Missing tag(s): {', '.join(missing)}. Untagged resources "
                  "cannot be attributed in cost reports.",
                  "Tag with at least env and owner (and project) so spend "
                  "and responsibility are traceable.")
    return None


def public_snapshot(r):
    if r.get("type") != "snapshot":
        return None
    if r.get("public_access"):
        return _f("SEC011", "Snapshot is publicly accessible",
                  Severity.CRITICAL, Category.SECURITY, r,
                  "Snapshot can be copied by anyone; it may contain full "
                  "disk/database contents including secrets and user data.",
                  "Make the snapshot private immediately and audit who may "
                  "have copied it while it was public.")
    return None


def unused_iam_user(r):
    if r.get("type") != "iam_user":
        return None
    idle = r.get("last_activity_days_ago")
    if idle is not None and idle > 90:
        return _f("SEC012", "IAM user inactive for over 90 days",
                  Severity.MEDIUM, Category.SECURITY, r,
                  f"No activity for {idle} days; dormant credentials are a "
                  "quiet entry point if leaked.",
                  "Disable the user's credentials, confirm with the owner, "
                  "then delete the user if it is no longer needed.")
    return None


def database_without_backups(r):
    if r.get("type") != "database":
        return None
    retention = r.get("backup_retention_days")
    if retention is not None and retention <= 0:
        return _f("SEC013", "Database has no automated backups",
                  Severity.HIGH, Category.SECURITY, r,
                  "Automated backup retention is 0 days; a bad deploy, "
                  "deletion or corruption would be unrecoverable.",
                  "Enable automated backups with at least 7 days retention "
                  "(more for production) and test a restore.")
    return None


def bucket_without_versioning(r):
    if r.get("type") != "storage_bucket":
        return None
    if r.get("versioning_enabled") is False:
        return _f("SEC014", "Storage bucket versioning is disabled",
                  Severity.MEDIUM, Category.SECURITY, r,
                  "Overwrites and deletes are permanent without versioning; "
                  "ransomware or a bad script can destroy the only copy.",
                  "Enable versioning plus a lifecycle rule to expire old "
                  "versions, so protection does not become unbounded cost.")
    return None


def idle_load_balancer(r):
    if r.get("type") != "load_balancer":
        return None
    healthy = r.get("healthy_targets")
    if healthy is not None and healthy == 0:
        return _f("COST007", "Load balancer with no healthy targets",
                  Severity.MEDIUM, Category.COST, r,
                  "Load balancer bills hourly but routes traffic to zero "
                  "healthy targets — either an outage or forgotten infra.",
                  "Fix the targets if it should serve traffic; otherwise "
                  "delete the load balancer and its listeners.",
                  saving=r.get("monthly_cost", 0))
    return None


def public_machine_image(r):
    if r.get("type") != "machine_image":
        return None
    if r.get("public_access"):
        return _f("SEC015", "Machine image is publicly accessible",
                  Severity.CRITICAL, Category.SECURITY, r,
                  "Anyone can launch/copy this image (AMI); baked-in "
                  "credentials, keys and application data go with it.",
                  "Make the image private, share it only with named "
                  "accounts/projects, and rebuild it without embedded "
                  "secrets if it was ever public.")
    return None


def root_account_risks(r):
    """Root/superuser account hygiene (one resource per account).

    Fields: mfa_enabled (bool), access_keys_active (bool or count),
    last_used_days_ago (number, or None if never/unknown).
    """
    if r.get("type") != "root_account":
        return None
    findings = []
    if r.get("mfa_enabled") is False:
        findings.append(_f(
            "SEC016", "Root account has no MFA",
            Severity.CRITICAL, Category.SECURITY, r,
            "The root/superuser account can sign in with only a password "
            "and cannot be restricted by IAM policies.",
            "Enable MFA on the root account, store the credentials "
            "offline, and use named IAM/SSO users for daily work."))
    keys = r.get("access_keys_active")
    if keys is True or (isinstance(keys, (int, float))
                        and not isinstance(keys, bool) and keys > 0):
        findings.append(_f(
            "SEC017", "Root account has active access keys",
            Severity.CRITICAL, Category.SECURITY, r,
            "Long-lived root access keys exist; a leak gives unrestricted "
            "account control with no policy boundary.",
            "Delete the root access keys and use short-lived role "
            "credentials for automation instead."))
    last_used = r.get("last_used_days_ago")
    if isinstance(last_used, (int, float)) \
            and not isinstance(last_used, bool) and last_used <= 30:
        findings.append(_f(
            "SEC018", "Root account used recently",
            Severity.HIGH, Category.SECURITY, r,
            f"Root account was used {last_used:g} day(s) ago; routine "
            "root use hides who did what and bypasses least privilege.",
            "Confirm the use was intentional, alert on future root "
            "sign-ins, and move the work to a named admin role."))
    return findings or None


def instance_with_public_ip(r):
    """SEC019: compute instance reachable at a public IP address.

    Fields: has_public_ip (bool) or public_ip_address (string). A public
    IP is sometimes intentional (bastion, public web tier), so this is
    medium, not critical — but every directly reachable instance is
    scanned and must be patched like an internet-facing server. Unknown
    (field absent) stays silent.
    """
    if r.get("type") != "compute_instance":
        return None
    public_ip = r.get("public_ip_address")
    if r.get("has_public_ip") is True or \
            (isinstance(public_ip, str) and public_ip.strip()):
        return _f("SEC019", "Compute instance has a public IP address",
                  Severity.MEDIUM, Category.SECURITY, r,
                  "Instance is directly reachable from the internet at a "
                  "public IP; any open port or unpatched service on it is "
                  "exposed without a load balancer or NAT in between.",
                  "Confirm the exposure is intentional. Prefer private "
                  "subnets behind a load balancer/NAT, and restrict "
                  "security groups to the ports that must be public.")
    return None


def database_without_deletion_protection(r):
    """SEC020: database deletion protection explicitly disabled.

    Field: deletion_protection_enabled (bool). Unknown stays silent —
    some engines/providers do not report it.
    """
    if r.get("type") != "database":
        return None
    if r.get("deletion_protection_enabled") is False:
        return _f("SEC020", "Database deletion protection is disabled",
                  Severity.MEDIUM, Category.SECURITY, r,
                  "The database can be deleted by a single API call or "
                  "console click; one mistaken script or compromised "
                  "credential can destroy it (backups may still save you, "
                  "but recovery takes time).",
                  "Enable deletion protection on production databases and "
                  "require a deliberate two-step change to remove it.")
    return None


def bucket_without_access_logging(r):
    """SEC021: storage bucket access logging explicitly disabled.

    Field: access_logging_enabled (bool). Without access logs there is
    no record of who read or wrote objects, which makes incident
    response and leak investigation guesswork. Unknown stays silent.
    """
    if r.get("type") != "storage_bucket":
        return None
    if r.get("access_logging_enabled") is False:
        return _f("SEC021", "Storage bucket access logging is disabled",
                  Severity.LOW, Category.SECURITY, r,
                  "No access log is recorded for this bucket, so reads "
                  "and writes cannot be audited after an incident.",
                  "Enable server access logging to a separate log bucket "
                  "with a lifecycle rule, or the provider's audit-log "
                  "equivalent.")
    return None


def instance_allows_imdsv1(r):
    """SEC022: instance metadata service does not require IMDSv2.

    Field: imdsv2_required (bool). With IMDSv1 allowed, any SSRF or
    compromised process on the instance can read temporary role
    credentials with a plain GET — the classic cloud credential-theft
    path. Unknown (field absent, e.g. providers without an IMDSv1/v2
    distinction) stays silent.
    """
    if r.get("type") != "compute_instance":
        return None
    if r.get("imdsv2_required") is False:
        return _f("SEC022", "Instance allows IMDSv1 (IMDSv2 not required)",
                  Severity.HIGH, Category.SECURITY, r,
                  "The instance metadata service answers unauthenticated "
                  "IMDSv1 requests, so an SSRF bug or any local process "
                  "can steal the instance role's temporary credentials "
                  "with a plain HTTP GET.",
                  "Require IMDSv2 (session tokens) on the instance, set "
                  "the metadata hop limit to 1, and disable the metadata "
                  "endpoint entirely if nothing on the instance needs it.")
    return None


def bucket_without_public_access_guardrail(r):
    """SEC023: bucket has no enforced public-access guardrail.

    Field: public_access_guardrail_enabled (bool) — S3 Block Public
    Access fully on, or GCS public access prevention enforced. The
    bucket may be private today, but without the guardrail one policy
    or ACL change can make it public with nothing stopping it.
    Unknown stays silent (e.g. GCS "inherited", which an org policy
    above the bucket may still enforce).
    """
    if r.get("type") != "storage_bucket":
        return None
    if r.get("public_access_guardrail_enabled") is False:
        return _f("SEC023", "Bucket public-access guardrail is not "
                            "enforced",
                  Severity.HIGH, Category.SECURITY, r,
                  "No account/bucket-level block stops this bucket from "
                  "being made public; a single mistaken policy or ACL "
                  "change exposes its objects to the internet.",
                  "Turn on S3 Block Public Access (all four settings) "
                  "or enforce GCS public access prevention, at the "
                  "account/project level where possible.")
    return None


def bucket_with_legacy_acl_access(r):
    """SEC024: bucket still allows legacy ACL-based access control.

    Field: acl_access_disabled (bool) — S3 Object Ownership set to
    BucketOwnerEnforced, or GCS uniform bucket-level access on. ACLs
    are a second, easy-to-forget permission system beside IAM/policy,
    and per-object ACLs are how "private" buckets leak one file at a
    time. Unknown stays silent.
    """
    if r.get("type") != "storage_bucket":
        return None
    if r.get("acl_access_disabled") is False:
        return _f("SEC024", "Bucket still allows legacy ACL-based access",
                  Severity.MEDIUM, Category.SECURITY, r,
                  "Access can be granted through ACLs as well as "
                  "IAM/policy, so auditing the policy alone does not "
                  "show who can actually read the objects.",
                  "Disable ACLs (S3 Object Ownership: BucketOwnerEnforced; "
                  "GCS: uniform bucket-level access) and manage access "
                  "only through IAM/bucket policy.")
    return None



def database_with_short_backup_retention(r):
    """SEC025: database backups kept for under 7 days.

    Field: backup_retention_days (number). SEC013 covers 0 (no
    backups); 1-6 days means a corruption or bad deploy noticed after
    a long weekend may already be unrecoverable. Unknown stays
    silent (e.g. GCP Cloud SQL, whose retained-backup count is not a
    number of days, so the collector reports no retention figure).
    """
    if r.get("type") != "database":
        return None
    retention = r.get("backup_retention_days")
    if isinstance(retention, (int, float)) \
            and not isinstance(retention, bool) \
            and 0 < retention < 7:
        return _f("SEC025", "Database backup retention is under 7 days",
                  Severity.MEDIUM, Category.SECURITY, r,
                  f"Automated backups are kept for {retention:g} day(s); "
                  "a problem noticed late (long weekend, slow corruption) "
                  "may have no clean backup left to restore.",
                  "Raise automated backup retention to at least 7 days "
                  "(more for production) and test a restore.")
    return None


def instance_without_termination_protection(r):
    """SEC026: compute instance termination/deletion protection off.

    Field: termination_protection_enabled (bool) — EC2
    disableApiTermination, GCE deletionProtection. One mistaken API
    call, script or console click can delete the instance. Unknown
    stays silent.
    """
    if r.get("type") != "compute_instance":
        return None
    if r.get("termination_protection_enabled") is False:
        return _f("SEC026", "Instance termination protection is disabled",
                  Severity.MEDIUM, Category.SECURITY, r,
                  "The instance can be terminated/deleted by a single "
                  "API call or console click, with no confirmation step "
                  "standing in the way of a mistake.",
                  "Enable termination/deletion protection on instances "
                  "that matter, so removal is a deliberate two-step "
                  "change.")
    return None


def bucket_without_lifecycle_policy(r):
    """COST008: storage bucket has no lifecycle policy.

    Field: lifecycle_policy_enabled (bool). Without one, old objects
    and (with versioning on) old versions bill at full storage price
    forever. No saving is claimed: how much is reclaimable depends on
    the objects, which the inventory does not report. Unknown stays
    silent.
    """
    if r.get("type") != "storage_bucket":
        return None
    if r.get("lifecycle_policy_enabled") is False:
        return _f("COST008", "Storage bucket has no lifecycle policy",
                  Severity.LOW, Category.COST, r,
                  "Nothing expires or transitions old objects to cheaper "
                  "storage, so stale data and old versions keep billing "
                  "at full price indefinitely.",
                  "Add a lifecycle rule: expire old versions/logs after "
                  "a set age and move cold data to an archive class.")
    return None


ALL_RULES = [
    public_storage_bucket,
    open_security_group,
    unencrypted_storage,
    public_database,
    iam_user_risks,
    expiring_certificate,
    idle_instance,
    oversized_instance,
    unattached_volume,
    unused_elastic_ip,
    old_snapshot,
    stopped_instance_with_volume,
    untagged_resource,
    public_snapshot,
    unused_iam_user,
    database_without_backups,
    bucket_without_versioning,
    idle_load_balancer,
    public_machine_image,
    root_account_risks,
    instance_with_public_ip,
    database_without_deletion_protection,
    bucket_without_access_logging,
    instance_allows_imdsv1,
    bucket_without_public_access_guardrail,
    bucket_with_legacy_acl_access,
    database_with_short_backup_retention,
    instance_without_termination_protection,
    bucket_without_lifecycle_policy,
]
