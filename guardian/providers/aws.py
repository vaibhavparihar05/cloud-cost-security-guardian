"""Optional read-only AWS provider (boto3).

Status: beta. The mapping functions below are unit-tested offline
against synthetic dicts shaped like boto3 responses, and the collector
is tested against fake clients. It has NOT yet been verified against
a real AWS account (the project is developed at zero cost with
synthetic data). Run it first against a sandbox account with a
read-only IAM policy and compare its inventory JSON with what the
console shows before trusting findings.

Only read/list/describe/get calls are used (plus IAM credential-report
generation, which only produces a report). No resource is created,
modified or deleted, so a scan cannot change your account or its bill
beyond negligible API-request cost. Credentials come from the standard
boto3 chain (environment variables / shared config / instance role);
never put keys in code or in this repo.

Graceful degradation: each service section is collected independently.
If a call fails (typically missing read permissions), that section is
skipped, a note is added to ``inventory["notes"]``, and the rest of
the scan still runs. Unknown fields are omitted, never guessed, so
rules stay silent instead of firing on invented data.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

_SENSITIVE_PORTS = (22, 3389, 3306, 5432, 27017, 6379, 9200)


# --- Pure mappers (tested offline) ----------------------------------------
# Each takes plain dicts shaped like the boto3 response pieces and
# returns a Guardian inventory resource. Keeping mapping separate from
# the SDK calls is what makes this provider testable without an account.

def _tags(tag_list) -> dict:
    return {t["Key"]: t.get("Value", "") for t in tag_list or []
            if isinstance(t, dict) and t.get("Key")}


def bucket_to_resource(name, public=None, encrypted=None,
                       versioning_enabled=None,
                       access_logging_enabled=None,
                       public_access_guardrail_enabled=None,
                       acl_access_disabled=None) -> dict:
    resource = {"id": name, "type": "storage_bucket", "name": name,
                "tags": {}}
    if public is not None:
        resource["public_access"] = bool(public)
    if encrypted is not None:
        resource["encrypted"] = bool(encrypted)
    if versioning_enabled is not None:
        resource["versioning_enabled"] = bool(versioning_enabled)
    if access_logging_enabled is not None:
        resource["access_logging_enabled"] = bool(access_logging_enabled)
    if public_access_guardrail_enabled is not None:
        resource["public_access_guardrail_enabled"] = bool(
            public_access_guardrail_enabled)
    if acl_access_disabled is not None:
        resource["acl_access_disabled"] = bool(acl_access_disabled)
    return resource


def public_access_block_enabled(config) -> bool | None:
    """S3 Block Public Access verdict (SEC023): True only when all
    four settings are on, False when any is explicitly off, None when
    the configuration was not reported at all."""
    if not isinstance(config, dict) or not config:
        return None
    settings = ("BlockPublicAcls", "IgnorePublicAcls",
                "BlockPublicPolicy", "RestrictPublicBuckets")
    if any(config.get(s) is False for s in settings):
        return False
    if all(config.get(s) is True for s in settings):
        return True
    return None


def security_group_to_resource(sg: dict) -> dict:
    ingress = []
    for perm in sg.get("IpPermissions", []) or []:
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", []) or []]
        cidrs += [r.get("CidrIpv6")
                  for r in perm.get("Ipv6Ranges", []) or []]
        cidrs = [c for c in cidrs if c]
        if not cidrs:
            continue
        lo, hi = perm.get("FromPort"), perm.get("ToPort")
        if lo is None:  # all traffic (IpProtocol "-1")
            ports = list(_SENSITIVE_PORTS)
        elif hi is not None and hi > lo:
            ports = [lo] + [p for p in _SENSITIVE_PORTS if lo < p <= hi]
        else:
            ports = [lo]
        for port in ports:
            for cidr in cidrs:
                ingress.append({"port": port, "cidr": cidr})
    return {"id": sg.get("GroupId", "unknown"), "type": "security_group",
            "name": sg.get("GroupName", ""), "ingress_rules": ingress,
            "tags": _tags(sg.get("Tags"))}


def instance_to_resource(inst: dict, region: str = "",
                         avg_cpu_percent_14d=None) -> dict:
    resource = {
        "id": inst.get("InstanceId", "unknown"),
        "type": "compute_instance",
        "name": inst.get("InstanceType", ""),
        "region": region,
        "state": (inst.get("State") or {}).get("Name", "unknown"),
        "tags": _tags(inst.get("Tags")),
    }
    if avg_cpu_percent_14d is not None:
        resource["avg_cpu_percent_14d"] = round(
            float(avg_cpu_percent_14d), 2)
    # describe_instances reports PublicIpAddress only when one is
    # assigned, so presence/absence in a full response is a known
    # verdict, not a guess (SEC019).
    resource["has_public_ip"] = bool(inst.get("PublicIpAddress"))
    # IMDSv2 (SEC022): only judged when MetadataOptions is reported
    # and the endpoint is enabled; a disabled endpoint cannot serve
    # IMDSv1 either, and absent options stay unknown.
    metadata = inst.get("MetadataOptions")
    if isinstance(metadata, dict) \
            and metadata.get("HttpEndpoint", "enabled") == "enabled":
        tokens = metadata.get("HttpTokens")
        if tokens in ("required", "optional"):
            resource["imdsv2_required"] = tokens == "required"
    return resource


def volume_to_resource(vol: dict, region: str = "") -> dict:
    attachments = vol.get("Attachments") or []
    return {
        "id": vol.get("VolumeId", "unknown"), "type": "block_volume",
        "region": region,
        "attached_to": attachments[0].get("InstanceId")
        if attachments else None,
        "encrypted": bool(vol.get("Encrypted")), "tags": _tags(vol.get("Tags")),
    }


def address_to_resource(addr: dict) -> dict:
    return {
        "id": addr.get("AllocationId") or addr.get("PublicIp", "unknown"),
        "type": "elastic_ip",
        "associated_with": addr.get("InstanceId"), "tags": _tags(addr.get("Tags")),
    }


def image_to_resource(image: dict, region: str = "") -> dict:
    """AMI -> machine_image, so SEC015 (public) / SEC005 (unencrypted)
    can fire from a live scan. Encryption is only reported when the
    block-device mappings actually say so."""
    resource = {
        "id": image.get("ImageId", "unknown"), "type": "machine_image",
        "name": image.get("Name", ""), "region": region,
        "public_access": bool(image.get("Public")),
        "tags": _tags(image.get("Tags")),
    }
    encrypted_flags = [
        bool((m.get("Ebs") or {}).get("Encrypted"))
        for m in image.get("BlockDeviceMappings", []) or []
        if isinstance(m, dict) and m.get("Ebs")]
    if encrypted_flags:
        resource["encrypted"] = all(encrypted_flags)
    return resource


def iam_user_to_resource(user: dict, mfa_enabled=None,
                         attached_policies=None,
                         console_access=None) -> dict:
    name = user.get("UserName", "unknown")
    resource = {"id": name, "type": "iam_user", "name": name}
    if console_access is not None:
        resource["console_access"] = bool(console_access)
    if mfa_enabled is not None:
        resource["mfa_enabled"] = bool(mfa_enabled)
    if attached_policies is not None:
        resource["attached_policies"] = list(attached_policies)
    return resource


def parse_credential_report(csv_text: str):
    """Return the root ('<root_account>') row of an IAM credential
    report as a dict, or None if absent/unparseable."""
    try:
        for row in csv.DictReader(io.StringIO(csv_text or "")):
            if (row.get("user") or "").strip() == "<root_account>":
                return row
    except Exception:
        return None
    return None


def _parse_aws_datetime(value):
    if not value or str(value).strip() in ("N/A", "no_information",
                                           "not_supported"):
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def root_account_to_resource(summary_map: dict, credential_row=None,
                             now=None) -> dict:
    """Account summary + credential report -> root_account, so
    SEC016/SEC017/SEC018 can fire from a live scan. Fields the APIs do
    not report stay absent (rules stay silent on unknowns)."""
    summary_map = summary_map or {}
    resource = {"id": "root", "type": "root_account", "name": "root"}
    if "AccountMFAEnabled" in summary_map:
        resource["mfa_enabled"] = bool(summary_map["AccountMFAEnabled"])
    if "AccountAccessKeysPresent" in summary_map:
        resource["access_keys_active"] = bool(
            summary_map["AccountAccessKeysPresent"])
    if credential_row:
        used = [d for d in (
            _parse_aws_datetime(credential_row.get("password_last_used")),
            _parse_aws_datetime(
                credential_row.get("access_key_1_last_used_date")),
            _parse_aws_datetime(
                credential_row.get("access_key_2_last_used_date")),
        ) if d is not None]
        if used:
            reference = now or datetime.now(timezone.utc)
            if reference.tzinfo is None:
                reference = reference.replace(tzinfo=timezone.utc)
            resource["last_used_days_ago"] = max(
                0, (reference - max(used)).days)
    return resource


def cloudwatch_cpu_average(datapoints):
    """Mean of CloudWatch CPUUtilization 'Average' datapoints, or None
    when there is no data (idle rule then stays silent). Memory is not
    a standard EC2 metric, so avg_memory_percent_14d is never set."""
    values = [float(d["Average"]) for d in datapoints or []
              if isinstance(d, dict) and d.get("Average") is not None]
    if not values:
        return None
    return sum(values) / len(values)


# --- Live collector (beta, unverified against a real account) -------------

def _note(notes, section, exc):
    notes.append(f"{section}: skipped ({type(exc).__name__}: {exc})"[:300])


def _collect_s3(s3, resources, notes):
    for bucket in s3.list_buckets().get("Buckets", []) or []:
        name = bucket.get("Name")
        if not name:
            continue
        public = encrypted = versioning = logging_enabled = None
        guardrail = acl_disabled = None
        try:
            status = s3.get_bucket_policy_status(Bucket=name)
            public = bool((status.get("PolicyStatus") or {})
                          .get("IsPublic"))
        except Exception as exc:
            _note(notes, f"s3 policy status {name}", exc)
        try:
            s3.get_bucket_encryption(Bucket=name)
            encrypted = True
        except Exception as exc:
            # ServerSideEncryptionConfigurationNotFoundError means no
            # default encryption; anything else (e.g. AccessDenied)
            # means unknown, so stay silent rather than guess.
            if "NotFound" in type(exc).__name__ or \
                    "NotFound" in str(exc):
                encrypted = False
            else:
                _note(notes, f"s3 encryption {name}", exc)
        try:
            versioning = s3.get_bucket_versioning(
                Bucket=name).get("Status") == "Enabled"
        except Exception as exc:
            _note(notes, f"s3 versioning {name}", exc)
        try:
            logging_enabled = bool(s3.get_bucket_logging(
                Bucket=name).get("LoggingEnabled"))
        except Exception as exc:
            _note(notes, f"s3 access logging {name}", exc)
        try:
            guardrail = public_access_block_enabled(
                s3.get_public_access_block(Bucket=name)
                .get("PublicAccessBlockConfiguration"))
        except Exception as exc:
            # NoSuchPublicAccessBlockConfiguration is a known verdict
            # (no block configured), not a permission failure.
            if "NoSuchPublicAccessBlock" in type(exc).__name__ or \
                    "NoSuchPublicAccessBlock" in str(exc):
                guardrail = False
            else:
                _note(notes, f"s3 public access block {name}", exc)
        try:
            rules = (s3.get_bucket_ownership_controls(Bucket=name)
                     .get("OwnershipControls") or {}).get("Rules") or []
            ownership = rules[0].get("ObjectOwnership") if rules else None
            if ownership:
                acl_disabled = ownership == "BucketOwnerEnforced"
        except Exception as exc:
            # No ownership controls configured means ACLs were never
            # disabled via BucketOwnerEnforced (SEC024).
            if "OwnershipControlsNotFound" in type(exc).__name__ or \
                    "OwnershipControlsNotFound" in str(exc):
                acl_disabled = False
            else:
                _note(notes, f"s3 ownership controls {name}", exc)
        resources.append(bucket_to_resource(
            name, public=public, encrypted=encrypted,
            versioning_enabled=versioning,
            access_logging_enabled=logging_enabled,
            public_access_guardrail_enabled=guardrail,
            acl_access_disabled=acl_disabled))


def _collect_ec2(ec2, cloudwatch, region, resources, notes, now):
    for sg in ec2.describe_security_groups().get("SecurityGroups", []) or []:
        resources.append(security_group_to_resource(sg))

    cpu_note_done = False
    for reservation in ec2.describe_instances().get("Reservations", []) or []:
        for inst in reservation.get("Instances", []) or []:
            avg_cpu = None
            state = (inst.get("State") or {}).get("Name")
            if cloudwatch is not None and state == "running" \
                    and inst.get("InstanceId"):
                try:
                    stats = cloudwatch.get_metric_statistics(
                        Namespace="AWS/EC2", MetricName="CPUUtilization",
                        Dimensions=[{"Name": "InstanceId",
                                     "Value": inst["InstanceId"]}],
                        StartTime=now - timedelta(days=14), EndTime=now,
                        Period=86400, Statistics=["Average"])
                    avg_cpu = cloudwatch_cpu_average(
                        stats.get("Datapoints"))
                except Exception as exc:
                    if not cpu_note_done:
                        _note(notes, "cloudwatch CPU", exc)
                        cpu_note_done = True
            resources.append(instance_to_resource(inst, region, avg_cpu))

    for vol in ec2.describe_volumes().get("Volumes", []) or []:
        resources.append(volume_to_resource(vol, region))
    for addr in ec2.describe_addresses().get("Addresses", []) or []:
        resources.append(address_to_resource(addr))
    for image in ec2.describe_images(
            Owners=["self"]).get("Images", []) or []:
        resources.append(image_to_resource(image, region))


def _collect_iam(iam, resources, notes, now):
    for user in iam.list_users().get("Users", []) or []:
        name = user.get("UserName")
        if not name:
            continue
        mfa = policies = console = None
        try:
            mfa = bool(iam.list_mfa_devices(UserName=name)
                       .get("MFADevices"))
        except Exception as exc:
            _note(notes, f"iam mfa {name}", exc)
        try:
            policies = [p.get("PolicyName", "") for p in
                        iam.list_attached_user_policies(UserName=name)
                        .get("AttachedPolicies", []) or []]
        except Exception as exc:
            _note(notes, f"iam policies {name}", exc)
        try:
            iam.get_login_profile(UserName=name)
            console = True
        except Exception as exc:
            if "NoSuchEntity" in type(exc).__name__ or \
                    "NoSuchEntity" in str(exc):
                console = False
            else:
                _note(notes, f"iam login profile {name}", exc)
        resources.append(iam_user_to_resource(
            user, mfa_enabled=mfa, attached_policies=policies,
            console_access=console))

    # Root account: summary (MFA / access keys) + credential report
    # (last used). Either piece may be denied independently.
    summary_map = None
    try:
        summary_map = iam.get_account_summary().get("SummaryMap") or {}
    except Exception as exc:
        _note(notes, "iam account summary (root)", exc)
    credential_row = None
    try:
        iam.generate_credential_report()
        content = iam.get_credential_report().get("Content")
        if isinstance(content, bytes):
            content = content.decode("utf-8", "replace")
        credential_row = parse_credential_report(content or "")
    except Exception as exc:
        _note(notes, "iam credential report (root last-used)", exc)
    if summary_map is not None or credential_row is not None:
        resources.append(root_account_to_resource(
            summary_map or {}, credential_row, now=now))


def collect_inventory(region: str = "ap-south-1", clients=None,
                      now=None) -> dict:
    """Collect a read-only inventory. ``clients`` (dict with optional
    s3/ec2/iam/cloudwatch entries) is injectable for offline tests;
    when omitted, real boto3 clients are created."""
    now = now or datetime.now(timezone.utc)
    if clients is None:
        try:
            import boto3  # optional: pip install -r requirements-aws.txt
        except ImportError as exc:  # pragma: no cover - env dependent
            raise RuntimeError(
                "boto3 is not installed. Run: "
                "pip install -r requirements-aws.txt") from exc
        clients = {
            "s3": boto3.client("s3", region_name=region),
            "ec2": boto3.client("ec2", region_name=region),
            "iam": boto3.client("iam"),
            "cloudwatch": boto3.client("cloudwatch", region_name=region),
        }

    resources: list[dict] = []
    notes: list[str] = []
    sections = [
        ("s3", lambda: _collect_s3(clients["s3"], resources, notes)),
        ("ec2", lambda: _collect_ec2(clients["ec2"],
                                     clients.get("cloudwatch"),
                                     region, resources, notes, now)),
        ("iam", lambda: _collect_iam(clients["iam"], resources, notes,
                                     now)),
    ]
    for name, collect in sections:
        if clients.get(name) is None:
            notes.append(f"{name}: skipped (no client)")
            continue
        try:
            collect()
        except Exception as exc:
            # Missing permissions for one service must not crash the
            # whole scan; the note says exactly what was skipped.
            _note(notes, name, exc)
    return {"account": f"aws:{region}", "resources": resources,
            "notes": notes}
