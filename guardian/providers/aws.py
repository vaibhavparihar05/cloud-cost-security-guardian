"""Optional read-only AWS provider (boto3).

Status: implemented against the boto3 API surface, but NOT yet verified
against a real AWS account (the project is developed at zero cost with
synthetic data). Treat it as beta: run it first against a sandbox account
with a read-only IAM policy, and compare its inventory JSON with what the
console shows before trusting findings.

Only read/list/describe calls are used. No resource is created, modified
or deleted, so a scan cannot change your account or its bill beyond the
negligible API-request cost. Credentials come from the standard boto3
chain (environment variables / shared config / instance role); never put
keys in code or in this repo.
"""

from __future__ import annotations


def collect_inventory(region: str = "ap-south-1") -> dict:
    try:
        import boto3  # optional dependency: pip install -r requirements-aws.txt
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise RuntimeError(
            "boto3 is not installed. Run: pip install -r requirements-aws.txt"
        ) from exc

    resources: list[dict] = []

    s3 = boto3.client("s3", region_name=region)
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        public = False
        try:
            status = s3.get_bucket_policy_status(Bucket=name)
            public = bool(status.get("PolicyStatus", {}).get("IsPublic"))
        except Exception:
            pass
        encrypted = True
        try:
            s3.get_bucket_encryption(Bucket=name)
        except Exception:
            encrypted = False
        resources.append({"id": name, "type": "storage_bucket", "name": name,
                          "public_access": public, "encrypted": encrypted,
                          "tags": {}})

    ec2 = boto3.client("ec2", region_name=region)
    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
        ingress = []
        for perm in sg.get("IpPermissions", []):
            for rng in perm.get("IpRanges", []):
                ingress.append({"port": perm.get("FromPort"),
                                "cidr": rng.get("CidrIp")})
        resources.append({"id": sg["GroupId"], "type": "security_group",
                          "name": sg.get("GroupName", ""),
                          "ingress_rules": ingress, "tags": {}})

    for reservation in ec2.describe_instances().get("Reservations", []):
        for inst in reservation.get("Instances", []):
            resources.append({
                "id": inst["InstanceId"], "type": "compute_instance",
                "name": inst.get("InstanceType", ""), "region": region,
                "state": inst.get("State", {}).get("Name", "unknown"),
                "tags": {t["Key"]: t["Value"] for t in inst.get("Tags", [])},
            })

    for vol in ec2.describe_volumes().get("Volumes", []):
        attachments = vol.get("Attachments", [])
        resources.append({
            "id": vol["VolumeId"], "type": "block_volume", "region": region,
            "attached_to": attachments[0]["InstanceId"] if attachments else None,
            "encrypted": bool(vol.get("Encrypted")), "tags": {},
        })

    for addr in ec2.describe_addresses().get("Addresses", []):
        resources.append({
            "id": addr.get("AllocationId", addr.get("PublicIp", "")),
            "type": "elastic_ip",
            "associated_with": addr.get("InstanceId"), "tags": {},
        })

    iam = boto3.client("iam")
    for user in iam.list_users().get("Users", []):
        name = user["UserName"]
        mfa = bool(iam.list_mfa_devices(UserName=name).get("MFADevices"))
        policies = [p["PolicyName"] for p in
                    iam.list_attached_user_policies(UserName=name)
                    .get("AttachedPolicies", [])]
        resources.append({"id": name, "type": "iam_user", "name": name,
                          "console_access": True, "mfa_enabled": mfa,
                          "attached_policies": policies})

    return {"account": f"aws:{region}", "resources": resources}
