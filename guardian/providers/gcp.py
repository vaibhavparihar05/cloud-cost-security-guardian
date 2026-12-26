"""Optional read-only GCP provider.

Status: the mapping functions below are unit-tested against synthetic
objects shaped like the Google Cloud client libraries' responses. The
live collector is implemented against those libraries but NOT yet
verified against a real GCP project (developed at zero cost). Treat it
as beta: run it first against a sandbox project with a read-only service
account (roles/viewer or narrower), and compare its inventory JSON with
the console before trusting findings.

Only list/get calls are used; nothing is created, modified or deleted.
Credentials come from Application Default Credentials (gcloud login,
GOOGLE_APPLICATION_CREDENTIALS, or workload identity) — never put keys
in code or in this repo.
"""

from __future__ import annotations


# --- Pure mappers (tested offline) ----------------------------------------
# Each takes a plain dict shaped like the corresponding API resource and
# returns a Guardian inventory resource. Keeping mapping separate from
# the SDK calls is what makes this provider testable without a project.

def bucket_to_resource(bucket: dict) -> dict:
    iam = bucket.get("iam_bindings", []) or []
    public = any(
        b.get("role", "").endswith(("objectViewer", "legacyObjectReader",
                                    "storage.objectViewer"))
        and any(m in ("allUsers", "allAuthenticatedUsers")
                for m in (b.get("members") or []))
        for b in iam)
    return {
        "id": bucket.get("name", "unknown"),
        "type": "storage_bucket",
        "name": bucket.get("name", ""),
        "region": bucket.get("location", ""),
        "public_access": public,
        # GCS encrypts at rest by default; only a customer-supplied-key
        # setup changes that, which the API does not report as "off".
        "encrypted": True,
        "versioning_enabled": bool(bucket.get("versioning_enabled")),
        "tags": bucket.get("labels", {}) or {},
    }


def instance_to_resource(instance: dict) -> dict:
    status = str(instance.get("status", "")).upper()
    state = {"RUNNING": "running", "TERMINATED": "stopped",
             "STOPPED": "stopped"}.get(status, status.lower() or "unknown")
    zone = str(instance.get("zone", "")).rsplit("/", 1)[-1]
    return {
        "id": str(instance.get("id") or instance.get("name", "unknown")),
        "type": "compute_instance",
        "name": instance.get("name", ""),
        "region": zone,
        "state": state,
        "tags": instance.get("labels", {}) or {},
    }


def firewall_to_resource(firewall: dict) -> dict:
    """Map a VPC firewall rule to a security_group-shaped resource.

    Only INGRESS allow rules matter for exposure; each allowed
    protocol/port-range x source-range becomes an ingress rule. A port
    range covering a sensitive port is expanded to that port so the
    existing rules can judge it.
    """
    ingress = []
    if str(firewall.get("direction", "INGRESS")).upper() != "INGRESS":
        return {"id": firewall.get("name", "unknown"),
                "type": "security_group", "name": firewall.get("name", ""),
                "ingress_rules": [], "tags": {}}
    sensitive = (22, 3389, 3306, 5432, 27017, 6379, 9200)
    for allowed in firewall.get("allowed", []) or []:
        if str(allowed.get("IPProtocol", "")).lower() not in ("tcp", "all"):
            continue
        ports = allowed.get("ports") or []
        expanded: list[int] = []
        if not ports:  # all ports
            expanded = list(sensitive)
        for spec in ports:
            spec = str(spec)
            if "-" in spec:
                lo, hi = (int(x) for x in spec.split("-", 1))
                expanded.extend(p for p in sensitive if lo <= p <= hi)
                if lo == hi:
                    expanded.append(lo)
            else:
                expanded.append(int(spec))
        for cidr in firewall.get("sourceRanges", []) or []:
            for port in sorted(set(expanded)):
                ingress.append({"port": port, "cidr": cidr})
    return {"id": firewall.get("name", "unknown"), "type": "security_group",
            "name": firewall.get("name", ""), "ingress_rules": ingress,
            "tags": {}}


def disk_to_resource(disk: dict) -> dict:
    users = disk.get("users") or []
    zone = str(disk.get("zone", "")).rsplit("/", 1)[-1]
    return {
        "id": str(disk.get("id") or disk.get("name", "unknown")),
        "type": "block_volume",
        "name": disk.get("name", ""),
        "region": zone,
        "attached_to": users[0].rsplit("/", 1)[-1] if users else None,
        "encrypted": True,  # Persistent disks are encrypted at rest by default
        "tags": disk.get("labels", {}) or {},
    }


def snapshot_to_resource(snapshot: dict, age_days: int | None = None) -> dict:
    return {
        "id": str(snapshot.get("id") or snapshot.get("name", "unknown")),
        "type": "snapshot",
        "name": snapshot.get("name", ""),
        "age_days": age_days or 0,
        "public_access": False,  # GCP snapshots are private unless shared via IAM
        "tags": snapshot.get("labels", {}) or {},
    }


def address_to_resource(address: dict) -> dict:
    users = address.get("users") or []
    return {
        "id": str(address.get("id") or address.get("address", "unknown")),
        "type": "elastic_ip",
        "name": address.get("name", ""),
        "associated_with": users[0].rsplit("/", 1)[-1] if users else None,
        "tags": address.get("labels", {}) or {},
    }


# --- Live collector (beta, unverified against a real project) -------------

def collect_inventory(project: str) -> dict:
    try:
        from google.cloud import compute_v1, storage  # optional deps
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise RuntimeError(
            "google-cloud libraries are not installed. Run: "
            "pip install -r requirements-gcp.txt") from exc

    resources: list[dict] = []

    storage_client = storage.Client(project=project)
    for bucket in storage_client.list_buckets():
        bindings = []
        try:
            policy = bucket.get_iam_policy(requested_policy_version=3)
            bindings = [{"role": b["role"], "members": list(b["members"])}
                        for b in policy.bindings]
        except Exception:
            pass
        resources.append(bucket_to_resource({
            "name": bucket.name, "location": bucket.location,
            "versioning_enabled": bool(bucket.versioning_enabled),
            "labels": dict(bucket.labels or {}), "iam_bindings": bindings,
        }))

    instances = compute_v1.InstancesClient()
    for _zone, scoped in instances.aggregated_list(project=project):
        for inst in scoped.instances or []:
            resources.append(instance_to_resource({
                "id": inst.id, "name": inst.name, "status": inst.status,
                "zone": inst.zone, "labels": dict(inst.labels or {}),
            }))

    firewalls = compute_v1.FirewallsClient()
    for fw in firewalls.list(project=project):
        resources.append(firewall_to_resource({
            "name": fw.name, "direction": fw.direction,
            "sourceRanges": list(fw.source_ranges or []),
            "allowed": [{"IPProtocol": a.I_p_protocol,
                         "ports": list(a.ports or [])}
                        for a in (fw.allowed or [])],
        }))

    disks = compute_v1.DisksClient()
    for _zone, scoped in disks.aggregated_list(project=project):
        for disk in scoped.disks or []:
            resources.append(disk_to_resource({
                "id": disk.id, "name": disk.name, "zone": disk.zone,
                "users": list(disk.users or []),
                "labels": dict(disk.labels or {}),
            }))

    addresses = compute_v1.AddressesClient()
    for _region, scoped in addresses.aggregated_list(project=project):
        for addr in scoped.addresses or []:
            resources.append(address_to_resource({
                "id": addr.id, "name": addr.name, "address": addr.address,
                "users": list(addr.users or []),
                "labels": dict(addr.labels or {}),
            }))

    return {"account": f"gcp:{project}", "resources": resources}
