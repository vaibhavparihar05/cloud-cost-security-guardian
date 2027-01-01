"""Optional read-only GCP provider.

Status: beta. The mapping functions below are unit-tested offline
against synthetic dicts shaped like the Google Cloud API resources,
and the collector is tested against fake clients. It has NOT yet been
verified against a real GCP project (developed at zero cost). Run it
first against a sandbox project with a read-only service account
(roles/viewer or narrower) and compare its inventory JSON with the
console before trusting findings.

Only list/get calls are used; nothing is created, modified or deleted.
Credentials come from Application Default Credentials (gcloud login,
GOOGLE_APPLICATION_CREDENTIALS, or workload identity) — never put keys
in code or in this repo.

Graceful degradation: each service section is collected independently.
If a call fails (typically missing read permissions or a disabled
API), that section is skipped, a note is added to
``inventory["notes"]``, and the rest of the scan still runs. Unknown
fields are omitted, never guessed, so rules stay silent instead of
firing on invented data.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

_SENSITIVE_PORTS = (22, 3389, 3306, 5432, 27017, 6379, 9200)
_PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")


def _parse_timestamp(value):
    """RFC 3339 timestamp (as GCP APIs return) -> aware datetime/None."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _age_days(timestamp, now):
    parsed = _parse_timestamp(timestamp)
    if parsed is None:
        return None
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    return max(0, (reference - parsed).days)


def _is_public(bindings, role_suffixes=()):
    """True/False from IAM bindings; None when bindings are unknown
    (policy read failed), so callers can omit the field entirely."""
    if bindings is None:
        return None
    for binding in bindings or []:
        role = str(binding.get("role", ""))
        if role_suffixes and not role.endswith(role_suffixes):
            continue
        if any(m in _PUBLIC_MEMBERS
               for m in (binding.get("members") or [])):
            return True
    return False


# --- Pure mappers (tested offline) ----------------------------------------
# Each takes a plain dict shaped like the corresponding API resource and
# returns a Guardian inventory resource. Keeping mapping separate from
# the SDK calls is what makes this provider testable without a project.

def bucket_to_resource(bucket: dict) -> dict:
    resource = {
        "id": bucket.get("name", "unknown"),
        "type": "storage_bucket",
        "name": bucket.get("name", ""),
        "region": bucket.get("location", ""),
        # GCS encrypts at rest by default; only a customer-supplied-key
        # setup changes that, which the API does not report as "off".
        "encrypted": True,
        "tags": bucket.get("labels", {}) or {},
    }
    public = _is_public(
        bucket.get("iam_bindings"),
        ("objectViewer", "legacyObjectReader", "storage.objectViewer"))
    if public is not None:
        resource["public_access"] = public
    if bucket.get("versioning_enabled") is not None:
        resource["versioning_enabled"] = bool(
            bucket["versioning_enabled"])
    # Public access prevention (SEC023): "enforced" is a known
    # guardrail; "inherited" may still be enforced by an org/folder
    # policy above the bucket, so it stays unknown rather than firing.
    if bucket.get("public_access_prevention") == "enforced":
        resource["public_access_guardrail_enabled"] = True
    # Uniform bucket-level access (SEC024): when on, ACLs are disabled
    # and IAM is the only permission system.
    if bucket.get("uniform_bucket_level_access_enabled") is not None:
        resource["acl_access_disabled"] = bool(
            bucket["uniform_bucket_level_access_enabled"])
    # Lifecycle policy (COST008): judged only when the rules were
    # actually reported; an absent field stays unknown.
    if isinstance(bucket.get("lifecycle_rules"), list):
        resource["lifecycle_policy_enabled"] = bool(
            bucket["lifecycle_rules"])
    return resource


def instance_to_resource(instance: dict, avg_cpu_percent_14d=None) -> dict:
    status = str(instance.get("status", "")).upper()
    state = {"RUNNING": "running", "TERMINATED": "stopped",
             "STOPPED": "stopped"}.get(status, status.lower() or "unknown")
    zone = str(instance.get("zone", "")).rsplit("/", 1)[-1]
    resource = {
        "id": str(instance.get("id") or instance.get("name", "unknown")),
        "type": "compute_instance",
        "name": instance.get("name", ""),
        "region": zone,
        "state": state,
        "tags": instance.get("labels", {}) or {},
    }
    if avg_cpu_percent_14d is not None:
        resource["avg_cpu_percent_14d"] = round(
            float(avg_cpu_percent_14d), 2)
    # Public IP (SEC019): only judged when networkInterfaces are
    # actually reported; absent interfaces stay unknown.
    interfaces = instance.get("networkInterfaces")
    if isinstance(interfaces, list):
        resource["has_public_ip"] = any(
            isinstance(iface, dict) and any(
                isinstance(cfg, dict) and cfg.get("natIP")
                for cfg in iface.get("accessConfigs") or [])
            for iface in interfaces)
    # Deletion protection (SEC026): GCE deletionProtection, reported
    # as a bool; absent stays unknown.
    if isinstance(instance.get("deletionProtection"), bool):
        resource["termination_protection_enabled"] = \
            instance["deletionProtection"]
    return resource


def monitoring_cpu_average(values):
    """Mean CPU percent from Cloud Monitoring
    compute.googleapis.com/instance/cpu/utilization samples. The metric
    is a fraction (0.0-1.0), so values are scaled to percent. None when
    there is no data (the idle rule then stays silent)."""
    samples = [float(v) for v in values or [] if v is not None]
    if not samples:
        return None
    return sum(samples) / len(samples) * 100.0


def firewall_to_resource(firewall: dict) -> dict:
    """Map a VPC firewall rule to a security_group-shaped resource.

    Only enabled INGRESS allow rules matter for exposure; each allowed
    protocol/port-range x source-range becomes an ingress rule. A port
    range covering a sensitive port is expanded to that port so the
    existing rules can judge it.
    """
    ingress = []
    if firewall.get("disabled") or \
            str(firewall.get("direction", "INGRESS")).upper() != "INGRESS":
        return {"id": firewall.get("name", "unknown"),
                "type": "security_group", "name": firewall.get("name", ""),
                "ingress_rules": [], "tags": {}}
    for allowed in firewall.get("allowed", []) or []:
        if str(allowed.get("IPProtocol", "")).lower() not in ("tcp", "all"):
            continue
        ports = allowed.get("ports") or []
        expanded: list[int] = []
        if not ports:  # all ports
            expanded = list(_SENSITIVE_PORTS)
        for spec in ports:
            spec = str(spec)
            if "-" in spec:
                lo, hi = (int(x) for x in spec.split("-", 1))
                expanded.extend(p for p in _SENSITIVE_PORTS
                                if lo <= p <= hi)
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


def snapshot_to_resource(snapshot: dict, now=None) -> dict:
    """Compute snapshot -> snapshot, so SEC011 (public) / COST005 (old)
    can fire from a live scan. Age and public access are only reported
    when the API data actually says so."""
    resource = {
        "id": str(snapshot.get("id") or snapshot.get("name", "unknown")),
        "type": "snapshot",
        "name": snapshot.get("name", ""),
        "tags": snapshot.get("labels", {}) or {},
    }
    age = _age_days(snapshot.get("creationTimestamp"), now)
    if age is not None:
        resource["age_days"] = age
    public = _is_public(snapshot.get("iam_bindings"))
    if public is not None:
        resource["public_access"] = public
    return resource


def image_to_resource(image: dict) -> dict:
    """Compute image -> machine_image, so SEC015 (public) can fire from
    a live scan. GCP images are encrypted at rest by default, so
    SEC005 does not apply the way it can to an unencrypted AMI."""
    resource = {
        "id": str(image.get("id") or image.get("name", "unknown")),
        "type": "machine_image",
        "name": image.get("name", ""),
        "encrypted": True,
        "tags": image.get("labels", {}) or {},
    }
    public = _is_public(image.get("iam_bindings"),
                        ("compute.imageUser", "imageUser"))
    if public is not None:
        resource["public_access"] = public
    return resource


def address_to_resource(address: dict) -> dict:
    users = address.get("users") or []
    return {
        "id": str(address.get("id") or address.get("address", "unknown")),
        "type": "elastic_ip",
        "name": address.get("name", ""),
        "associated_with": users[0].rsplit("/", 1)[-1] if users else None,
        "tags": address.get("labels", {}) or {},
    }


def ssl_certificate_to_resource(certificate: dict) -> dict:
    """Compute SSL certificate -> tls_certificate, so SEC010 (expiring)
    can fire from a live scan."""
    resource = {
        "id": str(certificate.get("id")
                  or certificate.get("name", "unknown")),
        "type": "tls_certificate",
        "name": certificate.get("name", ""),
        "tags": {},
    }
    expiry = _parse_timestamp(certificate.get("expireTime"))
    if expiry is not None:
        resource["expires_on"] = expiry.date().isoformat()
    return resource


def sql_instance_to_resource(instance: dict) -> dict:
    """Cloud SQL instance (sqladmin API shape) -> database, so SEC006
    (public) / SEC013 (no backups) can fire from a live scan.

    Public means a public IPv4 address AND an authorized network of
    0.0.0.0/0 (or ::/0): a public IP with no authorized networks is not
    reachable. Backup retention in days is not reported by the API
    (retainedBackups is a count), so only the disabled case is mapped
    (0 days); enabled backups stay unknown rather than guessed.
    Cloud SQL encrypts at rest by default (Google-managed or CMEK).
    """
    settings = instance.get("settings") or {}
    resource = {
        "id": instance.get("name", "unknown"),
        "type": "database",
        "name": instance.get("name", ""),
        "region": instance.get("region", ""),
        "encrypted": True,
        "tags": settings.get("userLabels", {}) or {},
    }
    ip_config = settings.get("ipConfiguration")
    if isinstance(ip_config, dict) and "ipv4Enabled" in ip_config:
        authorized = [str(n.get("value", ""))
                      for n in ip_config.get("authorizedNetworks") or []
                      if isinstance(n, dict)]
        resource["publicly_accessible"] = bool(
            ip_config.get("ipv4Enabled")
            and any(c in ("0.0.0.0/0", "::/0") for c in authorized))
    backup = settings.get("backupConfiguration")
    if isinstance(backup, dict) and backup.get("enabled") is False:
        resource["backup_retention_days"] = 0
    if isinstance(settings.get("deletionProtectionEnabled"), bool):
        resource["deletion_protection_enabled"] = \
            settings["deletionProtectionEnabled"]
    return resource


def service_account_to_resource(account: dict, keys=None, roles=None,
                                now=None) -> dict:
    """Service account -> iam_user, so SEC009 (old key) and SEC008
    (owner/editor role) can fire from a live scan. Service accounts
    have no console sign-in or MFA, so those fields are never set and
    SEC007 stays silent; last activity is not reported by the IAM API,
    so SEC012 stays silent too."""
    email = account.get("email", "unknown")
    resource = {"id": email, "type": "iam_user",
                "name": account.get("displayName") or email}
    if roles is not None:
        resource["attached_policies"] = list(roles)
    if keys is not None:
        ages = [age for age in (
            _age_days(k.get("validAfterTime"), now)
            for k in keys or []
            if isinstance(k, dict)
            and k.get("keyType") == "USER_MANAGED"
            and not k.get("disabled"))
            if age is not None]
        if ages:
            resource["access_key_age_days"] = max(ages)
    return resource


# --- Live collector (beta, unverified against a real project) -------------
# Clients are small adapters returning plain API-shaped dicts, which is
# what makes the collector testable offline with fakes. The real
# adapters below wrap the Google client libraries / discovery APIs.

def _note(notes, section, exc):
    notes.append(f"{section}: skipped ({type(exc).__name__}: {exc})"[:300])


def _collect_mapped(items, mapper, resources, notes, section):
    for item in items or []:
        if isinstance(item, dict) and item.get("iam_error"):
            notes.append(
                f"{section} iam {item.get('name', '?')}: public access "
                f"unknown ({item['iam_error']})"[:300])
        resources.append(mapper(item))


def _collect_instances(compute, monitoring, resources, notes, now):
    cpu_note_done = False
    for inst in compute.list_instances() or []:
        avg_cpu = None
        if monitoring is not None and \
                str(inst.get("status", "")).upper() == "RUNNING" and \
                inst.get("id"):
            try:
                avg_cpu = monitoring_cpu_average(
                    monitoring.cpu_utilization_samples(str(inst["id"]),
                                                       now))
            except Exception as exc:
                if not cpu_note_done:
                    _note(notes, "cloud monitoring CPU", exc)
                    cpu_note_done = True
        resources.append(instance_to_resource(inst, avg_cpu))


def _collect_service_accounts(iam, resources, notes, now):
    roles_by_email = None
    try:
        roles_by_email = iam.project_roles_by_service_account()
    except Exception as exc:
        _note(notes, "iam project policy (service account roles)", exc)
    for account in iam.list_service_accounts() or []:
        keys = None
        try:
            keys = iam.list_service_account_keys(account)
        except Exception as exc:
            _note(notes, f"iam keys {account.get('email', '?')}", exc)
        roles = None
        if roles_by_email is not None:
            roles = roles_by_email.get(account.get("email"), [])
        resources.append(service_account_to_resource(
            account, keys=keys, roles=roles, now=now))


def collect_inventory(project: str, clients=None, now=None) -> dict:
    """Collect a read-only inventory. ``clients`` (dict with optional
    storage/compute/sql/iam/monitoring adapters) is injectable for
    offline tests; when omitted, real Google clients are created."""
    now = now or datetime.now(timezone.utc)
    if clients is None:
        clients = _real_clients(project)

    resources: list[dict] = []
    notes: list[str] = []
    compute = clients.get("compute")
    sections = [
        ("storage", "storage", lambda: _collect_mapped(
            clients["storage"].list_buckets(), bucket_to_resource,
            resources, notes, "storage")),
        ("compute instances", "compute", lambda: _collect_instances(
            compute, clients.get("monitoring"), resources, notes, now)),
        ("compute firewalls", "compute", lambda: _collect_mapped(
            compute.list_firewalls(), firewall_to_resource,
            resources, notes, "compute firewalls")),
        ("compute disks", "compute", lambda: _collect_mapped(
            compute.list_disks(), disk_to_resource,
            resources, notes, "compute disks")),
        ("compute addresses", "compute", lambda: _collect_mapped(
            compute.list_addresses(), address_to_resource,
            resources, notes, "compute addresses")),
        ("compute snapshots", "compute", lambda: _collect_mapped(
            compute.list_snapshots(),
            lambda s: snapshot_to_resource(s, now=now),
            resources, notes, "compute snapshots")),
        ("compute images", "compute", lambda: _collect_mapped(
            compute.list_images(), image_to_resource,
            resources, notes, "compute images")),
        ("compute ssl certificates", "compute", lambda: _collect_mapped(
            compute.list_ssl_certificates(), ssl_certificate_to_resource,
            resources, notes, "compute ssl certificates")),
        ("cloud sql", "sql", lambda: _collect_mapped(
            clients["sql"].list_instances(), sql_instance_to_resource,
            resources, notes, "cloud sql")),
        ("iam service accounts", "iam", lambda: _collect_service_accounts(
            clients["iam"], resources, notes, now)),
    ]
    missing_noted = set()
    for name, client_key, collect in sections:
        if clients.get(client_key) is None:
            if client_key not in missing_noted:
                notes.append(f"{client_key}: skipped (no client)")
                missing_noted.add(client_key)
            continue
        try:
            collect()
        except Exception as exc:
            # Missing permissions / a disabled API for one service must
            # not crash the whole scan; the note says what was skipped.
            _note(notes, name, exc)
    return {"account": f"gcp:{project}", "resources": resources,
            "notes": notes}


def _real_clients(project: str) -> dict:
    """Build adapters over the Google libraries. Each library is
    imported independently: a missing optional library leaves that
    client as None (noted as skipped) instead of failing the scan.
    If none of the libraries are installed, say how to install them."""
    clients = {"storage": None, "compute": None, "sql": None,
               "iam": None, "monitoring": None}
    try:
        from google.cloud import storage
        clients["storage"] = _StorageAdapter(storage.Client(project=project))
    except ImportError:
        pass
    try:
        from google.cloud import compute_v1
        clients["compute"] = _ComputeAdapter(compute_v1, project)
    except ImportError:
        pass
    try:
        from googleapiclient import discovery
        clients["sql"] = _SqlAdapter(discovery, project)
        clients["iam"] = _IamAdapter(discovery, project)
    except ImportError:
        pass
    try:
        from google.cloud import monitoring_v3
        clients["monitoring"] = _MonitoringAdapter(monitoring_v3, project)
    except ImportError:
        pass
    if all(client is None for client in clients.values()):
        raise RuntimeError(
            "google-cloud libraries are not installed. Run: "
            "pip install -r requirements-gcp.txt")
    return clients


class _StorageAdapter:
    def __init__(self, client):
        self._client = client

    def list_buckets(self):
        buckets = []
        for bucket in self._client.list_buckets():
            bindings = None
            iam_error = None
            try:
                policy = bucket.get_iam_policy(requested_policy_version=3)
                bindings = [{"role": b["role"],
                             "members": list(b["members"])}
                            for b in policy.bindings]
            except Exception as exc:
                iam_error = f"{type(exc).__name__}: {exc}"
            iam_config = getattr(bucket, "iam_configuration", None)
            buckets.append({
                "name": bucket.name, "location": bucket.location,
                "versioning_enabled": bool(bucket.versioning_enabled),
                "labels": dict(bucket.labels or {}),
                "iam_bindings": bindings, "iam_error": iam_error,
                "public_access_prevention": getattr(
                    iam_config, "public_access_prevention", None),
                "uniform_bucket_level_access_enabled": getattr(
                    iam_config, "uniform_bucket_level_access_enabled",
                    None),
                "lifecycle_rules": list(
                    getattr(bucket, "lifecycle_rules", None) or []),
            })
        return buckets


class _ComputeAdapter:
    def __init__(self, compute_v1, project):
        self._v1 = compute_v1
        self._project = project

    def _iam_bindings(self, client, name):
        try:
            policy = client.get_iam_policy(project=self._project,
                                           resource=name)
            return ([{"role": b.role, "members": list(b.members or [])}
                     for b in policy.bindings or []], None)
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"

    def list_instances(self):
        instances = []
        client = self._v1.InstancesClient()
        for _zone, scoped in client.aggregated_list(project=self._project):
            for inst in scoped.instances or []:
                interfaces = []
                for iface in getattr(inst, "network_interfaces", None) \
                        or []:
                    configs = [{"natIP": getattr(cfg, "nat_i_p", "")}
                               for cfg in getattr(
                                   iface, "access_configs", None) or []]
                    interfaces.append({"accessConfigs": configs})
                instances.append({
                    "id": inst.id, "name": inst.name,
                    "status": inst.status, "zone": inst.zone,
                    "networkInterfaces": interfaces,
                    "deletionProtection": bool(
                        getattr(inst, "deletion_protection", False)),
                    "labels": dict(inst.labels or {})})
        return instances

    def list_firewalls(self):
        firewalls = []
        for fw in self._v1.FirewallsClient().list(project=self._project):
            firewalls.append({
                "name": fw.name, "direction": fw.direction,
                "disabled": bool(fw.disabled),
                "sourceRanges": list(fw.source_ranges or []),
                "allowed": [{"IPProtocol": a.I_p_protocol,
                             "ports": list(a.ports or [])}
                            for a in (fw.allowed or [])]})
        return firewalls

    def list_disks(self):
        disks = []
        client = self._v1.DisksClient()
        for _zone, scoped in client.aggregated_list(project=self._project):
            for disk in scoped.disks or []:
                disks.append({
                    "id": disk.id, "name": disk.name, "zone": disk.zone,
                    "users": list(disk.users or []),
                    "labels": dict(disk.labels or {})})
        return disks

    def list_addresses(self):
        addresses = []
        client = self._v1.AddressesClient()
        for _region, scoped in client.aggregated_list(
                project=self._project):
            for addr in scoped.addresses or []:
                addresses.append({
                    "id": addr.id, "name": addr.name,
                    "address": addr.address,
                    "users": list(addr.users or []),
                    "labels": dict(addr.labels or {})})
        return addresses

    def list_snapshots(self):
        snapshots = []
        client = self._v1.SnapshotsClient()
        for snap in client.list(project=self._project):
            bindings, iam_error = self._iam_bindings(client, snap.name)
            snapshots.append({
                "id": snap.id, "name": snap.name,
                "creationTimestamp": snap.creation_timestamp,
                "labels": dict(snap.labels or {}),
                "iam_bindings": bindings, "iam_error": iam_error})
        return snapshots

    def list_images(self):
        images = []
        client = self._v1.ImagesClient()
        for image in client.list(project=self._project):
            bindings, iam_error = self._iam_bindings(client, image.name)
            images.append({
                "id": image.id, "name": image.name,
                "labels": dict(image.labels or {}),
                "iam_bindings": bindings, "iam_error": iam_error})
        return images

    def list_ssl_certificates(self):
        return [{"id": cert.id, "name": cert.name,
                 "expireTime": cert.expire_time}
                for cert in self._v1.SslCertificatesClient().list(
                    project=self._project)]


class _SqlAdapter:
    def __init__(self, discovery, project):
        self._discovery = discovery
        self._project = project

    def list_instances(self):
        service = self._discovery.build("sqladmin", "v1beta4",
                                        cache_discovery=False)
        response = service.instances().list(
            project=self._project).execute()
        return response.get("items", []) or []


class _IamAdapter:
    def __init__(self, discovery, project):
        self._discovery = discovery
        self._project = project
        self._service = None

    def _iam(self):
        if self._service is None:
            self._service = self._discovery.build(
                "iam", "v1", cache_discovery=False)
        return self._service

    def list_service_accounts(self):
        response = self._iam().projects().serviceAccounts().list(
            name=f"projects/{self._project}").execute()
        return response.get("accounts", []) or []

    def list_service_account_keys(self, account):
        response = self._iam().projects().serviceAccounts().keys().list(
            name=account.get("name", "")).execute()
        return response.get("keys", []) or []

    def project_roles_by_service_account(self):
        # Project IAM policy lives in the Resource Manager API, not IAM.
        service = self._discovery.build("cloudresourcemanager", "v1",
                                        cache_discovery=False)
        policy = service.projects().getIamPolicy(
            resource=self._project).execute()
        roles: dict[str, list[str]] = {}
        for binding in policy.get("bindings", []) or []:
            for member in binding.get("members", []) or []:
                if member.startswith("serviceAccount:"):
                    roles.setdefault(member.split(":", 1)[1], []).append(
                        binding.get("role", ""))
        return roles


class _MonitoringAdapter:
    def __init__(self, monitoring_v3, project):
        self._v3 = monitoring_v3
        self._project = project

    def cpu_utilization_samples(self, instance_id, now):
        client = self._v3.MetricServiceClient()
        request = {
            "name": f"projects/{self._project}",
            "filter": (
                'metric.type = '
                '"compute.googleapis.com/instance/cpu/utilization" '
                f'AND resource.labels.instance_id = "{instance_id}"'),
            "interval": self._v3.TimeInterval(
                start_time=now - timedelta(days=14), end_time=now),
            "view": self._v3.ListTimeSeriesRequest.TimeSeriesView.FULL,
        }
        samples = []
        for series in client.list_time_series(request=request):
            for point in series.points or []:
                samples.append(point.value.double_value)
        return samples
