"""Terraform / IaC scanning input (find the risk before it is deployed).

Parses Terraform's own JSON outputs into the provider-neutral Guardian
inventory, so the existing rules run unchanged:

- **Plan JSON** — the output of ``terraform show -json plan.tfplan``
  (``planned_values.root_module.resources``, recursing into child
  modules; falls back to ``resource_changes[].change.after`` when
  ``planned_values`` is absent).
- **State JSON** — a ``.tfstate`` file (``resources[].instances[].
  attributes``).

Honest coverage limits (also stated in README/INSTRUCTIONS):

- This is **not** an HCL parser. ``.tf`` files are not read; export JSON
  with ``terraform show -json`` first.
- Only the mapped AWS resource types below are converted. Everything
  else (including other providers) is skipped safely, never guessed at.
- Only fields present in the plan/state values are mapped. Separate
  companion resources (e.g. ``aws_s3_bucket_acl``,
  ``aws_s3_bucket_versioning``, ``aws_volume_attachment``) are **not**
  merged into their parent resource, so a risk configured only through
  a companion resource can be missed, and unknown fields stay unknown
  (rules stay silent instead of guessing).
- A plan shows intended values; values Terraform marks unknown until
  apply are simply absent, so some findings only appear in state.
- No cost data exists in Terraform JSON, so cost rules that need
  ``monthly_cost`` / utilisation stay silent on this input.
"""

from __future__ import annotations

import json

# Ports the security-group rules treat specially; a wide-open range is
# expanded to the sensitive ports inside it (see _expand_ports).
_SENSITIVE_PORTS = (22, 3389, 3306, 5432, 27017, 6379, 9200)
_WEB_PORTS = (80, 443)

# Sentinel for "attachment/association not present in the Terraform
# values" so cost rules do not report a false unattached/unused finding
# when the link lives in a separate companion resource.
_UNKNOWN_LINK = "unknown (not in Terraform values)"


def _tags(values: dict) -> dict:
    raw = values.get("tags_all") or values.get("tags") or {}
    if not isinstance(raw, dict):
        return {}
    tags = {}
    for key, value in raw.items():
        lowered = str(key).strip().lower()
        if lowered in ("env", "environment"):
            tags["env"] = value
        elif lowered == "owner":
            tags["owner"] = value
        else:
            tags[str(key)] = value
    return tags


def _base(address: str, name: str, values: dict, type_: str) -> dict:
    resource = {"id": address or str(values.get("id") or name or "unknown"),
                "type": type_, "name": name or address, "tags": _tags(values)}
    region = values.get("region") or values.get("availability_zone")
    if region:
        resource["region"] = region
    return resource


def _policy_is_public(policy) -> bool:
    """True if a bucket-policy JSON string allows a wildcard principal."""
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError:
            return False
    if not isinstance(policy, dict):
        return False
    statements = policy.get("Statement") or []
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        principal = statement.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            for value in principal.values():
                if value == "*" or (isinstance(value, list) and "*" in value):
                    return True
    return False


def _map_s3_bucket(address, name, v):
    r = _base(address, name, v, "storage_bucket")
    acl = str(v.get("acl") or "").lower()
    if acl in ("public-read", "public-read-write"):
        r["public_access"] = True
    elif acl:
        r["public_access"] = False
    if _policy_is_public(v.get("policy")):
        r["public_access"] = True
    if acl:
        # An inline canned ACL means ACL-based access is in use
        # (SEC024); no inline ACL stays unknown, since Object
        # Ownership may live in a companion resource not merged here.
        r["acl_access_disabled"] = False
    versioning = v.get("versioning")
    if isinstance(versioning, list) and versioning \
            and isinstance(versioning[0], dict) \
            and isinstance(versioning[0].get("enabled"), bool):
        r["versioning_enabled"] = versioning[0]["enabled"]
    elif isinstance(v.get("versioning_enabled"), bool):
        r["versioning_enabled"] = v["versioning_enabled"]
    logging_block = v.get("logging")
    if isinstance(logging_block, list):
        # Explicit block list in the values: empty means no logging
        # configured inline (companion aws_s3_bucket_logging resources
        # are not merged — documented limit).
        r["access_logging_enabled"] = bool(logging_block)
    lifecycle = v.get("lifecycle_rule")
    if isinstance(lifecycle, list) and lifecycle:
        # Inline rules prove a lifecycle policy exists (COST008
        # stays silent). Absent/empty stays unknown: the policy may
        # live in an aws_s3_bucket_lifecycle_configuration companion
        # resource this mapper does not merge.
        r["lifecycle_policy_enabled"] = True
    encryption = v.get("server_side_encryption_configuration")
    if encryption:  # present and non-empty: encryption is configured
        r["encrypted"] = True
    # Absent/empty encryption config is left unknown, not assumed off:
    # it may live in an aws_s3_bucket_server_side_encryption_configuration
    # companion resource that this mapper does not merge.
    return r


def _expand_ports(from_port, to_port, protocol):
    """Ports to report for one ingress rule.

    A single port reports itself. A range reports every sensitive port
    inside it, plus one representative non-web port when the range
    exposes anything beyond 80/443 — so 0-65535 open to the world
    fires SSH/RDP/database findings, not just a generic one.
    """
    if str(protocol).lower() in ("-1", "all"):
        from_port, to_port = 0, 65535
    try:
        from_port, to_port = int(from_port), int(to_port)
    except (TypeError, ValueError):
        return []
    if from_port > to_port:
        from_port, to_port = to_port, from_port
    if from_port == to_port:
        return [from_port]
    ports = [p for p in _SENSITIVE_PORTS if from_port <= p <= to_port]
    if not ports:
        for port in range(from_port, to_port + 1):
            if port not in _WEB_PORTS:
                ports.append(port)
                break
    return ports


def _ingress_rules(raw_rules):
    rules = []
    for raw in raw_rules or []:
        if not isinstance(raw, dict):
            continue
        cidrs = list(raw.get("cidr_blocks") or []) \
            + list(raw.get("ipv6_cidr_blocks") or [])
        for cidr in cidrs:
            for port in _expand_ports(raw.get("from_port"), raw.get("to_port"),
                                      raw.get("protocol")):
                rules.append({"port": port, "cidr": cidr})
    return rules


def _map_security_group(address, name, v):
    r = _base(address, name, v, "security_group")
    r["ingress_rules"] = _ingress_rules(v.get("ingress"))
    return r


def _map_security_group_rule(address, name, v):
    if str(v.get("type") or "ingress").lower() != "ingress":
        return None
    r = _base(address, name, v, "security_group")
    cidrs = list(v.get("cidr_blocks") or []) \
        + list(v.get("ipv6_cidr_blocks") or [])
    if v.get("cidr_ipv4"):
        cidrs.append(v["cidr_ipv4"])
    if v.get("cidr_ipv6"):
        cidrs.append(v["cidr_ipv6"])
    protocol = v.get("protocol") or v.get("ip_protocol")
    r["ingress_rules"] = [
        {"port": port, "cidr": cidr}
        for cidr in cidrs
        for port in _expand_ports(v.get("from_port"), v.get("to_port"),
                                  protocol)]
    return r


def _map_instance(address, name, v):
    r = _base(address, name, v, "compute_instance")
    state = v.get("instance_state")
    if state:
        r["state"] = state
    if isinstance(v.get("associate_public_ip_address"), bool):
        r["has_public_ip"] = v["associate_public_ip_address"]
    elif isinstance(v.get("public_ip"), str) and v["public_ip"]:
        r["has_public_ip"] = True
    metadata = v.get("metadata_options")
    if isinstance(metadata, list) and metadata \
            and isinstance(metadata[0], dict) \
            and metadata[0].get("http_endpoint", "enabled") == "enabled":
        tokens = metadata[0].get("http_tokens")
        if tokens in ("required", "optional"):
            r["imdsv2_required"] = tokens == "required"
    if isinstance(v.get("disable_api_termination"), bool):
        r["termination_protection_enabled"] = \
            v["disable_api_termination"]
    return r


def _map_db_instance(address, name, v):
    r = _base(address, name, v, "database")
    if isinstance(v.get("publicly_accessible"), bool):
        r["publicly_accessible"] = v["publicly_accessible"]
    if isinstance(v.get("storage_encrypted"), bool):
        r["encrypted"] = v["storage_encrypted"]
    retention = v.get("backup_retention_period")
    if isinstance(retention, (int, float)) and not isinstance(retention, bool):
        r["backup_retention_days"] = retention
    if isinstance(v.get("deletion_protection"), bool):
        r["deletion_protection_enabled"] = v["deletion_protection"]
    return r


def _map_ebs_volume(address, name, v):
    r = _base(address, name, v, "block_volume")
    if isinstance(v.get("encrypted"), bool):
        r["encrypted"] = v["encrypted"]
    attachment = v.get("attachment")
    if isinstance(attachment, list) and attachment \
            and isinstance(attachment[0], dict):
        r["attached_to"] = attachment[0].get("instance_id") or _UNKNOWN_LINK
    elif isinstance(attachment, list):
        r["attached_to"] = None  # explicitly unattached in the values
    else:
        r["attached_to"] = _UNKNOWN_LINK
    return r


def _map_eip(address, name, v):
    r = _base(address, name, v, "elastic_ip")
    r["associated_with"] = (v.get("instance") or v.get("association_id")
                            or v.get("network_interface") or _UNKNOWN_LINK)
    return r


def _map_iam_user(address, name, v):
    # Console access / MFA / key age are not in aws_iam_user values;
    # they stay unknown and the IAM rules stay silent.
    return _base(address, name, v, "iam_user")


def _map_load_balancer(address, name, v):
    # Healthy-target count is runtime data, absent from Terraform JSON.
    return _base(address, name, v, "load_balancer")


def _map_snapshot(address, name, v):
    r = _base(address, name, v, "snapshot")
    if isinstance(v.get("encrypted"), bool):
        r["encrypted"] = v["encrypted"]
    return r


def _map_ami(address, name, v):
    r = _base(address, name, v, "machine_image")
    if isinstance(v.get("public"), bool):
        r["public_access"] = v["public"]
    return r


def _map_certificate(address, name, v):
    r = _base(address, name, v, "tls_certificate")
    if v.get("not_after"):
        r["expires_on"] = str(v["not_after"])[:10]
    return r


MAPPERS = {
    "aws_s3_bucket": _map_s3_bucket,
    "aws_security_group": _map_security_group,
    "aws_security_group_rule": _map_security_group_rule,
    "aws_vpc_security_group_ingress_rule": _map_security_group_rule,
    "aws_instance": _map_instance,
    "aws_db_instance": _map_db_instance,
    "aws_ebs_volume": _map_ebs_volume,
    "aws_eip": _map_eip,
    "aws_iam_user": _map_iam_user,
    "aws_lb": _map_load_balancer,
    "aws_alb": _map_load_balancer,
    "aws_ebs_snapshot": _map_snapshot,
    "aws_ami": _map_ami,
    "aws_acm_certificate": _map_certificate,
}

SUPPORTED_TYPES = sorted(MAPPERS)


def map_resource(tf_type, address, name, values):
    """Map one Terraform resource to an inventory dict, or None to skip."""
    mapper = MAPPERS.get(tf_type)
    if mapper is None or not isinstance(values, dict):
        return None
    return mapper(address or "", name or "", values)


def _plan_module_resources(module, out):
    if not isinstance(module, dict):
        return
    for resource in module.get("resources") or []:
        if not isinstance(resource, dict) or resource.get("mode") == "data":
            continue
        mapped = map_resource(resource.get("type"), resource.get("address"),
                              resource.get("name"), resource.get("values"))
        if mapped is not None:
            out.append(mapped)
    for child in module.get("child_modules") or []:
        _plan_module_resources(child, out)


def inventory_from_plan(plan, source_name="terraform plan"):
    """Guardian inventory from `terraform show -json` plan output."""
    if not isinstance(plan, dict):
        raise ValueError("Terraform plan JSON must be an object "
                         "(output of `terraform show -json plan.tfplan`).")
    resources = []
    planned = plan.get("planned_values")
    if isinstance(planned, dict) and isinstance(planned.get("root_module"), dict):
        _plan_module_resources(planned["root_module"], resources)
    elif isinstance(plan.get("resource_changes"), list):
        for change in plan["resource_changes"]:
            if not isinstance(change, dict) or change.get("mode") == "data":
                continue
            after = (change.get("change") or {}).get("after")
            mapped = map_resource(change.get("type"), change.get("address"),
                                  change.get("name"), after)
            if mapped is not None:
                resources.append(mapped)
    else:
        raise ValueError("No planned_values.root_module or resource_changes "
                         "found — is this `terraform show -json` plan output?")
    return {"account": f"terraform plan ({source_name})",
            "resources": resources}


def inventory_from_state(state, source_name="terraform state"):
    """Guardian inventory from a .tfstate JSON document."""
    if not isinstance(state, dict) \
            or not isinstance(state.get("resources"), list):
        raise ValueError("Terraform state JSON must be an object with a "
                         "`resources` list (a .tfstate file).")
    resources = []
    for resource in state["resources"]:
        if not isinstance(resource, dict) or resource.get("mode") == "data":
            continue
        module = resource.get("module")
        for instance in resource.get("instances") or []:
            if not isinstance(instance, dict):
                continue
            address = ".".join(part for part in (
                module, f"{resource.get('type')}.{resource.get('name')}")
                if part)
            if instance.get("index_key") is not None:
                address += f"[{instance['index_key']!r}]" \
                    if isinstance(instance["index_key"], str) \
                    else f"[{instance['index_key']}]"
            mapped = map_resource(resource.get("type"), address,
                                  resource.get("name"),
                                  instance.get("attributes"))
            if mapped is not None:
                resources.append(mapped)
    return {"account": f"terraform state ({source_name})",
            "resources": resources}
