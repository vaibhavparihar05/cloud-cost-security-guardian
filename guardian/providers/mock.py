"""Synthetic demo inventory.

This data is invented for demonstration and tests. It is NOT a real cloud
account, and the monthly_cost figures are illustrative. It deliberately
contains a mix of healthy and unhealthy resources so every rule family has
something real to find when you run the demo.
"""

from __future__ import annotations

from datetime import date, timedelta


def demo_inventory() -> dict:
    soon = (date.today() + timedelta(days=12)).isoformat()
    return {
        "account": "demo-account (synthetic data)",
        "resources": [
            {"id": "bucket-customer-uploads", "type": "storage_bucket",
             "name": "customer-uploads", "region": "ap-south-1",
             "public_access": True, "encrypted": True, "versioning_enabled": False, "monthly_cost": 6.20,
             "tags": {"env": "prod", "owner": "backend"}},
            {"id": "bucket-app-assets", "type": "storage_bucket",
             "name": "app-assets", "region": "ap-south-1",
             "public_access": False, "encrypted": True, "monthly_cost": 2.10,
             "tags": {"env": "prod", "owner": "frontend"}},
            {"id": "sg-web", "type": "security_group", "name": "web-sg",
             "ingress_rules": [
                 {"port": 443, "cidr": "0.0.0.0/0"},
                 {"port": 22, "cidr": "0.0.0.0/0"},
                 {"port": 3306, "cidr": "0.0.0.0/0"},
             ], "tags": {"env": "prod", "owner": "backend"}},
            {"id": "i-web-1", "type": "compute_instance", "name": "web-1",
             "region": "ap-south-1", "state": "running", "monthly_cost": 38.0,
             "avg_cpu_percent_14d": 46.0, "avg_memory_percent_14d": 61.0,
             "tags": {"env": "prod", "owner": "backend"}},
            {"id": "i-old-test-box", "type": "compute_instance",
             "name": "old-test-box", "region": "ap-south-1", "state": "running",
             "monthly_cost": 74.0, "avg_cpu_percent_14d": 1.8,
             "avg_memory_percent_14d": 12.0, "tags": {}},
            {"id": "i-api-oversized", "type": "compute_instance",
             "name": "api-1", "region": "ap-south-1", "state": "running",
             "monthly_cost": 120.0, "avg_cpu_percent_14d": 9.0,
             "avg_memory_percent_14d": 22.0,
             "tags": {"env": "prod", "owner": "backend"}},
            {"id": "vol-orphan-1", "type": "block_volume", "name": "orphan-vol",
             "region": "ap-south-1", "attached_to": None, "encrypted": False,
             "monthly_cost": 9.60, "tags": {"env": "dev"}},
            {"id": "db-main", "type": "database", "name": "main-db",
             "region": "ap-south-1", "publicly_accessible": True,
             "encrypted": True, "backup_retention_days": 0, "monthly_cost": 95.0,
             "tags": {"env": "prod", "owner": "backend"}},
            {"id": "user-deploy-bot", "type": "iam_user", "name": "deploy-bot",
             "console_access": True, "mfa_enabled": False,
             "attached_policies": ["AdministratorAccess"],
             "access_key_age_days": 214, "last_activity_days_ago": 160},
            {"id": "eip-unused", "type": "elastic_ip", "name": "old-eip",
             "associated_with": None, "monthly_cost": 3.60,
             "tags": {"env": "prod", "owner": "backend"}},
            {"id": "snap-ancient", "type": "snapshot", "name": "pre-migration",
             "age_days": 240, "monthly_cost": 4.80,
             "tags": {"env": "prod", "owner": "backend"}},
            {"id": "cert-main-site", "type": "tls_certificate",
             "name": "example.com", "expires_on": soon},
            {"id": "snap-public-copy", "type": "snapshot",
             "name": "shared-debug-copy", "age_days": 20,
             "public_access": True, "monthly_cost": 2.40,
             "tags": {"env": "dev", "owner": "backend"}},
            {"id": "lb-old-marketing", "type": "load_balancer",
             "name": "old-marketing-lb", "region": "ap-south-1",
             "healthy_targets": 0, "monthly_cost": 18.0,
             "tags": {"env": "prod", "owner": "backend"}},
            {"id": "i-stopped-legacy", "type": "compute_instance",
             "name": "legacy-app", "region": "ap-south-1", "state": "stopped",
             "stopped_days": 67, "monthly_cost": 11.0,
             "tags": {"env": "dev", "owner": "backend"}},
        ],
    }
