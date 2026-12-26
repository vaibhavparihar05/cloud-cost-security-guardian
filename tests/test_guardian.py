"""Tests for Cloud Cost & Security Guardian.

Run with either:
    python -m unittest discover -s tests -v     (no dependencies)
    pytest -q                                    (if pytest installed)
"""

import json
import threading
import unittest
import urllib.request
from datetime import date, timedelta

from guardian import alerts, dashboard, report
from guardian.cli import main as cli_main
from guardian.models import Severity
from guardian.providers.mock import demo_inventory
from guardian.diff import diff_reports
from guardian.rules import (bucket_without_versioning, database_without_backups,
                            expiring_certificate, iam_user_risks, idle_load_balancer,
                            idle_instance, open_security_group,
                            oversized_instance, public_snapshot, public_storage_bucket,
                            unused_iam_user,
                            unattached_volume, untagged_resource)
from guardian.scanner import scan_inventory


def scan(resources, **kw):
    return scan_inventory({"account": "test", "resources": resources}, **kw)


def rule_ids(result):
    return [f.rule_id for f in result.findings]


class SecurityRuleTests(unittest.TestCase):
    def test_public_bucket_is_critical(self):
        f = public_storage_bucket({"id": "b1", "type": "storage_bucket",
                                   "public_access": True})
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertEqual(f.rule_id, "SEC001")

    def test_private_bucket_is_clean(self):
        self.assertIsNone(public_storage_bucket(
            {"id": "b1", "type": "storage_bucket", "public_access": False}))

    def test_ssh_open_to_world_is_critical(self):
        findings = open_security_group({
            "id": "sg1", "type": "security_group",
            "ingress_rules": [{"port": 22, "cidr": "0.0.0.0/0"}]})
        self.assertEqual(findings[0].rule_id, "SEC002")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_database_port_open_is_high(self):
        findings = open_security_group({
            "id": "sg1", "type": "security_group",
            "ingress_rules": [{"port": 5432, "cidr": "0.0.0.0/0"}]})
        self.assertEqual(findings[0].rule_id, "SEC003")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_https_open_is_fine_and_restricted_ssh_is_fine(self):
        self.assertIsNone(open_security_group({
            "id": "sg1", "type": "security_group",
            "ingress_rules": [{"port": 443, "cidr": "0.0.0.0/0"},
                              {"port": 22, "cidr": "203.0.113.0/24"}]}))

    def test_iam_user_without_mfa_admin_and_old_key(self):
        findings = iam_user_risks({
            "id": "u1", "type": "iam_user", "console_access": True,
            "mfa_enabled": False, "attached_policies": ["AdministratorAccess"],
            "access_key_age_days": 200})
        self.assertEqual([f.rule_id for f in findings],
                         ["SEC007", "SEC008", "SEC009"])

    def test_healthy_iam_user_is_clean(self):
        self.assertIsNone(iam_user_risks({
            "id": "u1", "type": "iam_user", "console_access": True,
            "mfa_enabled": True, "attached_policies": ["ReadOnlyAccess"],
            "access_key_age_days": 10}))

    def test_expired_certificate_is_critical(self):
        f = expiring_certificate(
            {"id": "c1", "type": "tls_certificate", "expires_on": "2026-01-01"},
            today=date(2026, 1, 10))
        self.assertEqual(f.severity, Severity.CRITICAL)

    def test_certificate_expiring_soon_is_medium(self):
        soon = (date(2026, 1, 1) + timedelta(days=10)).isoformat()
        f = expiring_certificate(
            {"id": "c1", "type": "tls_certificate", "expires_on": soon},
            today=date(2026, 1, 1))
        self.assertEqual(f.severity, Severity.MEDIUM)

    def test_public_unencrypted_database(self):
        result = scan([{"id": "db1", "type": "database",
                        "publicly_accessible": True, "encrypted": False,
                        "tags": {"env": "prod", "owner": "x"}}])
        self.assertIn("SEC006", rule_ids(result))
        self.assertIn("SEC005", rule_ids(result))


class CostRuleTests(unittest.TestCase):
    def test_idle_instance_saving_equals_monthly_cost(self):
        f = idle_instance({"id": "i1", "type": "compute_instance",
                           "state": "running", "avg_cpu_percent_14d": 2.0,
                           "monthly_cost": 50.0})
        self.assertEqual(f.estimated_monthly_saving, 50.0)

    def test_busy_instance_is_not_idle_or_oversized(self):
        r = {"id": "i1", "type": "compute_instance", "state": "running",
             "avg_cpu_percent_14d": 55.0, "avg_memory_percent_14d": 70.0,
             "monthly_cost": 50.0}
        self.assertIsNone(idle_instance(r))
        self.assertIsNone(oversized_instance(r))

    def test_oversized_estimate_is_half_cost(self):
        f = oversized_instance({"id": "i1", "type": "compute_instance",
                                "state": "running", "avg_cpu_percent_14d": 10.0,
                                "avg_memory_percent_14d": 20.0,
                                "monthly_cost": 80.0})
        self.assertEqual(f.estimated_monthly_saving, 40.0)

    def test_unattached_volume_and_unused_ip_and_old_snapshot(self):
        result = scan([
            {"id": "v1", "type": "block_volume", "attached_to": None,
             "encrypted": True, "monthly_cost": 5.0,
             "tags": {"env": "dev", "owner": "x"}},
            {"id": "e1", "type": "elastic_ip", "associated_with": None,
             "monthly_cost": 3.0, "tags": {"env": "dev", "owner": "x"}},
            {"id": "s1", "type": "snapshot", "age_days": 200,
             "monthly_cost": 2.0, "tags": {"env": "dev", "owner": "x"}},
        ])
        self.assertEqual(sorted(rule_ids(result)),
                         ["COST003", "COST004", "COST005"])
        self.assertEqual(result.estimated_monthly_saving, 10.0)

    def test_untagged_resource_flagged_tagged_is_clean(self):
        self.assertIsNotNone(untagged_resource(
            {"id": "i1", "type": "compute_instance", "tags": {}}))
        self.assertIsNone(untagged_resource(
            {"id": "i1", "type": "compute_instance",
             "tags": {"env": "prod", "owner": "team"}}))


class ScannerAndReportTests(unittest.TestCase):
    def test_demo_inventory_finds_every_family(self):
        result = scan_inventory(demo_inventory())
        ids = set(rule_ids(result))
        self.assertTrue({"SEC001", "SEC002", "SEC006", "COST001", "COST003",
                         "GOV001"} <= ids)
        self.assertGreater(result.estimated_monthly_saving, 0)
        self.assertLess(result.security_score, 50)

    def test_healthy_inventory_scores_100(self):
        result = scan([
            {"id": "b1", "type": "storage_bucket", "public_access": False,
             "encrypted": True, "tags": {"env": "prod", "owner": "x"}},
            {"id": "i1", "type": "compute_instance", "state": "running",
             "avg_cpu_percent_14d": 60.0, "avg_memory_percent_14d": 65.0,
             "monthly_cost": 40.0, "tags": {"env": "prod", "owner": "x"}},
        ])
        self.assertEqual(result.findings, [])
        self.assertEqual(result.security_score, 100)

    def test_malformed_resources_do_not_crash_scan(self):
        result = scan_inventory({"account": "t", "resources": [
            "junk", 42, None, {"type": "storage_bucket"},
            {"id": "x", "type": "tls_certificate", "expires_on": "not-a-date"},
        ]})
        self.assertEqual(result.resources_scanned, 5)

    def test_reports_render(self):
        result = scan_inventory(demo_inventory())
        parsed = json.loads(report.to_json(result))
        self.assertEqual(parsed["resources_scanned"], 15)
        self.assertIn("SEC001", report.to_text(result))
        self.assertIn("| critical | SEC001 |", report.to_markdown(result))
        html = report.to_html(result)
        self.assertIn("security score", html)
        self.assertIn("bucket-customer-uploads", html)

    def test_html_escapes_resource_ids(self):
        result = scan([{"id": "<script>alert(1)</script>",
                        "type": "storage_bucket", "public_access": True,
                        "encrypted": True,
                        "tags": {"env": "p", "owner": "x"}}])
        self.assertNotIn("<script>alert(1)</script>", report.to_html(result))

    def test_alert_summary_and_no_webhook_url(self):
        result = scan_inventory(demo_inventory())
        summary = alerts.alert_summary(result)
        self.assertEqual(summary["counts_by_severity"]["critical"], 4)
        self.assertFalse(alerts.send_webhook(result, url=""))


class CliAndDashboardTests(unittest.TestCase):
    def test_cli_demo_exit_zero_and_fail_on_critical_exit_one(self):
        self.assertEqual(cli_main(["scan", "--demo", "--format", "json"]), 0)
        self.assertEqual(
            cli_main(["scan", "--demo", "--format", "json",
                      "--fail-on", "critical"]), 1)

    def test_dashboard_serves_html_and_json(self):
        result = scan_inventory(demo_inventory())
        server = dashboard.make_server(result, port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/",
                                        timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("Guardian", resp.read().decode())
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/findings", timeout=5) as resp:
                data = json.loads(resp.read().decode())
                self.assertEqual(data["resources_scanned"], 15)
        finally:
            server.shutdown()
            server.server_close()


class NewRuleTests(unittest.TestCase):
    def test_public_snapshot_is_critical(self):
        f = public_snapshot({"id": "s1", "type": "snapshot",
                             "public_access": True})
        self.assertEqual((f.rule_id, f.severity), ("SEC011", Severity.CRITICAL))
        self.assertIsNone(public_snapshot(
            {"id": "s1", "type": "snapshot", "public_access": False}))

    def test_unused_iam_user(self):
        f = unused_iam_user({"id": "u1", "type": "iam_user",
                             "last_activity_days_ago": 120})
        self.assertEqual(f.rule_id, "SEC012")
        self.assertIsNone(unused_iam_user(
            {"id": "u1", "type": "iam_user", "last_activity_days_ago": 5}))

    def test_database_without_backups(self):
        f = database_without_backups({"id": "db1", "type": "database",
                                      "backup_retention_days": 0})
        self.assertEqual((f.rule_id, f.severity), ("SEC013", Severity.HIGH))
        self.assertIsNone(database_without_backups(
            {"id": "db1", "type": "database", "backup_retention_days": 7}))

    def test_bucket_without_versioning(self):
        f = bucket_without_versioning({"id": "b1", "type": "storage_bucket",
                                       "versioning_enabled": False})
        self.assertEqual(f.rule_id, "SEC014")

    def test_idle_load_balancer_saving(self):
        f = idle_load_balancer({"id": "lb1", "type": "load_balancer",
                                "healthy_targets": 0, "monthly_cost": 18.0})
        self.assertEqual((f.rule_id, f.estimated_monthly_saving),
                         ("COST007", 18.0))
        self.assertIsNone(idle_load_balancer(
            {"id": "lb1", "type": "load_balancer", "healthy_targets": 2}))


class DiffTests(unittest.TestCase):
    def _report(self, findings, score=50):
        return {"account": "t", "scanned_at": "2026-12-25T00:00:00+00:00",
                "security_score": score, "estimated_monthly_saving": 10.0,
                "findings": findings}

    def test_introduced_resolved_unchanged(self):
        a = {"rule_id": "SEC001", "resource_id": "b1", "severity": "critical",
             "title": "Public bucket"}
        b = {"rule_id": "COST001", "resource_id": "i1", "severity": "medium",
             "title": "Idle instance"}
        c = {"rule_id": "SEC002", "resource_id": "sg1", "severity": "critical",
             "title": "SSH open"}
        diff = diff_reports(self._report([a, b], 40),
                            self._report([b, c], 55))
        self.assertEqual([f["rule_id"] for f in diff["introduced"]], ["SEC002"])
        self.assertEqual([f["rule_id"] for f in diff["resolved"]], ["SEC001"])
        self.assertEqual([f["rule_id"] for f in diff["unchanged"]], ["COST001"])
        self.assertEqual((diff["score_before"], diff["score_after"]), (40, 55))

    def test_identical_reports_have_no_change(self):
        report = self._report([{"rule_id": "SEC001", "resource_id": "b1",
                                "severity": "critical", "title": "x"}])
        diff = diff_reports(report, report)
        self.assertEqual(diff["introduced"], [])
        self.assertEqual(diff["resolved"], [])


class GcpMapperTests(unittest.TestCase):
    """GCP mappers are pure functions over API-shaped dicts (synthetic)."""

    def test_public_bucket_via_allusers(self):
        from guardian.providers.gcp import bucket_to_resource
        r = bucket_to_resource({
            "name": "uploads", "location": "ASIA-SOUTH1",
            "versioning_enabled": True, "labels": {"env": "prod", "owner": "x"},
            "iam_bindings": [{"role": "roles/storage.objectViewer",
                              "members": ["allUsers"]}]})
        self.assertTrue(r["public_access"])
        result = scan([r])
        self.assertIn("SEC001", rule_ids(result))

    def test_private_bucket_is_clean(self):
        from guardian.providers.gcp import bucket_to_resource
        r = bucket_to_resource({
            "name": "assets", "versioning_enabled": True,
            "labels": {"env": "prod", "owner": "x"},
            "iam_bindings": [{"role": "roles/storage.objectViewer",
                              "members": ["serviceAccount:app@p.iam"]}]})
        self.assertFalse(r["public_access"])
        self.assertEqual(scan([r]).findings, [])

    def test_firewall_ssh_open_to_world(self):
        from guardian.providers.gcp import firewall_to_resource
        r = firewall_to_resource({
            "name": "allow-ssh", "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]})
        self.assertIn("SEC002", rule_ids(scan([r])))

    def test_firewall_port_range_expands_to_sensitive_ports(self):
        from guardian.providers.gcp import firewall_to_resource
        r = firewall_to_resource({
            "name": "wide", "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["0-65535"]}]})
        ports = {i["port"] for i in r["ingress_rules"]}
        self.assertTrue({22, 3306, 5432} <= ports)

    def test_egress_firewall_ignored(self):
        from guardian.providers.gcp import firewall_to_resource
        r = firewall_to_resource({
            "name": "out", "direction": "EGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]})
        self.assertEqual(r["ingress_rules"], [])

    def test_instance_disk_address_mapping(self):
        from guardian.providers.gcp import (address_to_resource,
                                            disk_to_resource,
                                            instance_to_resource)
        inst = instance_to_resource({"id": 123, "name": "vm-1",
                                     "status": "RUNNING",
                                     "zone": "zones/asia-south1-a",
                                     "labels": {"env": "prod", "owner": "x"}})
        self.assertEqual((inst["state"], inst["region"]),
                         ("running", "asia-south1-a"))
        disk = disk_to_resource({"id": 9, "name": "orphan", "users": [],
                                 "labels": {"env": "dev", "owner": "x"}})
        self.assertIn("COST003", rule_ids(scan([disk])))
        addr = address_to_resource({"id": 5, "name": "ip", "users": [],
                                    "labels": {"env": "dev", "owner": "x"}})
        self.assertIn("COST004", rule_ids(scan([addr])))


if __name__ == "__main__":
    unittest.main()
