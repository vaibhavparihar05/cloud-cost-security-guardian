"""Tests for Cloud Cost & Security Guardian.

Run with either:
    python -m unittest discover -s tests -v     (no dependencies)
    pytest -q                                    (if pytest installed)
"""

import io
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from datetime import date, timedelta

from guardian import alerts, dashboard, history, report, terraform
from guardian.cli import main as cli_main
from guardian.models import Severity
from guardian.providers.mock import demo_inventory
from guardian.diff import diff_reports
from guardian.rules import (bucket_without_versioning, database_without_backups,
                            expiring_certificate, iam_user_risks, idle_load_balancer,
                            idle_instance, open_security_group,
                            oversized_instance, public_machine_image,
                            public_snapshot, public_storage_bucket,
                            bucket_without_access_logging,
                            bucket_with_legacy_acl_access,
                            bucket_without_public_access_guardrail,
                            database_without_deletion_protection,
                            instance_allows_imdsv1,
                            instance_with_public_ip, root_account_risks,
                            bucket_without_lifecycle_policy,
                            database_with_short_backup_retention,
                            instance_without_termination_protection,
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


class ImageAndRootRuleTests(unittest.TestCase):
    def test_public_machine_image_is_critical(self):
        f = public_machine_image({"id": "ami-1", "type": "machine_image",
                                  "public_access": True})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC015", Severity.CRITICAL))

    def test_private_encrypted_image_is_clean(self):
        result = scan([{"id": "ami-1", "type": "machine_image",
                        "public_access": False, "encrypted": True,
                        "tags": {"env": "prod", "owner": "x"}}])
        self.assertEqual(result.findings, [])

    def test_unencrypted_machine_image_fires_sec005(self):
        result = scan([{"id": "ami-1", "type": "machine_image",
                        "public_access": False, "encrypted": False,
                        "tags": {"env": "prod", "owner": "x"}}])
        self.assertEqual(rule_ids(result), ["SEC005"])

    def test_root_account_all_three_risks(self):
        findings = root_account_risks({
            "id": "root", "type": "root_account", "mfa_enabled": False,
            "access_keys_active": 1, "last_used_days_ago": 3})
        self.assertEqual([f.rule_id for f in findings],
                         ["SEC016", "SEC017", "SEC018"])
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertEqual(findings[2].severity, Severity.HIGH)

    def test_healthy_root_account_is_clean(self):
        self.assertIsNone(root_account_risks({
            "id": "root", "type": "root_account", "mfa_enabled": True,
            "access_keys_active": 0, "last_used_days_ago": 200}))
        # Unknown fields stay silent; the scan never invents root findings.
        self.assertIsNone(root_account_risks(
            {"id": "root", "type": "root_account"}))

    def test_root_recent_use_boundary_and_bool_keys(self):
        at_30 = root_account_risks({"id": "root", "type": "root_account",
                                    "last_used_days_ago": 30})
        self.assertEqual([f.rule_id for f in at_30], ["SEC018"])
        self.assertIsNone(root_account_risks(
            {"id": "root", "type": "root_account",
             "last_used_days_ago": 31}))
        bool_keys = root_account_risks({"id": "root", "type": "root_account",
                                        "access_keys_active": True})
        self.assertEqual([f.rule_id for f in bool_keys], ["SEC017"])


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


class HistoryTests(unittest.TestCase):
    def _report(self, scanned_at, score, findings, saving=10.0):
        return {"account": "acct", "scanned_at": scanned_at,
                "resources_scanned": 3, "security_score": score,
                "counts_by_severity": {"critical": 1, "high": 2},
                "estimated_monthly_saving": saving,
                "findings": [{"rule_id": "SEC001"}] * findings}

    def test_save_load_roundtrip_oldest_first(self):
        with tempfile.TemporaryDirectory() as d:
            history.save_report(
                self._report("2026-12-26T10:00:00+00:00", 40, 5), d)
            history.save_report(
                self._report("2026-12-25T10:00:00+00:00", 25, 9), d)
            rows = history.load_history(d)
            self.assertEqual([r["security_score"] for r in rows], [25, 40])
            self.assertEqual(rows[0]["findings"], 9)
            self.assertEqual(rows[0]["critical"], 1)

    def test_same_timestamp_never_overwrites(self):
        with tempfile.TemporaryDirectory() as d:
            r = self._report("2026-12-26T10:00:00+00:00", 40, 5)
            first = history.save_report(r, d)
            second = history.save_report(r, d)
            self.assertNotEqual(first, second)
            self.assertEqual(len(history.load_history(d)), 2)

    def test_malformed_and_foreign_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            history.save_report(
                self._report("2026-12-26T10:00:00+00:00", 40, 5), d)
            with open(os.path.join(d, "broken.json"), "w") as fh:
                fh.write("{not json")
            with open(os.path.join(d, "other.json"), "w") as fh:
                json.dump({"unrelated": True}, fh)
            with open(os.path.join(d, "notes.txt"), "w") as fh:
                fh.write("hello")
            self.assertEqual(len(history.load_history(d)), 1)

    def test_missing_directory_is_empty_history(self):
        self.assertEqual(history.load_history("/nonexistent-dir-xyz"), [])
        self.assertIn("No saved scans", history.history_to_text([]))

    def test_trend_movement(self):
        rows = [
            {"scanned_at": "2026-12-25", "security_score": 25,
             "findings": 9, "estimated_monthly_saving": 100.0},
            {"scanned_at": "2026-12-26", "security_score": 40,
             "findings": 5, "estimated_monthly_saving": 60.5},
        ]
        t = history.trend(rows)
        self.assertEqual((t["score_change"], t["findings_change"]), (15, -4))
        self.assertEqual(t["saving_change"], -39.5)
        self.assertEqual((t["score_best"], t["score_worst"]), (40, 25))

    def test_cli_scan_saves_full_history_despite_min_severity(self):
        with tempfile.TemporaryDirectory() as d:
            hist_dir = os.path.join(d, "hist")
            out = io.StringIO()
            import contextlib
            with contextlib.redirect_stdout(out):
                rc = cli_main(["scan", "--demo", "--min-severity",
                               "critical", "--history-dir", hist_dir])
            self.assertEqual(rc, 0)
            rows = history.load_history(hist_dir)
            self.assertEqual(len(rows), 1)
            # Full demo report (22 findings), not the critical-only view.
            self.assertEqual(rows[0]["findings"], 22)
            with contextlib.redirect_stdout(out):
                rc = cli_main(["history", hist_dir, "--format", "json"])
            self.assertEqual(rc, 0)
            self.assertIn('"scans": 1', out.getvalue())


class DashboardTrendTests(unittest.TestCase):
    def _rows(self):
        return [
            {"file": "a.json", "scanned_at": "2026-12-25T10:00:00+00:00",
             "security_score": 25, "findings": 9, "critical": 3,
             "high": 2, "estimated_monthly_saving": 100.0},
            {"file": "b.json", "scanned_at": "2026-12-26T10:00:00+00:00",
             "security_score": 40, "findings": 5, "critical": 1,
             "high": 1, "estimated_monthly_saving": 60.5},
            {"file": "c.json", "scanned_at": "2026-12-27T10:00:00+00:00",
             "security_score": 55, "findings": 3, "critical": 0,
             "high": 1, "estimated_monthly_saving": 20.0},
        ]

    def test_trend_section_charts_and_table_oldest_first(self):
        html = report.history_trend_html(self._rows())
        self.assertIn("Scan history trend", html)
        self.assertEqual(html.count("<svg"), 3)  # score/findings/saving
        self.assertIn("<polyline", html)
        self.assertIn("25 → 55", html)
        self.assertIn("9 → 3", html)
        self.assertLess(html.index("2026-12-25"), html.index("2026-12-27"))
        self.assertIn("estimates", html)
        self.assertIn("synthetic", html)

    def test_trend_empty_history_explains_how_to_save(self):
        html = report.history_trend_html([])
        self.assertIn("No saved scans", html)
        self.assertIn("--history-dir", html)
        self.assertNotIn("<svg", html)

    def test_trend_single_scan_is_a_dot_with_note(self):
        html = report.history_trend_html(self._rows()[:1])
        self.assertIn("<circle", html)
        self.assertNotIn("<polyline", html)
        self.assertIn("save another", html)

    def test_trend_malformed_rows_do_not_crash_and_escape(self):
        rows = [{"scanned_at": "<script>alert(1)</script>",
                 "security_score": "high", "findings": None,
                 "critical": True, "high": "x",
                 "estimated_monthly_saving": "lots"}]
        html = report.history_trend_html(rows)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("0/100", html)

    def _get(self, server, path):
        port = server.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}",
                                    timeout=5) as resp:
            return resp.status, resp.read().decode()

    def test_dashboard_history_api_and_page(self):
        with tempfile.TemporaryDirectory() as d:
            for scanned_at, score, findings in (
                    ("2026-12-25T10:00:00+00:00", 25, 9),
                    ("2026-12-26T10:00:00+00:00", 40, 5)):
                history.save_report(
                    {"account": "acct", "scanned_at": scanned_at,
                     "resources_scanned": 3, "security_score": score,
                     "counts_by_severity": {"critical": 1, "high": 2},
                     "estimated_monthly_saving": 10.0,
                     "findings": [{"rule_id": "SEC001"}] * findings}, d)
            with open(os.path.join(d, "broken.json"), "w") as fh:
                fh.write("{not json")
            result = scan_inventory(demo_inventory())
            server = dashboard.make_server(result, port=0, history_dir=d)
            thread = threading.Thread(target=server.serve_forever,
                                      daemon=True)
            thread.start()
            try:
                status, page = self._get(server, "/")
                self.assertEqual(status, 200)
                self.assertIn("Scan history trend", page)
                self.assertIn("25 → 40", page)
                status, body = self._get(server, "/api/history")
                data = json.loads(body)
                self.assertTrue(data["configured"])
                self.assertEqual(len(data["scans"]), 2)
                self.assertEqual(data["trend"]["score_change"], 15)
                self.assertEqual(data["trend"]["findings_change"], -4)
            finally:
                server.shutdown()
                server.server_close()

    def test_dashboard_without_history_dir(self):
        result = scan_inventory(demo_inventory())
        server = dashboard.make_server(result, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            _, page = self._get(server, "/")
            self.assertNotIn("Scan history trend", page)
            _, body = self._get(server, "/api/history")
            data = json.loads(body)
            self.assertFalse(data["configured"])
            self.assertEqual(data["scans"], [])
            self.assertEqual(data["trend"], {"scans": 0})
        finally:
            server.shutdown()
            server.server_close()

    def test_dashboard_missing_history_dir_is_empty_trend(self):
        result = scan_inventory(demo_inventory())
        server = dashboard.make_server(
            result, port=0, history_dir="/nonexistent-dir-xyz")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            _, page = self._get(server, "/")
            self.assertIn("No saved scans", page)
            _, body = self._get(server, "/api/history")
            self.assertEqual(json.loads(body)["scans"], [])
        finally:
            server.shutdown()
            server.server_close()


class TerraformTests(unittest.TestCase):
    def _plan(self, resources, child=None):
        module = {"resources": resources}
        if child:
            module["child_modules"] = [{"address": "module.x",
                                        "resources": child}]
        return {"planned_values": {"root_module": module}}

    def test_plan_public_bucket_and_open_ssh(self):
        plan = self._plan([
            {"address": "aws_s3_bucket.uploads", "type": "aws_s3_bucket",
             "name": "uploads",
             "values": {"acl": "public-read",
                        "versioning": [{"enabled": False}],
                        "tags": {"Environment": "prod", "Owner": "be"}}},
            {"address": "aws_security_group.web",
             "type": "aws_security_group", "name": "web",
             "values": {"ingress": [
                 {"from_port": 22, "to_port": 22, "protocol": "tcp",
                  "cidr_blocks": ["0.0.0.0/0"]},
                 {"from_port": 443, "to_port": 443, "protocol": "tcp",
                  "cidr_blocks": ["0.0.0.0/0"]}]}},
        ])
        result = scan_inventory(terraform.inventory_from_plan(plan))
        ids = rule_ids(result)
        self.assertIn("SEC001", ids)   # public bucket
        self.assertIn("SEC014", ids)   # versioning disabled
        self.assertIn("SEC002", ids)   # SSH open to the world
        self.assertNotIn("SEC004", ids)  # 443 open is fine
        self.assertNotIn("GOV001", ids)  # Environment/Owner tags mapped

    def test_wide_open_range_expands_to_sensitive_ports(self):
        mapped = terraform.map_resource(
            "aws_security_group", "aws_security_group.all", "all",
            {"ingress": [{"from_port": 0, "to_port": 0, "protocol": "-1",
                          "cidr_blocks": ["0.0.0.0/0"]}]})
        ports = {r["port"] for r in mapped["ingress_rules"]}
        self.assertTrue({22, 3389, 3306, 5432} <= ports)

    def test_public_bucket_policy_and_private_bucket(self):
        policy = json.dumps({"Statement": [{
            "Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]})
        public = terraform.map_resource(
            "aws_s3_bucket", "aws_s3_bucket.b", "b",
            {"acl": "private", "policy": policy})
        self.assertTrue(public["public_access"])
        private = terraform.map_resource(
            "aws_s3_bucket", "aws_s3_bucket.c", "c",
            {"acl": "private", "versioning": [{"enabled": True}],
             "server_side_encryption_configuration": [{"rule": []}],
             "tags": {"env": "prod", "owner": "be"}})
        self.assertFalse(private["public_access"])
        self.assertTrue(private["encrypted"])
        result = scan([private])
        # Private and encrypted, but the inline canned ACL means
        # ACL-based access is still enabled (SEC024, v0.11.0).
        self.assertEqual(rule_ids(result), ["SEC024"])

    def test_database_and_volume_mapping_unknowns_stay_silent(self):
        db = terraform.map_resource(
            "aws_db_instance", "aws_db_instance.main", "main",
            {"publicly_accessible": True, "storage_encrypted": False,
             "backup_retention_period": 0,
             "tags": {"env": "prod", "owner": "be"}})
        ids = rule_ids(scan([db]))
        self.assertTrue({"SEC005", "SEC006", "SEC013"} <= set(ids))
        # No attachment field at all: unknown, not a false COST003.
        vol = terraform.map_resource(
            "aws_ebs_volume", "aws_ebs_volume.v", "v",
            {"encrypted": True, "tags": {"env": "prod", "owner": "be"}})
        self.assertNotIn("COST003", rule_ids(scan([vol])))
        # Explicitly empty attachment list: genuinely unattached.
        orphan = terraform.map_resource(
            "aws_ebs_volume", "aws_ebs_volume.o", "o",
            {"encrypted": True, "attachment": [],
             "tags": {"env": "prod", "owner": "be"}})
        self.assertIn("COST003", rule_ids(scan([orphan])))

    def test_unknown_types_data_and_child_modules(self):
        plan = self._plan(
            [{"address": "aws_sqs_queue.jobs", "type": "aws_sqs_queue",
              "name": "jobs", "values": {}},
             {"address": "data.aws_ami.ubuntu", "mode": "data",
              "type": "aws_ami", "name": "ubuntu",
              "values": {"public": True}},
             "not-a-dict"],
            child=[{"address": "module.x.aws_instance.web",
                    "type": "aws_instance", "name": "web",
                    "values": {"tags": {"env": "prod", "owner": "be"}}}])
        inv = terraform.inventory_from_plan(plan)
        self.assertEqual([r["type"] for r in inv["resources"]],
                         ["compute_instance"])

    def test_resource_changes_fallback_skips_deletes(self):
        plan = {"resource_changes": [
            {"address": "aws_s3_bucket.b", "type": "aws_s3_bucket",
             "name": "b", "change": {"actions": ["create"],
                                     "after": {"acl": "public-read"}}},
            {"address": "aws_s3_bucket.old", "type": "aws_s3_bucket",
             "name": "old", "change": {"actions": ["delete"],
                                       "after": None}},
        ]}
        inv = terraform.inventory_from_plan(plan)
        self.assertEqual(len(inv["resources"]), 1)
        self.assertTrue(inv["resources"][0]["public_access"])

    def test_tfstate_mapping_with_module_and_index(self):
        state = {"resources": [
            {"module": "module.app", "type": "aws_security_group",
             "name": "web", "instances": [{"index_key": 0, "attributes": {
                 "ingress": [{"from_port": 3389, "to_port": 3389,
                              "protocol": "tcp",
                              "cidr_blocks": ["0.0.0.0/0"]}]}}]},
            {"type": "aws_sqs_queue", "name": "jobs",
             "instances": [{"attributes": {}}]},
        ]}
        inv = terraform.inventory_from_state(state)
        self.assertEqual(len(inv["resources"]), 1)
        self.assertEqual(inv["resources"][0]["id"],
                         "module.app.aws_security_group.web[0]")
        self.assertIn("SEC002", rule_ids(scan_inventory(inv)))

    def test_malformed_input_raises_clear_error(self):
        for bad in (None, [], "x", {"nope": 1}):
            with self.assertRaises(ValueError):
                terraform.inventory_from_plan(bad)
            with self.assertRaises(ValueError):
                terraform.inventory_from_state(bad)

    def test_cli_terraform_plan_scan_and_gate(self):
        plan = self._plan([
            {"address": "aws_s3_bucket.uploads", "type": "aws_s3_bucket",
             "name": "uploads", "values": {"acl": "public-read-write"}}])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "plan.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(plan, fh)
            out = io.StringIO()
            import contextlib
            with contextlib.redirect_stdout(out):
                code = cli_main(["scan", "--terraform-plan", path,
                                 "--format", "json",
                                 "--fail-on", "critical"])
            self.assertEqual(code, 1)
            report_data = json.loads(out.getvalue())
            self.assertIn("terraform plan", report_data["account"])
            self.assertIn("SEC001",
                          [f["rule_id"] for f in report_data["findings"]])
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            with self.assertRaises(SystemExit):
                cli_main(["scan", "--tfstate", bad])
            with self.assertRaises(SystemExit):
                cli_main(["scan", "--terraform-plan",
                          os.path.join(tmp, "missing.json")])



class AwsMapperTests(unittest.TestCase):
    """AWS provider hardening (v0.8.0): pure mappers + fake clients,
    no live AWS. Synthetic boto3-shaped data only."""

    def test_public_unencrypted_image_fires_sec015_sec005(self):
        from guardian.providers.aws import image_to_resource
        image = {"ImageId": "ami-1", "Name": "golden", "Public": True,
                 "BlockDeviceMappings": [
                     {"Ebs": {"Encrypted": False}},
                     {"Ebs": {"Encrypted": True}}]}
        resource = image_to_resource(image, "ap-south-1")
        self.assertEqual(resource["type"], "machine_image")
        self.assertTrue(resource["public_access"])
        self.assertFalse(resource["encrypted"])
        ids = [f.rule_id for f in scan_inventory(
            {"account": "t", "resources": [resource]}).findings]
        self.assertIn("SEC015", ids)
        self.assertIn("SEC005", ids)

    def test_private_encrypted_image_and_unknown_encryption_silent(self):
        from guardian.providers.aws import image_to_resource
        ok = image_to_resource({"ImageId": "ami-2", "Public": False,
                                "BlockDeviceMappings": [
                                    {"Ebs": {"Encrypted": True}}]})
        self.assertTrue(ok["encrypted"])
        unknown = image_to_resource({"ImageId": "ami-3", "Public": False})
        self.assertNotIn("encrypted", unknown)
        for resource in (ok, unknown):
            ids = [f.rule_id for f in scan_inventory(
                {"account": "t", "resources": [resource]}).findings]
            self.assertNotIn("SEC015", ids)
            self.assertNotIn("SEC005", ids)

    def test_root_account_from_summary_and_credential_report(self):
        from datetime import datetime, timezone
        from guardian.providers.aws import (parse_credential_report,
                                            root_account_to_resource)
        report = ("user,arn,password_last_used,"
                  "access_key_1_last_used_date,"
                  "access_key_2_last_used_date\n"
                  "<root_account>,arn,2026-12-20T00:00:00+00:00,N/A,N/A\n"
                  "alice,arn,N/A,N/A,N/A\n")
        row = parse_credential_report(report)
        self.assertIsNotNone(row)
        resource = root_account_to_resource(
            {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1},
            row, now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertFalse(resource["mfa_enabled"])
        self.assertTrue(resource["access_keys_active"])
        self.assertEqual(resource["last_used_days_ago"], 8)
        ids = [f.rule_id for f in scan_inventory(
            {"account": "t", "resources": [resource]}).findings]
        self.assertEqual(sorted(ids), ["SEC016", "SEC017", "SEC018"])

    def test_root_unknown_fields_stay_silent(self):
        from guardian.providers.aws import (parse_credential_report,
                                            root_account_to_resource)
        self.assertIsNone(parse_credential_report("user,arn\nalice,x\n"))
        self.assertIsNone(parse_credential_report(""))
        resource = root_account_to_resource({}, None)
        self.assertEqual(resource["type"], "root_account")
        self.assertEqual(scan_inventory(
            {"account": "t", "resources": [resource]}).findings, [])
        healthy = root_account_to_resource(
            {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
            {"password_last_used": "N/A",
             "access_key_1_last_used_date": "no_information"})
        self.assertNotIn("last_used_days_ago", healthy)
        self.assertEqual(scan_inventory(
            {"account": "t", "resources": [healthy]}).findings, [])

    def test_cloudwatch_cpu_average_and_idle_rule(self):
        from guardian.providers.aws import (cloudwatch_cpu_average,
                                            instance_to_resource)
        self.assertIsNone(cloudwatch_cpu_average([]))
        self.assertIsNone(cloudwatch_cpu_average([{"Sum": 3}]))
        avg = cloudwatch_cpu_average([{"Average": 2.0},
                                      {"Average": 4.0}])
        self.assertEqual(avg, 3.0)
        inst = {"InstanceId": "i-1", "InstanceType": "t3.micro",
                "State": {"Name": "running"}, "Tags": []}
        resource = instance_to_resource(inst, "ap-south-1", avg)
        self.assertEqual(resource["avg_cpu_percent_14d"], 3.0)
        self.assertNotIn("avg_memory_percent_14d", resource)
        ids = [f.rule_id for f in scan_inventory(
            {"account": "t", "resources": [resource]}).findings]
        self.assertIn("COST001", ids)
        no_data = instance_to_resource(inst, "ap-south-1", None)
        self.assertNotIn("avg_cpu_percent_14d", no_data)

    def test_security_group_range_and_ipv6_expansion(self):
        from guardian.providers.aws import security_group_to_resource
        sg = {"GroupId": "sg-1", "GroupName": "wide", "IpPermissions": [
            {"FromPort": 20, "ToPort": 4000,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
             "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}
        ports = {(r["port"], r["cidr"]) for r in
                 security_group_to_resource(sg)["ingress_rules"]}
        self.assertIn((22, "0.0.0.0/0"), ports)
        self.assertIn((3389, "::/0"), ports)
        self.assertIn((3306, "0.0.0.0/0"), ports)

    def test_collector_with_fake_clients_end_to_end(self):
        from datetime import datetime, timezone
        from guardian.providers.aws import collect_inventory

        class FakeS3:
            def list_buckets(self):
                return {"Buckets": [{"Name": "pub"}]}
            def get_bucket_policy_status(self, Bucket):
                return {"PolicyStatus": {"IsPublic": True}}
            def get_bucket_encryption(self, Bucket):
                raise Exception("ServerSideEncryptionConfiguration"
                                "NotFoundError")
            def get_bucket_versioning(self, Bucket):
                return {"Status": "Suspended"}
            def get_bucket_logging(self, Bucket):
                return {}  # no LoggingEnabled: access logging off
            def get_public_access_block(self, Bucket):
                return {"PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "IgnorePublicAcls": True,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": True}}
            def get_bucket_ownership_controls(self, Bucket):
                return {"OwnershipControls": {"Rules": [
                    {"ObjectOwnership": "ObjectWriter"}]}}
            def get_bucket_lifecycle_configuration(self, Bucket):
                return {"Rules": [{"ID": "expire", "Status": "Enabled"}]}

        class FakeEC2:
            def describe_security_groups(self):
                return {"SecurityGroups": []}
            def describe_instances(self):
                return {"Reservations": [{"Instances": [
                    {"InstanceId": "i-1", "InstanceType": "t3.micro",
                     "State": {"Name": "running"}, "Tags": [],
                     "PublicIpAddress": "203.0.113.10",
                     "MetadataOptions": {"HttpEndpoint": "enabled",
                                         "HttpTokens": "optional"}}]}]}
            def describe_instance_attribute(self, InstanceId, Attribute):
                return {"DisableApiTermination": {"Value": True}}
            def describe_volumes(self):
                return {"Volumes": []}
            def describe_addresses(self):
                return {"Addresses": []}
            def describe_snapshots(self, OwnerIds):
                assert OwnerIds == ["self"]
                return {"Snapshots": []}
            def describe_images(self, Owners):
                assert Owners == ["self"]
                return {"Images": [{"ImageId": "ami-9", "Public": True,
                                    "BlockDeviceMappings": [
                                        {"Ebs": {"Encrypted": True}}]}]}

        class FakeCloudWatch:
            def get_metric_statistics(self, **kwargs):
                assert kwargs["MetricName"] == "CPUUtilization"
                return {"Datapoints": [{"Average": 1.0},
                                       {"Average": 2.0}]}

        class FakeIAM:
            def list_users(self):
                return {"Users": [{"UserName": "alice"}]}
            def list_mfa_devices(self, UserName):
                return {"MFADevices": []}
            def list_attached_user_policies(self, UserName):
                return {"AttachedPolicies": [
                    {"PolicyName": "AdministratorAccess"}]}
            def get_login_profile(self, UserName):
                return {"LoginProfile": {}}
            def get_account_summary(self):
                return {"SummaryMap": {"AccountMFAEnabled": 0,
                                       "AccountAccessKeysPresent": 0}}
            def generate_credential_report(self):
                return {"State": "COMPLETE"}
            def get_credential_report(self):
                return {"Content": (
                    "user,password_last_used,"
                    "access_key_1_last_used_date,"
                    "access_key_2_last_used_date\n"
                    "<root_account>,2026-12-27T00:00:00+00:00,N/A,N/A\n"
                ).encode()}

        class FakeEmpty:
            def describe_db_instances(self):
                return {"DBInstances": []}
            def describe_load_balancers(self):
                return {"LoadBalancers": []}
            def list_certificates(self, CertificateStatuses):
                return {"CertificateSummaryList": []}

        inventory = collect_inventory(
            region="ap-south-1",
            clients={"s3": FakeS3(), "ec2": FakeEC2(), "iam": FakeIAM(),
                     "cloudwatch": FakeCloudWatch(),
                     "rds": FakeEmpty(), "elbv2": FakeEmpty(),
                     "acm": FakeEmpty()},
            now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertEqual(inventory["notes"], [])
        types = {r["type"] for r in inventory["resources"]}
        self.assertTrue({"storage_bucket", "compute_instance",
                         "machine_image", "iam_user",
                         "root_account"} <= types)
        ids = [f.rule_id for f in scan_inventory(inventory).findings]
        for expected in ("SEC001", "SEC005", "SEC014", "COST001",
                         "SEC015", "SEC007", "SEC008", "SEC016",
                         "SEC018", "SEC019", "SEC021", "SEC022",
                         "SEC023", "SEC024"):
            self.assertIn(expected, ids)

    def test_collector_degrades_per_service_without_crashing(self):
        from guardian.providers.aws import collect_inventory

        class Denied:
            def __getattr__(self, name):
                def call(**kwargs):
                    raise Exception("AccessDenied: not authorized")
                return call

        class FakeEC2:
            def describe_security_groups(self):
                return {"SecurityGroups": []}
            def describe_instances(self):
                return {"Reservations": []}
            def describe_volumes(self):
                return {"Volumes": [{"VolumeId": "vol-1",
                                     "Encrypted": False,
                                     "Attachments": []}]}
            def describe_addresses(self):
                return {"Addresses": []}
            def describe_images(self, Owners):
                raise Exception("AccessDenied: ec2:DescribeImages")

        inventory = collect_inventory(
            clients={"s3": Denied(), "ec2": FakeEC2(), "iam": Denied(),
                     "cloudwatch": Denied()})
        # EC2 partial data survives; denied services become notes.
        self.assertEqual([r["id"] for r in inventory["resources"]],
                         ["vol-1"])
        notes = " ".join(inventory["notes"])
        self.assertIn("s3: skipped", notes)
        self.assertIn("iam: skipped", notes)
        self.assertIn("ec2: skipped", notes)
        # No root resource is invented when IAM is denied.
        self.assertNotIn("root_account",
                         {r["type"] for r in inventory["resources"]})

    def test_collector_missing_clients_noted_not_crash(self):
        from guardian.providers.aws import collect_inventory
        inventory = collect_inventory(clients={})
        self.assertEqual(inventory["resources"], [])
        # s3, ec2, iam, rds, elbv2, acm — each noted, none crashes.
        self.assertEqual(len(inventory["notes"]), 6)


class GcpHardeningTests(unittest.TestCase):
    """v0.9.0: Cloud SQL / images / snapshots / service accounts / SSL
    certs / Monitoring CPU mappers + collector degradation. All data
    synthetic and GCP-shaped; no live GCP."""

    NOW = None  # set in setUp

    def setUp(self):
        from datetime import datetime, timezone
        self.now = datetime(2026, 12, 28, tzinfo=timezone.utc)

    def test_cloud_sql_public_and_no_backups_fires(self):
        from guardian.providers.gcp import sql_instance_to_resource
        r = sql_instance_to_resource({
            "name": "db-main", "region": "asia-south1",
            "settings": {
                "userLabels": {"env": "prod", "owner": "x"},
                "ipConfiguration": {
                    "ipv4Enabled": True,
                    "authorizedNetworks": [{"value": "0.0.0.0/0"}]},
                "backupConfiguration": {"enabled": False}}})
        self.assertTrue(r["publicly_accessible"])
        self.assertEqual(r["backup_retention_days"], 0)
        self.assertTrue({"SEC006", "SEC013"} <= set(rule_ids(scan([r]))))

    def test_cloud_sql_private_backups_enabled_is_clean(self):
        from guardian.providers.gcp import sql_instance_to_resource
        r = sql_instance_to_resource({
            "name": "db-main", "region": "asia-south1",
            "settings": {
                "userLabels": {"env": "prod", "owner": "x"},
                "ipConfiguration": {"ipv4Enabled": False},
                "backupConfiguration": {
                    "enabled": True,
                    "backupRetentionSettings": {"retainedBackups": 7}}}})
        self.assertFalse(r["publicly_accessible"])
        # Retained-backup count is not days: unknown, never guessed.
        self.assertNotIn("backup_retention_days", r)
        self.assertEqual(scan([r]).findings, [])

    def test_cloud_sql_unknown_fields_stay_silent(self):
        from guardian.providers.gcp import sql_instance_to_resource
        r = sql_instance_to_resource({"name": "db-x", "settings": {
            "userLabels": {"env": "prod", "owner": "x"}}})
        self.assertNotIn("publicly_accessible", r)
        self.assertNotIn("backup_retention_days", r)
        # Public IP with no authorized networks is not reachable.
        r2 = sql_instance_to_resource({"name": "db-y", "settings": {
            "userLabels": {"env": "prod", "owner": "x"},
            "ipConfiguration": {"ipv4Enabled": True,
                                "authorizedNetworks": []}}})
        self.assertFalse(r2["publicly_accessible"])
        self.assertEqual(scan([r, r2]).findings, [])

    def test_public_image_and_snapshot_fire(self):
        from guardian.providers.gcp import (image_to_resource,
                                            snapshot_to_resource)
        image = image_to_resource({
            "id": 1, "name": "golden", "labels": {"env": "p", "owner": "x"},
            "iam_bindings": [{"role": "roles/compute.imageUser",
                              "members": ["allUsers"]}]})
        self.assertIn("SEC015", rule_ids(scan([image])))
        snap = snapshot_to_resource({
            "id": 2, "name": "old-snap",
            "creationTimestamp": "2026-06-01T00:00:00.000-07:00",
            "labels": {"env": "p", "owner": "x"},
            "iam_bindings": [{"role": "roles/compute.storageAdmin",
                              "members": ["allAuthenticatedUsers"]}]},
            now=self.now)
        self.assertGreater(snap["age_days"], 90)
        self.assertTrue({"SEC011", "COST005"} <= set(rule_ids(scan([snap]))))

    def test_image_snapshot_unknown_iam_and_age_stay_silent(self):
        from guardian.providers.gcp import (image_to_resource,
                                            snapshot_to_resource)
        image = image_to_resource({
            "name": "golden", "labels": {"env": "p", "owner": "x"},
            "iam_bindings": None})
        snap = snapshot_to_resource({
            "name": "snap", "labels": {"env": "p", "owner": "x"},
            "iam_bindings": None}, now=self.now)
        self.assertNotIn("public_access", image)
        self.assertNotIn("public_access", snap)
        self.assertNotIn("age_days", snap)
        self.assertEqual(scan([image, snap]).findings, [])

    def test_service_account_old_key_and_owner_role_fire(self):
        from guardian.providers.gcp import service_account_to_resource
        r = service_account_to_resource(
            {"email": "app@demo.iam.gserviceaccount.com",
             "displayName": "app"},
            keys=[
                {"keyType": "USER_MANAGED", "disabled": False,
                 "validAfterTime": "2026-01-01T00:00:00Z"},
                {"keyType": "SYSTEM_MANAGED",
                 "validAfterTime": "2020-01-01T00:00:00Z"},
                {"keyType": "USER_MANAGED", "disabled": True,
                 "validAfterTime": "2020-01-01T00:00:00Z"}],
            roles=["roles/owner"], now=self.now)
        self.assertGreater(r["access_key_age_days"], 90)
        self.assertTrue({"SEC008", "SEC009"} <= set(rule_ids(scan([r]))))
        # No console/MFA concept for service accounts: SEC007 silent.
        self.assertNotIn("SEC007", rule_ids(scan([r])))

    def test_service_account_fresh_key_and_unknowns_clean(self):
        from guardian.providers.gcp import service_account_to_resource
        fresh = service_account_to_resource(
            {"email": "app@demo.iam.gserviceaccount.com"},
            keys=[{"keyType": "USER_MANAGED",
                   "validAfterTime": "2026-12-20T00:00:00Z"}],
            roles=["roles/storage.objectViewer"], now=self.now)
        unknown = service_account_to_resource(
            {"email": "other@demo.iam.gserviceaccount.com"},
            keys=None, roles=None, now=self.now)
        self.assertNotIn("access_key_age_days", unknown)
        self.assertEqual(scan([fresh, unknown]).findings, [])

    def test_ssl_certificate_expiry_fires(self):
        from guardian.providers.gcp import ssl_certificate_to_resource
        r = ssl_certificate_to_resource(
            {"id": 3, "name": "web-cert",
             "expireTime": "2027-01-10T00:00:00.000-08:00"})
        self.assertEqual(r["expires_on"], "2027-01-10")
        result = scan_inventory(
            {"account": "t", "resources": [r]},
            today=date(2026, 12, 28))
        self.assertIn("SEC010", rule_ids(result))

    def test_bucket_unknown_iam_and_disabled_firewall_silent(self):
        from guardian.providers.gcp import (bucket_to_resource,
                                            firewall_to_resource)
        bucket = bucket_to_resource({
            "name": "uploads", "labels": {"env": "p", "owner": "x"},
            "iam_bindings": None, "versioning_enabled": None})
        self.assertNotIn("public_access", bucket)
        self.assertNotIn("versioning_enabled", bucket)
        fw = firewall_to_resource({
            "name": "allow-ssh", "direction": "INGRESS", "disabled": True,
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]})
        self.assertEqual(fw["ingress_rules"], [])
        self.assertEqual(scan([bucket, fw]).findings, [])

    def test_monitoring_cpu_average_and_idle_rule(self):
        from guardian.providers.gcp import (instance_to_resource,
                                            monitoring_cpu_average)
        # Metric samples are fractions: 0.02 == 2% CPU.
        self.assertAlmostEqual(monitoring_cpu_average([0.01, 0.03]), 2.0)
        self.assertIsNone(monitoring_cpu_average([]))
        idle = instance_to_resource(
            {"id": 7, "name": "vm-idle", "status": "RUNNING",
             "labels": {"env": "p", "owner": "x"}},
            avg_cpu_percent_14d=monitoring_cpu_average([0.02, 0.02]))
        self.assertIn("COST001", rule_ids(scan([idle])))

    def _fake_clients(self):
        class FakeStorage:
            def list_buckets(self):
                return [{"name": "uploads", "location": "ASIA-SOUTH1",
                         "versioning_enabled": True,
                         "labels": {"env": "p", "owner": "x"},
                         "iam_bindings": [
                             {"role": "roles/storage.objectViewer",
                              "members": ["allUsers"]}]}]

        class FakeCompute:
            def list_instances(self):
                return [{"id": 7, "name": "vm-1", "status": "RUNNING",
                         "zone": "zones/asia-south1-a",
                         "labels": {"env": "p", "owner": "x"}}]

            def list_firewalls(self):
                return [{"name": "allow-ssh", "direction": "INGRESS",
                         "sourceRanges": ["0.0.0.0/0"],
                         "allowed": [{"IPProtocol": "tcp",
                                      "ports": ["22"]}]}]

            def list_disks(self):
                return []

            def list_addresses(self):
                return []

            def list_snapshots(self):
                return []

            def list_images(self):
                return [{"id": 1, "name": "golden",
                         "labels": {"env": "p", "owner": "x"},
                         "iam_bindings": [
                             {"role": "roles/compute.imageUser",
                              "members": ["allUsers"]}]}]

            def list_ssl_certificates(self):
                return []

        class FakeSql:
            def list_instances(self):
                return [{"name": "db-main", "region": "asia-south1",
                         "settings": {
                             "userLabels": {"env": "p", "owner": "x"},
                             "ipConfiguration": {
                                 "ipv4Enabled": True,
                                 "authorizedNetworks": [
                                     {"value": "0.0.0.0/0"}]},
                             "backupConfiguration": {"enabled": False}}}]

        class FakeIam:
            def list_service_accounts(self):
                return [{"email": "app@demo.iam.gserviceaccount.com",
                         "name": "projects/demo/serviceAccounts/app"}]

            def list_service_account_keys(self, account):
                return [{"keyType": "USER_MANAGED",
                         "validAfterTime": "2026-01-01T00:00:00Z"}]

            def project_roles_by_service_account(self):
                return {"app@demo.iam.gserviceaccount.com":
                        ["roles/editor"]}

        class FakeMonitoring:
            def cpu_utilization_samples(self, instance_id, now):
                return [0.01, 0.03]

        return {"storage": FakeStorage(), "compute": FakeCompute(),
                "sql": FakeSql(), "iam": FakeIam(),
                "monitoring": FakeMonitoring()}

    def test_collector_with_fake_clients_end_to_end(self):
        from guardian.providers.gcp import collect_inventory
        inventory = collect_inventory("demo-project",
                                      clients=self._fake_clients(),
                                      now=self.now)
        self.assertEqual(inventory["account"], "gcp:demo-project")
        self.assertEqual(inventory["notes"], [])
        ids = set(rule_ids(scan(inventory["resources"])))
        self.assertTrue(
            {"SEC001", "SEC002", "SEC006", "SEC008", "SEC009",
             "SEC013", "SEC015", "COST001"} <= ids)

    def test_collector_degrades_per_service_without_crashing(self):
        from guardian.providers.gcp import collect_inventory

        class Denied:
            def __getattr__(self, name):
                def raise_denied(*args, **kwargs):
                    raise Exception("403 PermissionDenied")
                return raise_denied

        clients = self._fake_clients()
        clients["storage"] = Denied()
        clients["sql"] = Denied()
        clients["monitoring"] = Denied()
        inventory = collect_inventory("demo-project", clients=clients,
                                      now=self.now)
        # Compute + IAM data survives; denied services become notes.
        types = {r["type"] for r in inventory["resources"]}
        self.assertIn("machine_image", types)
        self.assertIn("iam_user", types)
        self.assertNotIn("storage_bucket", types)
        self.assertNotIn("database", types)
        notes = " ".join(inventory["notes"])
        self.assertIn("storage: skipped", notes)
        self.assertIn("cloud sql: skipped", notes)
        self.assertIn("cloud monitoring CPU: skipped", notes)

    def test_collector_missing_clients_noted_not_crash(self):
        from guardian.providers.gcp import collect_inventory
        inventory = collect_inventory("demo-project", clients={})
        self.assertEqual(inventory["resources"], [])
        # One note per missing client (storage/compute/sql/iam);
        # monitoring is optional and its absence is not a failure.
        self.assertEqual(len(inventory["notes"]), 4)


class ExposureAndResilienceRuleTests(unittest.TestCase):
    """SEC019-SEC021 (v0.10.0): public IP, deletion protection, logging."""

    def test_public_ip_instance_fires_medium(self):
        f = instance_with_public_ip(
            {"id": "i-1", "type": "compute_instance",
             "has_public_ip": True})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC019", Severity.MEDIUM))
        f2 = instance_with_public_ip(
            {"id": "i-2", "type": "compute_instance",
             "public_ip_address": "203.0.113.10"})
        self.assertEqual(f2.rule_id, "SEC019")

    def test_public_ip_silent_when_private_or_unknown(self):
        for r in ({"id": "i", "type": "compute_instance",
                   "has_public_ip": False},
                  {"id": "i", "type": "compute_instance"},
                  {"id": "i", "type": "compute_instance",
                   "public_ip_address": "  "},
                  {"id": "b", "type": "storage_bucket",
                   "has_public_ip": True}):
            self.assertIsNone(instance_with_public_ip(r))

    def test_deletion_protection_off_fires_silent_otherwise(self):
        f = database_without_deletion_protection(
            {"id": "db", "type": "database",
             "deletion_protection_enabled": False})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC020", Severity.MEDIUM))
        for r in ({"id": "db", "type": "database",
                   "deletion_protection_enabled": True},
                  {"id": "db", "type": "database"}):
            self.assertIsNone(database_without_deletion_protection(r))

    def test_access_logging_off_fires_silent_otherwise(self):
        f = bucket_without_access_logging(
            {"id": "b", "type": "storage_bucket",
             "access_logging_enabled": False})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC021", Severity.LOW))
        for r in ({"id": "b", "type": "storage_bucket",
                   "access_logging_enabled": True},
                  {"id": "b", "type": "storage_bucket"}):
            self.assertIsNone(bucket_without_access_logging(r))

    def test_aws_mappers_emit_new_fields(self):
        from guardian.providers.aws import (bucket_to_resource,
                                            instance_to_resource)
        inst = instance_to_resource(
            {"InstanceId": "i-9", "State": {"Name": "running"},
             "PublicIpAddress": "203.0.113.10"}, "ap-south-1")
        self.assertTrue(inst["has_public_ip"])
        private = instance_to_resource(
            {"InstanceId": "i-10", "State": {"Name": "running"}},
            "ap-south-1")
        self.assertFalse(private["has_public_ip"])
        bucket = bucket_to_resource("b", access_logging_enabled=False)
        self.assertFalse(bucket["access_logging_enabled"])
        self.assertNotIn("access_logging_enabled",
                         bucket_to_resource("b"))

    def test_gcp_mappers_emit_new_fields(self):
        from guardian.providers.gcp import (instance_to_resource,
                                            sql_instance_to_resource)
        inst = instance_to_resource(
            {"id": 1, "name": "vm", "status": "RUNNING",
             "networkInterfaces": [{"accessConfigs": [
                 {"natIP": "203.0.113.10"}]}]})
        self.assertTrue(inst["has_public_ip"])
        private = instance_to_resource(
            {"id": 2, "name": "vm2", "status": "RUNNING",
             "networkInterfaces": [{"accessConfigs": []}]})
        self.assertFalse(private["has_public_ip"])
        unknown = instance_to_resource(
            {"id": 3, "name": "vm3", "status": "RUNNING"})
        self.assertNotIn("has_public_ip", unknown)
        db = sql_instance_to_resource(
            {"name": "db", "settings": {
                "deletionProtectionEnabled": False}})
        self.assertFalse(db["deletion_protection_enabled"])

    def test_terraform_mappers_emit_new_fields(self):
        from guardian.terraform import map_resource
        inst = map_resource("aws_instance", "aws_instance.web", "web",
                            {"associate_public_ip_address": True})
        self.assertTrue(inst["has_public_ip"])
        db = map_resource("aws_db_instance", "aws_db_instance.main",
                          "main", {"deletion_protection": False})
        self.assertFalse(db["deletion_protection_enabled"])
        bucket = map_resource("aws_s3_bucket", "aws_s3_bucket.assets",
                              "assets", {"logging": []})
        self.assertFalse(bucket["access_logging_enabled"])
        logged = map_resource(
            "aws_s3_bucket", "aws_s3_bucket.assets", "assets",
            {"logging": [{"target_bucket": "logs"}]})
        self.assertTrue(logged["access_logging_enabled"])
        unknown = map_resource("aws_s3_bucket", "aws_s3_bucket.x", "x",
                               {})
        self.assertNotIn("access_logging_enabled", unknown)

    def test_sample_inventory_fires_new_rules_demo_unchanged(self):
        import pathlib
        sample = json.loads(pathlib.Path(
            "examples/sample_inventory.json").read_text())
        ids = rule_ids(scan_inventory(sample))
        for expected in ("SEC019", "SEC020", "SEC021"):
            self.assertIn(expected, ids)
        demo = scan_inventory(demo_inventory())
        self.assertEqual(len(demo.findings), 22)
        self.assertEqual(demo.security_score, 11)


class ExposureGuardrailRuleTests(unittest.TestCase):
    """SEC022-SEC024 (v0.11.0): IMDSv1, public-access guardrail, ACLs."""

    def test_imdsv1_allowed_fires_high_silent_otherwise(self):
        f = instance_allows_imdsv1(
            {"id": "i", "type": "compute_instance",
             "imdsv2_required": False})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC022", Severity.HIGH))
        for r in ({"id": "i", "type": "compute_instance",
                   "imdsv2_required": True},
                  {"id": "i", "type": "compute_instance"},
                  {"id": "b", "type": "storage_bucket",
                   "imdsv2_required": False}):
            self.assertIsNone(instance_allows_imdsv1(r))

    def test_guardrail_off_fires_high_silent_otherwise(self):
        f = bucket_without_public_access_guardrail(
            {"id": "b", "type": "storage_bucket",
             "public_access_guardrail_enabled": False})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC023", Severity.HIGH))
        for r in ({"id": "b", "type": "storage_bucket",
                   "public_access_guardrail_enabled": True},
                  {"id": "b", "type": "storage_bucket"}):
            self.assertIsNone(bucket_without_public_access_guardrail(r))

    def test_legacy_acl_fires_medium_silent_otherwise(self):
        f = bucket_with_legacy_acl_access(
            {"id": "b", "type": "storage_bucket",
             "acl_access_disabled": False})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC024", Severity.MEDIUM))
        for r in ({"id": "b", "type": "storage_bucket",
                   "acl_access_disabled": True},
                  {"id": "b", "type": "storage_bucket"}):
            self.assertIsNone(bucket_with_legacy_acl_access(r))

    def test_aws_mappers_emit_guardrail_fields(self):
        from guardian.providers.aws import (instance_to_resource,
                                            public_access_block_enabled)
        base = {"InstanceId": "i-1", "State": {"Name": "running"}}
        optional = instance_to_resource(
            {**base, "MetadataOptions": {"HttpEndpoint": "enabled",
                                         "HttpTokens": "optional"}},
            "ap-south-1")
        self.assertFalse(optional["imdsv2_required"])
        required = instance_to_resource(
            {**base, "MetadataOptions": {"HttpEndpoint": "enabled",
                                         "HttpTokens": "required"}},
            "ap-south-1")
        self.assertTrue(required["imdsv2_required"])
        disabled = instance_to_resource(
            {**base, "MetadataOptions": {"HttpEndpoint": "disabled",
                                         "HttpTokens": "optional"}},
            "ap-south-1")
        self.assertNotIn("imdsv2_required", disabled)
        self.assertNotIn("imdsv2_required",
                         instance_to_resource(base, "ap-south-1"))
        all_on = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                  "BlockPublicPolicy": True,
                  "RestrictPublicBuckets": True}
        self.assertTrue(public_access_block_enabled(all_on))
        self.assertFalse(public_access_block_enabled(
            {**all_on, "BlockPublicPolicy": False}))
        self.assertIsNone(public_access_block_enabled({}))
        self.assertIsNone(public_access_block_enabled(None))

    def test_aws_collector_missing_guardrails_are_known_off(self):
        from guardian.providers.aws import collect_inventory

        class FakeS3:
            def list_buckets(self):
                return {"Buckets": [{"Name": "legacy"}]}
            def get_bucket_policy_status(self, Bucket):
                return {"PolicyStatus": {"IsPublic": False}}
            def get_bucket_encryption(self, Bucket):
                return {}
            def get_bucket_versioning(self, Bucket):
                return {"Status": "Enabled"}
            def get_bucket_logging(self, Bucket):
                return {"LoggingEnabled": {"TargetBucket": "logs"}}
            def get_public_access_block(self, Bucket):
                raise Exception("NoSuchPublicAccessBlockConfiguration")
            def get_bucket_ownership_controls(self, Bucket):
                raise Exception("OwnershipControlsNotFoundError")

        inventory = collect_inventory(clients={"s3": FakeS3()})
        bucket = inventory["resources"][0]
        self.assertFalse(bucket["public_access_guardrail_enabled"])
        self.assertFalse(bucket["acl_access_disabled"])
        # Known-off verdicts are findings, not degradation notes.
        self.assertFalse(any("public access block" in n
                             or "ownership" in n
                             for n in inventory["notes"]))

    def test_gcp_mapper_guardrail_fields(self):
        from guardian.providers.gcp import bucket_to_resource
        enforced = bucket_to_resource(
            {"name": "b", "public_access_prevention": "enforced",
             "uniform_bucket_level_access_enabled": True})
        self.assertTrue(enforced["public_access_guardrail_enabled"])
        self.assertTrue(enforced["acl_access_disabled"])
        inherited = bucket_to_resource(
            {"name": "b", "public_access_prevention": "inherited",
             "uniform_bucket_level_access_enabled": False})
        # Inherited may be enforced above the bucket: unknown, silent.
        self.assertNotIn("public_access_guardrail_enabled", inherited)
        self.assertFalse(inherited["acl_access_disabled"])
        unknown = bucket_to_resource({"name": "b"})
        self.assertNotIn("acl_access_disabled", unknown)

    def test_terraform_mappers_emit_guardrail_fields(self):
        from guardian.terraform import map_resource
        inst = map_resource(
            "aws_instance", "aws_instance.web", "web",
            {"metadata_options": [{"http_endpoint": "enabled",
                                   "http_tokens": "optional"}]})
        self.assertFalse(inst["imdsv2_required"])
        hardened = map_resource(
            "aws_instance", "aws_instance.web", "web",
            {"metadata_options": [{"http_tokens": "required"}]})
        self.assertTrue(hardened["imdsv2_required"])
        unknown = map_resource("aws_instance", "aws_instance.x", "x", {})
        self.assertNotIn("imdsv2_required", unknown)
        bucket = map_resource("aws_s3_bucket", "aws_s3_bucket.assets",
                              "assets", {"acl": "private"})
        self.assertFalse(bucket["acl_access_disabled"])
        no_acl = map_resource("aws_s3_bucket", "aws_s3_bucket.y", "y", {})
        self.assertNotIn("acl_access_disabled", no_acl)

    def test_sample_inventory_fires_new_rules_demo_unchanged(self):
        import pathlib
        sample = json.loads(pathlib.Path(
            "examples/sample_inventory.json").read_text())
        result = scan_inventory(sample)
        for expected in ("SEC022", "SEC023", "SEC024"):
            self.assertIn(expected, rule_ids(result))
        self.assertEqual(len(result.findings), 36)
        self.assertEqual(result.security_score, 7)
        demo = scan_inventory(demo_inventory())
        self.assertEqual(len(demo.findings), 22)
        self.assertEqual(demo.security_score, 11)


class AwsProviderCompletionTests(unittest.TestCase):
    """v0.12.0: AWS RDS / ELBv2 / EBS snapshots / ACM collection, so
    SEC005/006/010/011/013/020 and COST005/007 fire on live scans.
    Synthetic boto3-shaped data and fake clients only; no live AWS."""

    def test_database_mapper_fires_and_stays_silent(self):
        from guardian.providers.aws import database_to_resource
        risky = database_to_resource(
            {"DBInstanceIdentifier": "orders-db",
             "PubliclyAccessible": True, "StorageEncrypted": False,
             "BackupRetentionPeriod": 0, "DeletionProtection": False},
            "ap-south-1", tags={"env": "prod", "owner": "backend"})
        ids = rule_ids(scan([risky]))
        for expected in ("SEC006", "SEC005", "SEC013", "SEC020"):
            self.assertIn(expected, ids)
        healthy = database_to_resource(
            {"DBInstanceIdentifier": "safe-db",
             "PubliclyAccessible": False, "StorageEncrypted": True,
             "BackupRetentionPeriod": 7, "DeletionProtection": True},
            tags={"env": "prod", "owner": "backend"})
        self.assertEqual(scan([healthy]).findings, [])
        unknown = database_to_resource(
            {"DBInstanceIdentifier": "mystery-db"})
        for field in ("publicly_accessible", "encrypted",
                      "backup_retention_days",
                      "deletion_protection_enabled"):
            self.assertNotIn(field, unknown)

    def test_snapshot_mapper_and_public_permissions(self):
        from datetime import datetime, timezone
        from guardian.providers.aws import (
            snapshot_public_from_permissions, snapshot_to_resource)
        self.assertTrue(snapshot_public_from_permissions(
            [{"Group": "all"}]))
        self.assertFalse(snapshot_public_from_permissions(
            [{"UserId": "123456789012"}]))
        self.assertFalse(snapshot_public_from_permissions([]))
        self.assertIsNone(snapshot_public_from_permissions(None))
        snap = snapshot_to_resource(
            {"SnapshotId": "snap-1", "Encrypted": False,
             "StartTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
             "Tags": [{"Key": "env", "Value": "prod"},
                      {"Key": "owner", "Value": "backend"}]},
            "ap-south-1", public_access=True,
            now=datetime(2026, 12, 31, tzinfo=timezone.utc))
        self.assertEqual(snap["age_days"], 364)
        ids = rule_ids(scan([snap]))
        for expected in ("SEC011", "COST005", "SEC005"):
            self.assertIn(expected, ids)
        unknown = snapshot_to_resource({"SnapshotId": "snap-2"})
        self.assertNotIn("public_access", unknown)
        self.assertNotIn("age_days", unknown)
        self.assertNotIn("encrypted", unknown)

    def test_load_balancer_mapper_healthy_targets(self):
        from guardian.providers.aws import load_balancer_to_resource
        lb = {"LoadBalancerArn": "arn:aws:elasticloadbalancing:x",
              "LoadBalancerName": "web-lb"}
        tags = {"env": "prod", "owner": "backend"}
        idle = load_balancer_to_resource(lb, healthy_targets=0,
                                         tags=tags)
        self.assertIn("COST007", rule_ids(scan([idle])))
        busy = load_balancer_to_resource(lb, healthy_targets=2,
                                         tags=tags)
        self.assertEqual(scan([busy]).findings, [])
        unknown = load_balancer_to_resource(lb, tags=tags)
        self.assertNotIn("healthy_targets", unknown)
        self.assertEqual(scan([unknown]).findings, [])

    def test_certificate_mapper_expiry(self):
        from datetime import datetime, timezone
        from guardian.providers.aws import certificate_to_resource
        expired = certificate_to_resource(
            {"CertificateArn": "arn:acm:1", "DomainName": "old.example",
             "NotAfter": datetime(2020, 1, 1, tzinfo=timezone.utc)})
        self.assertEqual(expired["expires_on"], "2020-01-01")
        self.assertIn("SEC010", rule_ids(scan([expired])))
        valid = certificate_to_resource(
            {"CertificateArn": "arn:acm:2", "DomainName": "ok.example",
             "NotAfter": "2099-01-01T00:00:00+00:00"})
        self.assertEqual(valid["expires_on"], "2099-01-01")
        self.assertEqual(scan([valid]).findings, [])
        unknown = certificate_to_resource(
            {"CertificateArn": "arn:acm:3", "NotAfter": "not-a-date"})
        self.assertNotIn("expires_on", unknown)

    def test_collector_new_services_end_to_end(self):
        from datetime import datetime, timezone
        from guardian.providers.aws import collect_inventory

        class FakeEC2:
            def describe_security_groups(self):
                return {"SecurityGroups": []}
            def describe_instances(self):
                return {"Reservations": []}
            def describe_volumes(self):
                return {"Volumes": []}
            def describe_addresses(self):
                return {"Addresses": []}
            def describe_snapshots(self, OwnerIds):
                assert OwnerIds == ["self"]
                return {"Snapshots": [{
                    "SnapshotId": "snap-9", "Encrypted": True,
                    "StartTime": datetime(2026, 6, 1,
                                          tzinfo=timezone.utc),
                    "Tags": [{"Key": "env", "Value": "prod"},
                             {"Key": "owner", "Value": "backend"}]}]}
            def describe_snapshot_attribute(self, SnapshotId, Attribute):
                assert Attribute == "createVolumePermission"
                return {"CreateVolumePermissions": [{"Group": "all"}]}
            def describe_images(self, Owners):
                return {"Images": []}

        class FakeRDS:
            def describe_db_instances(self):
                return {"DBInstances": [{
                    "DBInstanceIdentifier": "orders-db",
                    "DBInstanceArn": "arn:aws:rds:db:orders-db",
                    "PubliclyAccessible": True,
                    "StorageEncrypted": True,
                    "BackupRetentionPeriod": 7,
                    "DeletionProtection": True}]}
            def list_tags_for_resource(self, ResourceName):
                return {"TagList": [{"Key": "env", "Value": "prod"},
                                    {"Key": "owner",
                                     "Value": "backend"}]}

        class FakeELBv2:
            def describe_load_balancers(self):
                return {"LoadBalancers": [{
                    "LoadBalancerArn": "arn:aws:elb:lb/web",
                    "LoadBalancerName": "web-lb"}]}
            def describe_target_groups(self, LoadBalancerArn):
                return {"TargetGroups": [
                    {"TargetGroupArn": "arn:aws:elb:tg/web"}]}
            def describe_target_health(self, TargetGroupArn):
                return {"TargetHealthDescriptions": [
                    {"TargetHealth": {"State": "unhealthy"}},
                    {"TargetHealth": {"State": "draining"}}]}
            def describe_tags(self, ResourceArns):
                return {"TagDescriptions": [{"Tags": [
                    {"Key": "env", "Value": "prod"},
                    {"Key": "owner", "Value": "backend"}]}]}

        class FakeACM:
            def list_certificates(self, CertificateStatuses):
                assert "EXPIRED" in CertificateStatuses
                return {"CertificateSummaryList": [{
                    "CertificateArn": "arn:aws:acm:cert/1",
                    "DomainName": "old.example"}]}
            def describe_certificate(self, CertificateArn):
                return {"Certificate": {
                    "CertificateArn": CertificateArn,
                    "DomainName": "old.example",
                    "NotAfter": datetime(2020, 1, 1,
                                         tzinfo=timezone.utc)}}

        inventory = collect_inventory(
            clients={"ec2": FakeEC2(), "rds": FakeRDS(),
                     "elbv2": FakeELBv2(), "acm": FakeACM()},
            now=datetime(2026, 12, 31, tzinfo=timezone.utc))
        # s3/iam have no client here and are noted; the new sections
        # themselves collected cleanly.
        self.assertEqual(
            sorted(n.split(":")[0] for n in inventory["notes"]),
            ["iam", "s3"])
        types = {r["type"] for r in inventory["resources"]}
        self.assertTrue({"snapshot", "database", "load_balancer",
                         "tls_certificate"} <= types)
        ids = rule_ids(scan_inventory(inventory))
        for expected in ("SEC011", "COST005", "SEC006", "COST007",
                         "SEC010"):
            self.assertIn(expected, ids)

    def test_collector_new_services_degrade_without_guessing(self):
        from guardian.providers.aws import collect_inventory

        class Denied:
            def __getattr__(self, name):
                def call(**kwargs):
                    raise Exception("AccessDenied: not authorized")
                return call

        class FakeELBv2:
            def describe_load_balancers(self):
                return {"LoadBalancers": [{
                    "LoadBalancerArn": "arn:aws:elb:lb/web",
                    "LoadBalancerName": "web-lb"}]}
            def describe_target_groups(self, LoadBalancerArn):
                raise Exception("AccessDenied: target groups")
            def describe_tags(self, ResourceArns):
                return {"TagDescriptions": [{"Tags": [
                    {"Key": "env", "Value": "prod"},
                    {"Key": "owner", "Value": "backend"}]}]}

        class FakeACM:
            def list_certificates(self, CertificateStatuses):
                return {"CertificateSummaryList": [{
                    "CertificateArn": "arn:aws:acm:cert/1",
                    "DomainName": "unknown.example"}]}
            def describe_certificate(self, CertificateArn):
                raise Exception("AccessDenied: describe")

        inventory = collect_inventory(
            clients={"rds": Denied(), "elbv2": FakeELBv2(),
                     "acm": FakeACM()})
        notes = " ".join(inventory["notes"])
        self.assertIn("rds: skipped", notes)
        self.assertIn("elbv2 target health", notes)
        self.assertIn("acm certificate", notes)
        # Unknown health/expiry must not become COST007/SEC010.
        ids = rule_ids(scan_inventory(inventory))
        self.assertNotIn("COST007", ids)
        self.assertNotIn("SEC010", ids)
        lb = next(r for r in inventory["resources"]
                  if r["type"] == "load_balancer")
        self.assertNotIn("healthy_targets", lb)

    def test_terraform_snapshot_encryption_maps_to_sec005(self):
        from guardian.terraform import map_resource
        snap = map_resource("aws_ebs_snapshot", "aws_ebs_snapshot.old",
                            "old", {"encrypted": False,
                                    "tags": {"env": "prod",
                                             "owner": "backend"}})
        self.assertFalse(snap["encrypted"])
        self.assertIn("SEC005", rule_ids(scan([snap])))
        unknown = map_resource("aws_ebs_snapshot",
                               "aws_ebs_snapshot.x", "x", {})
        self.assertNotIn("encrypted", unknown)



class RetentionProtectionLifecycleRuleTests(unittest.TestCase):
    """SEC025/SEC026/COST008 (v0.13.0): short backup retention,
    termination protection off, bucket without lifecycle policy."""

    def test_short_backup_retention_fires_below_seven_days(self):
        for days in (1, 3, 6):
            f = database_with_short_backup_retention(
                {"id": "db1", "type": "database",
                 "backup_retention_days": days})
            self.assertEqual((f.rule_id, f.severity),
                             ("SEC025", Severity.MEDIUM))

    def test_backup_retention_boundaries_stay_silent(self):
        # 0 is SEC013's job, 7+ is healthy, unknown/bool never fires.
        for days in (0, 7, 35, None, True):
            resource = {"id": "db1", "type": "database"}
            if days is not None:
                resource["backup_retention_days"] = days
            self.assertIsNone(
                database_with_short_backup_retention(resource))
        self.assertIsNone(database_with_short_backup_retention(
            {"id": "b1", "type": "storage_bucket",
             "backup_retention_days": 3}))

    def test_termination_protection_off_fires(self):
        f = instance_without_termination_protection(
            {"id": "i1", "type": "compute_instance",
             "termination_protection_enabled": False})
        self.assertEqual((f.rule_id, f.severity),
                         ("SEC026", Severity.MEDIUM))
        for value in (True, None):
            resource = {"id": "i1", "type": "compute_instance"}
            if value is not None:
                resource["termination_protection_enabled"] = value
            self.assertIsNone(
                instance_without_termination_protection(resource))

    def test_bucket_without_lifecycle_policy_fires_no_saving_claimed(self):
        f = bucket_without_lifecycle_policy(
            {"id": "b1", "type": "storage_bucket",
             "lifecycle_policy_enabled": False, "monthly_cost": 50.0})
        self.assertEqual((f.rule_id, f.severity),
                         ("COST008", Severity.LOW))
        self.assertEqual(f.estimated_monthly_saving, 0.0)
        for value in (True, None):
            resource = {"id": "b1", "type": "storage_bucket"}
            if value is not None:
                resource["lifecycle_policy_enabled"] = value
            self.assertIsNone(bucket_without_lifecycle_policy(resource))

    def test_aws_collector_emits_lifecycle_and_termination(self):
        from guardian.providers.aws import collect_inventory

        class NoSuchLifecycleConfiguration(Exception):
            pass

        class FakeS3:
            def list_buckets(self):
                return {"Buckets": [{"Name": "logs"}]}
            def get_bucket_policy_status(self, Bucket):
                return {"PolicyStatus": {"IsPublic": False}}
            def get_bucket_encryption(self, Bucket):
                return {}
            def get_bucket_versioning(self, Bucket):
                return {"Status": "Enabled"}
            def get_bucket_logging(self, Bucket):
                return {"LoggingEnabled": {"TargetBucket": "x"}}
            def get_public_access_block(self, Bucket):
                return {"PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True}}
            def get_bucket_ownership_controls(self, Bucket):
                return {"OwnershipControls": {"Rules": [
                    {"ObjectOwnership": "BucketOwnerEnforced"}]}}
            def get_bucket_lifecycle_configuration(self, Bucket):
                raise NoSuchLifecycleConfiguration("none")

        class FakeEC2:
            def describe_security_groups(self):
                return {"SecurityGroups": []}
            def describe_instances(self):
                return {"Reservations": [{"Instances": [{
                    "InstanceId": "i-1", "InstanceType": "t3.micro",
                    "State": {"Name": "running"},
                    "Tags": [{"Key": "env", "Value": "prod"},
                             {"Key": "owner", "Value": "backend"}]}]}]}
            def describe_instance_attribute(self, InstanceId, Attribute):
                self.assert_attribute = Attribute
                return {"DisableApiTermination": {"Value": False}}
            def describe_volumes(self):
                return {"Volumes": []}
            def describe_addresses(self):
                return {"Addresses": []}
            def describe_snapshots(self, OwnerIds):
                return {"Snapshots": []}
            def describe_images(self, Owners):
                return {"Images": []}

        inventory = collect_inventory(
            clients={"s3": FakeS3(), "ec2": FakeEC2()})
        ids = rule_ids(scan_inventory(inventory))
        self.assertIn("COST008", ids)
        self.assertIn("SEC026", ids)

    def test_gcp_mappers_emit_lifecycle_and_deletion_protection(self):
        from guardian.providers.gcp import (bucket_to_resource,
                                            instance_to_resource)
        bucket = bucket_to_resource(
            {"name": "logs", "labels": {"env": "prod", "owner": "x"},
             "lifecycle_rules": []})
        self.assertFalse(bucket["lifecycle_policy_enabled"])
        self.assertIn("COST008", rule_ids(scan([bucket])))
        unknown = bucket_to_resource({"name": "logs"})
        self.assertNotIn("lifecycle_policy_enabled", unknown)
        inst = instance_to_resource(
            {"id": "1", "name": "vm", "status": "RUNNING",
             "deletionProtection": False,
             "labels": {"env": "prod", "owner": "x"}})
        self.assertIn("SEC026", rule_ids(scan([inst])))
        unknown_inst = instance_to_resource(
            {"id": "2", "name": "vm2", "status": "RUNNING"})
        self.assertNotIn("termination_protection_enabled", unknown_inst)

    def test_terraform_termination_and_lifecycle_mapping(self):
        from guardian.terraform import map_resource
        inst = map_resource("aws_instance", "aws_instance.web", "web",
                            {"disable_api_termination": False,
                             "tags": {"env": "prod", "owner": "x"}})
        self.assertIn("SEC026", rule_ids(scan([inst])))
        bucket = map_resource(
            "aws_s3_bucket", "aws_s3_bucket.logs", "logs",
            {"lifecycle_rule": [{"id": "expire", "enabled": True}],
             "tags": {"env": "prod", "owner": "x"}})
        self.assertTrue(bucket["lifecycle_policy_enabled"])
        # Absent inline rules stay unknown (companion resource may
        # carry the policy), never a guessed COST008.
        bare = map_resource("aws_s3_bucket", "aws_s3_bucket.b", "b", {})
        self.assertNotIn("lifecycle_policy_enabled", bare)

    def test_sample_inventory_fires_new_checks(self):
        with open("examples/sample_inventory.json",
                  encoding="utf-8") as fh:
            inventory = json.load(fh)
        ids = rule_ids(scan_inventory(inventory))
        for expected in ("SEC025", "SEC026", "COST008"):
            self.assertIn(expected, ids)


if __name__ == "__main__":
    unittest.main()
