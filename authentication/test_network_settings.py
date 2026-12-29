import os
from unittest.mock import patch

from django.db import connections
from django.test import Client, TestCase, TransactionTestCase, skipUnlessDBFeature

from authentication.models.admin_info import AdminUserInfo
from authentication.models.LogEntry_tablo import LogYonetimi


class RadiusSettingsTests(TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(os.environ, {"PMYS_INTERNAL_TOKEN": "module-test", "PMYS_MODULE_ID": "aeks"})
        )
        self.url = "/internal/radius-settings"
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": "module-test",
            "HTTP_X_PMYS_ACTOR": "%C3%87a%C4%9Fr%C4%B1",
        }
        self.web_headers = {
            "HTTP_X_PMYS_INTERNAL": "module-test",
            "HTTP_X_PMYS_USER": "operator",
            "HTTP_X_PMYS_ADMINISTRATOR": "1",
        }
        self.secret = "test-secret-must-stay-private"
        self.admin = AdminUserInfo.objects.create(
            pk=1, ap_ip="192.0.2.1", shared_secret_key=self.secret
        )

    def change(self, revision=0, **fields):
        return self.client.patch(
            self.url,
            {"revision": revision, **fields},
            content_type="application/json",
            **self.headers,
        )

    def test_read_and_gateway_boundaries(self):
        for path, headers in [
            (self.url, self.headers),
            ("/api/admin/profile/", self.web_headers),
            ("/api/admin/settings/network/", self.web_headers),
        ]:
            response = self.client.get(path, **headers)
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json()["has_shared_secret"])
            self.assertNotIn("shared_secret_key", response.json())
            self.assertNotContains(response, self.secret)
            self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(
            self.client.patch(
                self.url,
                {"revision": 0},
                content_type="application/json",
                HTTP_X_PMYS_INTERNAL="module-test",
            ).status_code,
            403,
        )

    def test_patch_keeps_secret_and_rejects_conflicting_web_update(self):
        response = self.change(switch_ip="192.0.2.2", coa_port="3799")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()["revision"], 1)
        self.assertEqual(response.json()["ap_ip"], "192.0.2.1")
        stale = self.client.post(
            "/api/admin/settings/network/",
            {"revision": 0, "ap_ip": "192.0.2.9"},
            content_type="application/json",
            **self.web_headers,
        )
        self.assertEqual(stale.status_code, 409)
        response = self.client.post(
            "/api/admin/settings/network/",
            {"revision": 1, "shared_secret_key": "", "firewall_ip": "192.0.2.3"},
            content_type="application/json",
            **self.web_headers,
        )
        self.assertEqual(response.status_code, 200)
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.network_revision, 2)
        self.assertEqual(self.admin.shared_secret_key, self.secret)
        self.assertEqual(self.admin.ap_ip, "192.0.2.1")
        self.assertEqual(self.admin.coa_port, 3799)
        log = list(LogYonetimi.objects.values_list("message", flat=True))
        self.assertTrue(any("Çağrı" in row for row in log))
        self.assertTrue(all(self.secret not in row for row in log))

    def test_update_rotation_noop_and_explicit_clear(self):
        response = self.change(shared_secret_key="replacement-test", coa_port=1)
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "replacement-test")
        self.assertEqual(
            self.change(revision=1, shared_secret_key=None, coa_port=1).json()["revision"], 1
        )
        self.assertEqual(self.change(revision=1, ap_ip="", coa_port=None).json()["revision"], 2)
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.shared_secret_key, "replacement-test")
        self.assertIsNone(self.admin.ap_ip)
        self.assertIsNone(self.admin.coa_port)

    def test_invalid_patch_does_not_partially_apply_or_echo_input(self):
        for fields in [
            {"ap_ip": "invalid"},
            {"switch_ip": "::1"},
            {"firewall_ip": "224.0.0.1"},
            {"ap_ip": "0.0.0.0"},
            {"coa_port": True},
            {"coa_port": 65536},
            {"coa_port": -1},
            {"coa_port": 2.3},
            {"shared_secret_key": self.secret + "\n"},
            {"shared_secret_key": "x" * 256},
            {"username": "unexpected"},
        ]:
            response = self.change(**fields)
            self.assertEqual(response.status_code, 422)
            self.assertNotContains(response, self.secret, status_code=422)
        self.assertEqual(self.change(revision=False, ap_ip="192.0.2.9").status_code, 422)
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.network_revision, 0)
        self.assertEqual(self.admin.ap_ip, "192.0.2.1")
        self.assertEqual(LogYonetimi.objects.count(), 0)

    def test_empty_settings_noop_or_conflict_does_not_create_database_record(self):
        self.admin.delete()
        for request, expected in [
            (lambda: self.client.get(self.url, **self.headers), 200),
            (lambda: self.change(shared_secret_key=""), 200),
            (lambda: self.change(revision=1, switch_ip="192.0.2.2"), 409),
        ]:
            self.assertEqual(request().status_code, expected)
            self.assertFalse(AdminUserInfo.objects.exists())


class ConcurrentRadiusSettingsTests(TransactionTestCase):
    @skipUnlessDBFeature("has_select_for_update")
    def test_single_success_when_two_writers_start_at_same_revision(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor

        barrier = threading.Barrier(2, timeout=8)

        def submit(port):
            try:
                barrier.wait()
                response = Client().patch(
                    "/internal/radius-settings",
                    {"revision": 0, "coa_port": port},
                    content_type="application/json",
                    HTTP_X_PMYS_INTERNAL="suite-only",
                    HTTP_X_PMYS_ACTOR="fixture",
                )
                return response.status_code
            finally:
                connections.close_all()

        with patch.dict(
            os.environ, {"PMYS_INTERNAL_TOKEN": "suite-only", "PMYS_MODULE_ID": "aeks"}
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(submit, (3799, 3800)))
        self.assertCountEqual(outcomes, [200, 409])
        saved = AdminUserInfo.objects.get(pk=1)
        self.assertEqual(saved.network_revision, 1)
        self.assertIn(saved.coa_port, (3799, 3800))
        self.assertEqual(LogYonetimi.objects.count(), 1)
