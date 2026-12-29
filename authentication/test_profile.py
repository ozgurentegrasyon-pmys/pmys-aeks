import os
from unittest.mock import patch
from django.test import TestCase
from authentication.models.admin_info import AdminUserInfo
from authentication.models.LogEntry_tablo import LogYonetimi


class ProfileTests(TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"PMYS_INTERNAL_TOKEN": "local-check"}))
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": "local-check",
            "HTTP_X_PMYS_USER": "tester",
            "HTTP_X_PMYS_SESSION": "a" * 64,
            "HTTP_X_PMYS_ADMINISTRATOR": "1",
        }
        self.name = "/api/admin/profile/update-username/"
        self.set_url = "/api/admin/profile/set-password/"
        self.remove_url = "/api/admin/profile/remove-password/"
        self.status = "/lock/status/"
        self.secret = " deneme-sınama "
        self.other = {**self.headers, "HTTP_X_PMYS_SESSION": "b" * 64}

    def post(self, url, data, headers=None):
        return self.client.post(
            url, data, content_type="application/json", **(headers or self.headers)
        )

    def get(self, url, headers=None):
        return self.client.get(url, **(headers or self.headers))

    def create_password(self):
        self.assertEqual(self.post(self.set_url, {"new_password": self.secret}).status_code, 200)

    def test_settings_read_has_no_side_effects(self):
        response = self.get("/api/admin/profile/")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["has_password"])
        self.assertFalse(AdminUserInfo.objects.exists())

    def test_rename_and_change_require_current_password(self):
        self.create_password()
        for content in (
            {"new_username": "Yeni"},
            {"new_username": "Yeni", "current_password": "yanlış"},
        ):
            self.assertIn(self.post(self.name, content).status_code, (400, 401))
        self.assertEqual(
            self.post(
                self.name, {"new_username": " Yeni ", "current_password": self.secret}
            ).status_code,
            200,
        )
        self.assertEqual(AdminUserInfo.objects.get().username, "Yeni")
        self.assertEqual(self.post(self.set_url, {"new_password": "farklı"}).status_code, 400)
        self.assertEqual(
            self.post(self.remove_url, {"current_password": "yanlış"}).status_code, 401
        )
        self.assertEqual(
            self.post(
                self.set_url, {"new_password": "güncel", "current_password": self.secret}
            ).status_code,
            200,
        )
        self.assertEqual(
            self.post(self.remove_url, {"current_password": "güncel"}).status_code, 200
        )
        self.assertFalse(AdminUserInfo.objects.get().has_password())
        self.assertFalse(LogYonetimi.objects.filter(message__contains=self.secret).exists())

    def test_bad_data_is_rejected_without_side_effects(self):
        for name in (" ", "x" * 101, "a\nb", 1, {}, []):
            self.assertEqual(self.post(self.name, {"new_username": name}).status_code, 400)
        for secret in ("  ", True, 3, ["x"], "z" * 1025):
            self.assertEqual(self.post(self.set_url, {"new_password": secret}).status_code, 400)
        for url in (self.name, self.set_url, self.remove_url, "/lock/start/", "/lock/unlock/"):
            self.assertEqual(self.post(url, [1, 2]).status_code, 400)
        self.assertFalse(AdminUserInfo.objects.exists())

    def test_only_administrator_can_change_settings(self):
        reader = {**self.headers, "HTTP_X_PMYS_ADMINISTRATOR": "0"}
        for url in (self.name, self.set_url, self.remove_url, "/api/admin/settings/network/"):
            response = self.post(url, {"new_username": "deneme", "new_password": "deneme"}, reader)
            self.assertEqual(response.status_code, 403)
        self.assertFalse(AdminUserInfo.objects.exists())

    def test_lock_survives_page_change_and_applies_to_one_gateway_session(self):
        self.assertEqual(self.post("/lock/start/", {"password": self.secret}).status_code, 400)
        self.create_password()
        self.assertEqual(self.post("/lock/start/", {"password": "yanlış"}).status_code, 401)
        self.assertEqual(self.post("/lock/start/", {"password": self.secret}).status_code, 200)
        self.client.cookies.clear()
        self.assertTrue(self.get(self.status).json()["is_locked"])
        self.assertFalse(self.get(self.status, self.other).json()["is_locked"])
        self.assertEqual(self.get("/devices/").headers["Location"], "/apps/aeks/lock/")
        for url in ("/internal/summary", "/api/admin/profile/"):
            self.assertEqual(self.get(url).status_code, 423)
        self.assertEqual(self.post(self.name, {"new_username": "değişti"}).status_code, 423)
        self.assertEqual(
            self.get("/internal/summary", {"HTTP_X_PMYS_INTERNAL": "local-check"}).status_code, 200
        )
        self.assertEqual(self.get("/devices/", self.other).status_code, 200)
        self.assertEqual(self.post("/lock/unlock/", {"password": "yanlış"}).status_code, 401)
        self.assertTrue(self.get(self.status).json()["is_locked"])
        self.assertEqual(self.post("/lock/unlock/", {"password": self.secret}).status_code, 200)
        self.assertFalse(self.get(self.status).json()["is_locked"])
        self.assertEqual(self.get("/devices/").status_code, 200)

    def test_removing_the_last_password_does_not_strand_a_locked_session(self):
        self.create_password()
        self.assertEqual(self.post("/lock/start/", {"password": self.secret}).status_code, 200)
        self.assertEqual(
            self.post(self.remove_url, {"current_password": self.secret}, self.other).status_code,
            200,
        )
        self.assertFalse(self.get(self.status).json()["is_locked"])

    def test_blank_radius_secret_does_not_replace_the_key(self):
        a = AdminUserInfo.objects.create(pk=1, shared_secret_key=self.secret)
        self.assertEqual(
            self.post(
                "/api/admin/settings/network/", {"revision": 0, "shared_secret_key": "   "}
            ).status_code,
            422,
        )
        a.refresh_from_db()
        self.assertEqual(a.shared_secret_key, self.secret)
