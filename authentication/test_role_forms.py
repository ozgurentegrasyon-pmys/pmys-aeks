import os
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.db import IntegrityError
from django.test import TestCase

from authentication.models import User
from pmys_integration.models import RadCheck


class RoleFormTests(TestCase):
    def setUp(self):
        token = "test-module-session"
        environment = patch.dict(os.environ, {"PMYS_INTERNAL_TOKEN": token})
        environment.start()
        self.addCleanup(environment.stop)
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL=token, HTTP_X_PMYS_USER="test")
        self.mac = "02:00:00:00:00:AB"
        self.device = User.objects.create(
            hostname="deneme", ip_address="192.0.2.10", mac_address=self.mac, role=3
        )
        self.legacy_rule = RadCheck.objects.create(
            username="misafir",
            attribute="Calling-Station-Id",
            op="==",
            value=self.mac.replace(":", "-").lower(),
        )

    def submit_role(self, **headers):
        return self.client.post(
            "/forum_auth_yetki/",
            {"device_id": self.device.pk, "role": "5", "q": "Ankara & İzmir + %"},
            **headers,
        )

    def test_role_redirect_preserves_search_and_replaces_legacy_rule(self):
        response = self.submit_role(HTTP_ACCEPT="application/json")
        self.assertEqual(response.status_code, 200)
        target = urlsplit(response.json()["redirect"])
        self.assertEqual(target.path, "/apps/aeks/forum_auth_yetki/")
        query = parse_qs(target.query)
        self.assertEqual(query["q"], ["Ankara & İzmir + %"])
        self.assertIn("message", query)
        self.device.refresh_from_db()
        self.assertEqual(self.device.role, 5)
        rules = RadCheck.objects.filter(attribute="Calling-Station-Id")
        self.assertEqual(list(rules.values_list("username", "value")), [("KARAN", self.mac)])

    def test_failed_radius_write_rolls_back_the_role_and_the_previous_rule(self):
        with patch.object(RadCheck.objects, "create", side_effect=IntegrityError("test")):
            response = self.submit_role()
        self.assertEqual(response.status_code, 302)
        self.assertIn("error", parse_qs(urlsplit(response.url).query))
        self.device.refresh_from_db()
        self.assertEqual(self.device.role, 3)
        self.assertTrue(RadCheck.objects.filter(pk=self.legacy_rule.pk).exists())

    def test_edit_preserves_hardware_identity(self):
        self.device.device_unique_id = "test-hardware-id"
        self.device.save(update_fields=["device_unique_id"])
        response = self.client.post(
            f"/devices/edit/{self.device.pk}/",
            {
                "hostname": "deneme",
                "ip_address": "192.0.2.10",
                "role": "5",
                "mac_address": self.mac.replace(":", "-"),
            },
            HTTP_ACCEPT="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(urlsplit(response.json()["redirect"]).path, "/apps/aeks/devices/")
        self.device.refresh_from_db()
        self.assertEqual(self.device.device_unique_id, "test-hardware-id")
        self.assertEqual(self.device.role, 5)
