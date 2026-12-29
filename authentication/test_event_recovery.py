import os
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils.timezone import now

from authentication.models import ButunlukTablo, Threat, User
from authentication.models.device_post_tablo import DevicePostTablo
from pmys_integration.models import RadCheck, TaskReceipt
from pmys_integration.radius import set_device_role


class EventRecoveryTests(TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PMYS_INTERNAL_TOKEN="events"))
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL="events", HTTP_X_PMYS_USER="test")
        self.device = User.objects.create(
            hostname="test",
            ip_address="192.0.2.31",
            mac_address="02:00:00:00:00:31",
            last_seen=now(),
            pmys_device_id=uuid4(),
            role=2,
        )
        self.uid = str(self.device.pmys_device_id)

    def post(self, path, data):
        return self.client.post(path, data, content_type="application/json")

    def heartbeat(self, digest):
        answer = self.post(
            "/internal/agent/heartbeat",
            {
                "device_id": self.uid,
                "inventory": {
                    "hostname": "test",
                    "ip_address": self.device.ip_address,
                    "mac_address": self.device.mac_address,
                },
                "telemetry": {"identity": {"integrity_hash": digest * 64}},
            },
        )
        self.assertEqual(answer.status_code, 200)
        return answer.json()["registration"]

    def resolve(self):
        return self.post(f"/api/resolve-threat/{Threat.objects.get().pk}/", {})

    def test_latest_measurement_after_restore_is_the_reviewed_reference(self):
        for value in ("a", "b", "a"):
            self.heartbeat(value)
        self.assertEqual(User.objects.get().role, 5)
        self.assertEqual(self.resolve().status_code, 200)
        self.assertEqual(ButunlukTablo.objects.get().integrity_hash, "a" * 64)
        self.heartbeat("a")
        self.assertEqual(User.objects.get().role, 2)
        self.assertFalse(Threat.objects.filter(is_resolved=False).exists())

    def test_first_report_respects_an_approved_reference_on_the_device(self):
        User.objects.update(integrity_hash="a" * 64)
        self.heartbeat("b")
        self.assertEqual(ButunlukTablo.objects.get().integrity_hash, "a" * 64)
        self.assertEqual(User.objects.get().role, 5)

    def test_empty_legacy_reference_is_initialized_once(self):
        ButunlukTablo.objects.create(user=self.device)
        self.heartbeat("a")
        self.assertEqual(ButunlukTablo.objects.get().integrity_hash, "a" * 64)
        self.assertFalse(Threat.objects.exists())

    def test_manual_quarantine_keeps_the_role_after_operator_review(self):
        User.objects.update(role=5)
        set_device_role(self.device.mac_address, 5)
        for value in ("a", "b", "b"):
            self.heartbeat(value)
        self.assertEqual(self.resolve().status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(
            (self.device.role, self.device.status, self.device.old_role), (5, "active", None)
        )
        self.assertEqual(RadCheck.objects.get().username, "KARAN")
        with patch("authentication.views.forum_auth_yetki.refresh_session", return_value=""):
            update = self.client.post(
                "/forum_auth_yetki/",
                {"device_id": self.device.pk, "role": 3},
                HTTP_ACCEPT="application/json",
            )
        self.assertEqual(update.status_code, 200)
        self.assertEqual(RadCheck.objects.get().username, "MISAFIR")

    def test_duplicate_mac_cannot_replace_radius_rule_when_closing_an_event(self):
        self.heartbeat("a")
        self.heartbeat("b")
        User.objects.create(
            hostname="other",
            ip_address="192.0.2.32",
            role=5,
            mac_address=self.device.mac_address.replace(":", "-"),
        )
        self.assertEqual(self.resolve().status_code, 409)
        self.assertFalse(Threat.objects.get().is_resolved)
        self.assertEqual(RadCheck.objects.get().username, "KARAN")
        self.assertEqual(ButunlukTablo.objects.get().integrity_hash, "a" * 64)

    def deliver(self, status, action="posture_query"):
        return self.post(
            "/internal/agent/result",
            {
                "device_id": self.uid,
                "task_id": "task-1",
                "action": action,
                "success": True,
                "result": {"query_type": "firewall_check", "status": status},
            },
        )

    def test_conflicting_delivery_is_not_marked_as_a_duplicate(self):
        self.assertEqual(self.deliver("active").status_code, 200)
        self.assertEqual(self.deliver("inactive").status_code, 409)
        self.assertEqual(self.deliver("active", "collect-identity").status_code, 409)
        self.assertEqual(DevicePostTablo.objects.get().result_data["status"], "active")
        DevicePostTablo.objects.all().delete()
        self.assertTrue(self.deliver("active").json()["duplicate"])
        self.assertFalse(DevicePostTablo.objects.exists())

    def test_legacy_receipt_is_still_idempotent(self):
        TaskReceipt.objects.create(task_id="task-1", device_id=self.device.pmys_device_id)
        self.assertTrue(self.deliver("active").json()["duplicate"])
        self.assertFalse(DevicePostTablo.objects.exists())

    def test_registration_never_reports_access_for_quarantine_or_revoked_certificates(self):
        for role, certificate in [(5, "valid"), (2, "revoked")]:
            with self.subTest(role=role, certificate=certificate):
                User.objects.update(role=role, certificate_revocation_status=certificate)
                self.assertIs(self.heartbeat("a")["izin"], False)

    def test_reordered_reply_with_equivalent_query_is_a_retry(self):
        self.assertEqual(self.deliver("active").status_code, 200)
        response = self.post(
            "/internal/agent/result",
            {
                "task_id": "task-1",
                "device_id": self.uid,
                "action": "posture_query",
                "query": {"query_type": "firewall_check", "query_param": None},
                "success": True,
                "status": "succeeded",
                "result": {"status": "active"},
            },
        )
        self.assertTrue(response.json()["duplicate"])
        self.assertEqual(DevicePostTablo.objects.count(), 1)
