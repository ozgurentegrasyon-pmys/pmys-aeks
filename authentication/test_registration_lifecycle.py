import os
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils import timezone
from pmys_integration.models import RadCheck, TaskReceipt

from authentication.models import Pending, User
from authentication.models.device_post_tablo import DevicePostTablo


class RegistrationLifecycleTests(TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(os.environ, PMYS_INTERNAL_TOKEN="review", PMYS_MODULE_ID="aeks")
        )
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL="review", HTTP_X_PMYS_USER="operator")
        self.publish = self.enterContext(
            patch(
                "authentication.views.admin_actions_api._handle_freeradius_addition",
                return_value=None,
            )
        )
        self.inventory = {
            "hostname": "Pardus",
            "ip_address": "192.0.2.9",
            "mac_address": "02:00:00:00:00:09",
        }
        self.agent = uuid4()

    def submit(self, path, **data):
        return self.client.post(path, data, content_type="application/json")

    def heartbeat(self):
        response = self.submit(
            "/internal/agent/heartbeat",
            device_id=str(self.agent),
            inventory=self.inventory,
            telemetry={"identity": {"device_unique_id": "pc-9"}},
        )
        self.assertEqual(response.status_code, 200)
        return response.json()["registration"]

    def test_delayed_approval_preserves_last_contact_and_query_targets(self):
        self.heartbeat()
        pending = Pending.objects.get()
        contact = timezone.now() - User.ONLINE_WINDOW - timedelta(minutes=2)
        Pending.objects.update(system_time=contact)
        self.assertEqual(self.submit(f"/api/approve-device/{pending.pk}/").status_code, 200)
        device = User.objects.get()
        self.assertEqual(device.last_seen, contact)
        self.assertFalse(device.is_online)
        self.assertEqual(self.client.get("/internal/summary").json()["connected"], 0)
        self.assertNotContains(
            self.client.get("/device-posturing/"),
            'class="pm-button btn btn-primary btn-sm open-modal-btn"',
        )
        with patch("authentication.views.device_posturing.submit_task") as send:
            answer = self.submit(
                "/api/send-query-to-agent/", device_id=device.pk, query_type="firewall_check"
            )
            self.assertEqual(answer.status_code, 409)
            send.assert_not_called()
        self.heartbeat()
        self.assertEqual(self.client.get("/internal/summary").json()["connected"], 1)
        self.assertIn(device, self.client.get("/device-posturing/").context["online_devices"])

    def test_approval_neither_advances_nor_rewinds_a_more_recent_contact(self):
        contact = timezone.now() - timedelta(minutes=5)
        User.objects.create(**self.inventory, pmys_device_id=self.agent, last_seen=contact, role=2)
        pending = Pending.objects.create(**self.inventory, pmys_device_id=self.agent)
        Pending.objects.update(system_time=contact - timedelta(hours=1))
        self.assertEqual(self.submit(f"/api/approve-device/{pending.pk}/").status_code, 200)
        self.assertEqual(User.objects.get().last_seen, contact)

    def test_first_contact_does_not_publish_an_unapproved_query_target(self):
        device = User.objects.create(**self.inventory, role=2)
        self.assertFalse(self.heartbeat()["izin"])
        device.refresh_from_db()
        self.assertIsNone(device.pmys_device_id)
        self.assertIsNone(device.last_seen)
        self.assertEqual(Pending.objects.get().pmys_device_id, self.agent)
        self.assertEqual(self.client.get("/internal/summary").json()["connected"], 0)

    def test_rejected_first_contact_still_requires_approval_if_agent_retries(self):
        device = User.objects.create(**self.inventory, role=2)
        self.heartbeat()
        pending = Pending.objects.get()
        self.assertEqual(self.submit(f"/api/reject-device/{pending.pk}/").status_code, 200)
        self.assertFalse(self.heartbeat()["izin"])
        renewed = Pending.objects.get()
        self.assertNotEqual(renewed.pk, pending.pk)
        self.assertEqual(self.submit(f"/api/approve-device/{renewed.pk}/").status_code, 200)
        device.refresh_from_db()
        self.assertEqual((device.pmys_device_id, device.role), (self.agent, 2))
        self.assertTrue(self.heartbeat()["izin"])

    def test_two_open_requests_for_equivalent_addresses_need_review(self):
        original = Pending.objects.create(**self.inventory, pmys_device_id=self.agent)
        other = Pending.objects.create(
            mac_address="0200.0000.0009", hostname="Yedek", pmys_device_id=uuid4()
        )
        response = self.submit(f"/api/approve-device/{original.pk}/")
        self.assertEqual(response.status_code, 409)
        self.publish.assert_not_called()
        self.assertFalse(User.objects.exists())
        self.assertFalse(RadCheck.objects.exists())
        self.assertEqual(Pending.objects.count(), 2)
        self.assertEqual(self.submit(f"/api/reject-device/{other.pk}/").status_code, 200)
        self.assertEqual(self.submit(f"/api/approve-device/{original.pk}/").status_code, 200)
        self.assertEqual(User.objects.get().pmys_device_id, self.agent)

    def test_manual_quarantine_and_revocation_match_in_all_views(self):
        User.objects.create(**self.inventory, pmys_device_id=self.agent, last_seen=timezone.now())
        for role, cert, label in (
            (5, "valid", "Karantina"),
            (2, "revoked", "Sertifika İptal Edildi"),
            (2, "unknown", "Sertifika doğrulanamadı"),
            (2, "valid", "Aktif"),
        ):
            User.objects.update(role=role, certificate_revocation_status=cert)
            for path in (
                "/devices/",
                "/devices/online/",
                "/devices/all/",
                "/forum_auth_yetki/",
                "/device-posturing/",
            ):
                with self.subTest(path=path, role=role, cert=cert):
                    response = self.client.get(path)
                    self.assertContains(response, label)
                    if label != "Aktif":
                        self.assertNotRegex(response.content.decode(), r">\s*Aktif\s*<")

    def report(self, **changes):
        payload = {
            "action": "posture_query",
            "device_id": str(self.agent),
            "task_id": "query-1",
            "status": "succeeded",
            "success": True,
        }
        return self.submit("/internal/agent/result", **{**payload, **changes})

    def test_unrelated_package_parameter_cannot_be_attached_to_another_query(self):
        User.objects.create(**self.inventory, pmys_device_id=self.agent)
        for key in ("result", "query"):
            data = {"query": {"query_type": "firewall_check"}, "result": {"status": "active"}}
            data[key]["query_param"] = "tree"
            self.assertEqual(self.report(**data).status_code, 400)
            self.assertFalse(TaskReceipt.objects.exists())
        answer = self.report(result={"query_type": "firewall_check", "status": "active"})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(DevicePostTablo.objects.count(), 1)

    def test_old_failed_query_preserves_device_supplied_query_context(self):
        User.objects.create(**self.inventory, pmys_device_id=self.agent)
        query = {"query_type": "package_search", "query_param": "tree"}
        reply = self.report(
            result=query, error="İstek iptal edildi.", success=False, status="cancelled"
        )
        self.assertEqual(reply.status_code, 200)
        row = DevicePostTablo.objects.get()
        self.assertEqual((row.query_type, row.query_param), ("package_search", "tree"))
        retry = self.report(
            query=query, result={}, error="İstek iptal edildi.", success=False, status="cancelled"
        )
        self.assertTrue(retry.json()["duplicate"])
        self.assertEqual(DevicePostTablo.objects.count(), 1)

    def test_waiting_device_updates_last_contact_but_only_logs_real_changes(self):
        from authentication.models import LogYonetimi

        self.heartbeat()
        pending = Pending.objects.get()
        old = pending.system_time - timedelta(hours=1)
        Pending.objects.update(system_time=old)
        self.heartbeat()
        pending.refresh_from_db()
        self.assertGreater(pending.system_time, old)
        updates = LogYonetimi.objects.filter(action_type="Bekleyen Cihaz Güncellemesi")
        self.assertFalse(updates.exists())
        self.inventory["ip_address"] = "192.0.2.12"
        self.heartbeat()
        self.heartbeat()
        self.assertEqual(updates.count(), 1)

    def test_old_unconfirmed_mapping_is_not_retained_after_rejection(self):
        waiting = Pending.objects.create(
            **self.inventory,
            pmys_device_id=self.agent,
            is_device_known_in_db=True,
            device_unique_id="pc-9",
        )
        device = User.objects.create(
            **self.inventory,
            pmys_device_id=self.agent,
            last_seen=timezone.now(),
            role=2,
        )
        self.assertEqual(self.submit(f"/api/reject-device/{waiting.pk}/").status_code, 200)
        device.refresh_from_db()
        self.assertIsNone(device.pmys_device_id)
        self.assertIsNone(device.last_seen)
        self.assertEqual(device.role, 2)
        self.assertFalse(self.heartbeat()["izin"])

    def test_rejecting_a_new_certificate_keeps_the_configured_agent_and_contact(self):
        waiting = Pending.objects.create(
            **self.inventory,
            pmys_device_id=self.agent,
            is_device_known_in_db=True,
            certificate_thumbprint="c" * 64,
        )
        contact = timezone.now()
        device = User.objects.create(
            **self.inventory,
            pmys_device_id=self.agent,
            last_seen=contact,
            certificate_thumbprint="b" * 64,
            role=5,
        )
        self.assertEqual(self.submit(f"/api/reject-device/{waiting.pk}/").status_code, 200)
        device.refresh_from_db()
        self.assertEqual(device.pmys_device_id, self.agent)
        self.assertEqual(device.last_seen, contact)
        self.assertEqual(device.role, 5)

    def test_old_rejected_request_does_not_link_a_new_agent_to_a_manual_entry(self):
        Pending.objects.create(**self.inventory, pmys_device_id=self.agent, status="rejected")
        device = User.objects.create(**self.inventory, role=3)
        self.assertFalse(self.heartbeat()["izin"])
        device.refresh_from_db()
        self.assertIsNone(device.pmys_device_id)
        self.assertIsNone(device.last_seen)
