import os
import re
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils.timezone import now
from pmys_integration.models import RadCheck, RadGroupReply

from authentication.models import Pending, User


class DeviceUpdateTests(TestCase):
    def setUp(self):
        env = patch.dict(
            os.environ, {"PMYS_INTERNAL_TOKEN": "update-tests", "PMYS_MODULE_ID": "aeks"}
        )
        env.start()
        self.addCleanup(env.stop)
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL="update-tests", HTTP_X_PMYS_USER="operator"
        )
        self.values = {
            "hostname": "Dizüstü",
            "ip_address": "192.0.2.15",
            "mac_address": "02:00:00:fa:cd:ef",
            "role": 2,
        }
        self.device = User.objects.create(**self.values)
        self.edit = f"/devices/edit/{self.device.pk}/"

    def submit(self, url, **data):
        return self.client.post(url, data, HTTP_ACCEPT="application/json")

    def revision(self, path, pattern=r'name="expected_revision" value="([^"]+)"'):
        response = self.client.get(path)
        match = re.search(pattern, response.content.decode())
        self.assertIsNotNone(match, path)
        return match[1]

    def pending(self, **data):
        return Pending.objects.create(
            mac_address=self.device.mac_address,
            hostname="Bilgisayar",
            device_unique_id="station-1",
            **data,
        )

    @patch("authentication.views.admin_actions_api._handle_freeradius_addition", return_value=None)
    def test_existing_hyphenated_mac_keeps_one_device_and_its_role(self, publish):
        User.objects.filter(pk=self.device.pk).update(
            mac_address=self.device.mac_address.replace(":", "-").upper()
        )
        pending = self.pending()
        response = self.submit(f"/api/approve-device/{pending.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.count(), 1)
        self.assertEqual(response.json()["user_id"], self.device.pk)
        self.assertEqual(User.objects.get().role, 2)
        self.assertEqual(RadCheck.objects.get().username, "PERSONEL")

    @patch("authentication.views.admin_actions_api._handle_freeradius_addition", return_value=None)
    def test_multiple_matching_devices_require_review(self, publish):
        User.objects.create(
            **{**self.values, "mac_address": self.device.mac_address.replace(":", "-")}
        )
        pending = self.pending()
        self.assertEqual(self.submit(f"/api/approve-device/{pending.pk}/").status_code, 409)
        publish.assert_not_called()
        self.assertTrue(Pending.objects.filter(pk=pending.pk).exists())

    @patch("authentication.views.admin_actions_api._handle_freeradius_addition", return_value=None)
    def test_a_different_registered_agent_cannot_be_overwritten_by_approval(self, publish):
        old_id = uuid4()
        User.objects.filter(pk=self.device.pk).update(pmys_device_id=old_id)
        pending = self.pending(pmys_device_id=uuid4())
        self.assertEqual(self.submit(f"/api/approve-device/{pending.pk}/").status_code, 409)
        self.assertEqual(User.objects.get().pmys_device_id, old_id)
        publish.assert_not_called()

    @patch("authentication.views.admin_actions_api._handle_freeradius_addition", return_value=None)
    def test_changed_pending_registration_is_not_decided_from_a_stale_view(self, publish):
        pending = self.pending()
        version = self.revision("/pending/", r'data-revision="([^"]+)"')
        Pending.objects.filter(pk=pending.pk).update(certificate_thumbprint="1" * 64)
        for action in ("approve", "reject"):
            reply = self.submit(f"/api/{action}-device/{pending.pk}/", expected_revision=version)
            self.assertEqual(reply.status_code, 409)
        self.assertTrue(Pending.objects.filter(pk=pending.pk).exists())
        publish.assert_not_called()

    def test_decision_rejects_unreadable_content_without_consuming_request(self):
        pending = self.pending()
        for data in (["deneme"], {"notes": ["örnek"]}, {"notes": False}):
            response = self.client.post(
                f"/api/reject-device/{pending.pk}/", data, content_type="application/json"
            )
            self.assertEqual(response.status_code, 400)
            self.assertTrue(Pending.objects.filter(pk=pending.pk).exists())

    def test_new_heartbeat_without_material_changes_does_not_interrupt_review(self):
        pending = self.pending()
        revision = self.revision("/pending/", r'data-revision="([^"]+)"')
        Pending.objects.filter(pk=pending.pk).update(system_time=now())
        response = self.submit(f"/api/reject-device/{pending.pk}/", expected_revision=revision)
        self.assertEqual(response.status_code, 200)

    def test_a_seen_preconfigured_device_waits_for_the_same_pending_decision(self):
        payload = {
            "device_id": str(uuid4()),
            "inventory": self.values,
            "telemetry": {"identity": {"device_unique_id": "station-1"}},
        }
        for _ in range(2):
            reply = self.client.post(
                "/internal/agent/heartbeat", payload, content_type="application/json"
            )
            self.assertEqual(reply.status_code, 200)
            registration = reply.json()["registration"]
            self.assertEqual(registration["status"], "awaiting_admin_approval")
            self.assertFalse(registration["izin"])
        self.assertEqual(Pending.objects.count(), 1)

    @patch("authentication.views.forum_auth_yetki.refresh_session")
    def test_stale_edit_delete_and_role_actions_cannot_override_new_address(self, refresh):
        version = self.revision(self.edit)
        User.objects.filter(pk=self.device.pk).update(ip_address="192.0.2.44")
        self.assertEqual(
            self.submit(self.edit, expected_revision=version, **self.values).status_code, 409
        )
        self.assertEqual(
            self.submit(
                "/forum_auth_yetki/",
                expected_revision=version,
                role=3,
                device_id=self.device.pk,
            ).status_code,
            409,
        )
        self.assertEqual(
            self.submit(
                f"/devices/delete/{self.device.pk}/",
                expected_revision=version,
            ).status_code,
            409,
        )
        self.device.refresh_from_db()
        self.assertEqual(self.device.ip_address, "192.0.2.44")
        self.assertEqual(self.device.role, 2)
        refresh.assert_not_called()

    def test_last_seen_change_does_not_interrupt_edit(self):
        version = self.revision(self.edit)
        User.objects.filter(pk=self.device.pk).update(last_seen=now())
        result = self.submit(
            self.edit, expected_revision=version, **{**self.values, "hostname": "Ofis"}
        )
        self.assertEqual(result.status_code, 200)
        self.assertEqual(User.objects.get().hostname, "Ofis")

    def test_all_role_views_use_current_radius_vlan(self):
        RadGroupReply.objects.update_or_create(
            groupname="PERSONEL", attribute="Tunnel-Private-Group-Id", defaults={"value": "207"}
        )
        for path in (self.edit, "/devices/", "/forum_auth_yetki/"):
            response = self.client.get(path)
            self.assertContains(response, "VLAN 207")
            self.assertNotContains(response, "VLAN 10)")
        self.assertContains(self.client.get("/devices/"), "Henüz bağlanmadı")

    def test_malformed_focus_does_not_open_an_unrelated_device(self):
        response = self.client.get("/forum_auth_yetki/", {"device_id": "eski"})
        self.assertNotContains(response, "permissionModal" + str(self.device.pk))
        self.assertContains(response, "Geçerli bir cihaz seçin.")

    def test_invalid_hardware_fields_do_not_start_a_partial_update(self):
        for key, value in (("bios_uuid", "x" * 51), ("device_unique_id", "x" * 65)):
            request = {**self.values, key: value}
            self.assertEqual(self.submit(self.edit, **request).status_code, 422)
        self.device.refresh_from_db()
        self.assertIsNone(self.device.device_unique_id)
        self.assertIsNone(self.device.bios_uuid)

    def test_registration_uses_equivalent_uppercase_integrity_values(self):
        from authentication.models.butunluk_tablo import ButunlukTablo
        from authentication.models.tehdit_tablo import Threat
        from authentication.views.agent_management_api import process_registration

        self.device.last_seen = now()
        self.device.save(update_fields=["last_seen"])
        ButunlukTablo.objects.create(user=self.device, integrity_hash="A" * 64)
        reply = process_registration({**self.values, "integrity_hash": "a" * 64})
        self.assertEqual(reply.status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual((self.device.status, self.device.role), ("active", 2))
        self.assertFalse(Threat.objects.exists())

    def test_invalid_integrity_data_cannot_replace_the_initial_measurement(self):
        from authentication.models.butunluk_tablo import ButunlukTablo
        from authentication.views.agent_management_api import process_registration

        self.device.last_seen = now()
        self.device.save(update_fields=["last_seen"])
        for digest in ("ölçüm yok", "1" * 63, "g" * 64, True):
            reply = process_registration({**self.values, "integrity_hash": digest})
            self.assertEqual(reply.status_code, 400)
        self.assertFalse(ButunlukTablo.objects.exists())
        self.assertFalse(Pending.objects.exists())

    def test_existing_hardware_identity_conflict_is_a_form_error(self):
        User.objects.create(
            hostname="Masaüstü",
            ip_address="192.0.2.16",
            mac_address="02:00:00:00:00:01",
            device_unique_id="other",
        )
        result = self.submit(self.edit, **self.values, device_unique_id="other")
        self.assertEqual(result.status_code, 409)
        self.device.refresh_from_db()
        self.assertIsNone(self.device.device_unique_id)
        self.assertFalse(RadCheck.objects.exists())
