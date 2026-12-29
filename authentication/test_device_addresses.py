import os
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils.timezone import now

from authentication.models import Pending, User
from pmys_integration.models import RadCheck, RadUserGroup


class DeviceAddressTests(TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(os.environ, PMYS_INTERNAL_TOKEN="address-test", PMYS_MODULE_ID="aeks")
        )
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL="address-test", HTTP_X_PMYS_USER="operator"
        )
        self.device = User.objects.create(
            hostname="Pardus",
            mac_address="02AABBCCDD11",
            ip_address="192.0.2.7",
            pmys_device_id=uuid4(),
            role=2,
            last_seen=now(),
        )
        self.address = "02:aa:bb:cc:dd:11"
        self.details = dict(hostname="Pardus", ip_address="192.0.2.7", mac_address=self.address)

    def post(self, path, **data):
        return self.client.post(path, data, HTTP_ACCEPT="application/json")

    def heartbeat(self, device_id, mac):
        return self.client.post(
            "/internal/agent/heartbeat",
            {
                "device_id": str(device_id),
                "inventory": {**self.details, "mac_address": mac},
                "telemetry": {"identity": {"integrity_hash": "a" * 64}},
            },
            content_type="application/json",
        )

    def test_manual_registration_rejects_old_compact_and_dotted_duplicates(self):
        for value in ["02AABBCCDD11", "02aa.bbcc.dd11"]:
            with self.subTest(value=value):
                User.objects.filter(pk=self.device.pk).update(mac_address=value)
                result = self.post("/devices/add/", **self.details, role="4")
                self.assertEqual(result.status_code, 422)
                self.assertEqual(User.objects.count(), 1)
                self.assertFalse(RadCheck.objects.exists())
                response = self.client.get(f"/devices/edit/{self.device.pk}/")
                self.assertContains(response, 'value="02-aa-bb-cc-dd-11"')

    def test_agent_reuses_original_device_without_reassigning_another_agent(self):
        self.assertEqual(self.heartbeat(uuid4(), self.address).status_code, 409)
        self.assertFalse(Pending.objects.exists())
        for value in [self.address, "02-AA-BB-CC-DD-11", "02aabbccdd11", "02aa.bbcc.dd11"]:
            with self.subTest(value=value):
                self.assertEqual(self.heartbeat(self.device.pmys_device_id, value).status_code, 200)
                self.assertFalse(Pending.objects.exists())
                self.assertEqual(User.objects.count(), 1)
                self.assertEqual(User.objects.get().role, 2)

    @patch("authentication.views.admin_actions_api._handle_freeradius_addition", return_value=None)
    def test_approval_retains_the_original_role(self, publish):
        pending = Pending.objects.create(**self.details, pmys_device_id=self.device.pmys_device_id)
        response = self.post(f"/api/approve-device/{pending.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["user_id"], self.device.pk)
        self.assertEqual(User.objects.get().role, 2)
        self.assertEqual(RadCheck.objects.get().value, self.address.upper())

    @patch("authentication.views.forum_auth_yetki.refresh_session", return_value="")
    def test_role_change_and_removal_clear_legacy_entries_only(self, refresh):
        for name in ["02-AA-BB-CC-DD-11", "02aa.bbcc.dd11", "02aaBBCCdd11", self.address]:
            RadCheck.objects.create(username="PERSONEL", attribute="Calling-Station-Id", value=name)
            RadUserGroup.objects.create(username=name, groupname="PERSONEL")
        other = RadCheck.objects.create(
            username="test", attribute="Calling-Station-Id", value=self.address
        )
        result = self.post("/forum_auth_yetki/", device_id=self.device.pk, role="4")
        self.assertEqual(result.status_code, 200)
        self.assertFalse(RadUserGroup.objects.exists())
        rule = RadCheck.objects.exclude(pk=other.pk).get()
        self.assertEqual((rule.username, rule.value), ("IOT", self.address.upper()))
        self.assertEqual(self.post(f"/devices/delete/{self.device.pk}/").status_code, 200)
        self.assertEqual(RadCheck.objects.get(), other)

    def test_incomplete_address_does_not_match_an_existing_device(self):
        for value in ["02-AA:BB-CC-DD-11", "02:aa:bb:cc:dd", "02aa.bbcc.dd111"]:
            with self.subTest(value=value):
                self.assertEqual(self.heartbeat(self.device.pmys_device_id, value).status_code, 400)
        self.assertFalse(Pending.objects.exists())

    @patch("authentication.views.forum_auth_yetki.refresh_session", return_value="")
    def test_conflicting_records_cannot_override_a_device_or_its_role(self, refresh):
        User.objects.create(**self.details, role=3)
        response = self.post("/forum_auth_yetki/", device_id=self.device.pk, role="4")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(User.objects.get(pk=self.device.pk).role, 2)
        refresh.assert_not_called()
        self.assertFalse(RadCheck.objects.exists())

    def test_an_ambiguous_registration_does_not_select_one_device(self):
        User.objects.create(**self.details)
        response = self.client.post(
            "/api/register-agent/",
            {**self.details, "hostname": "Diğer"},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 409)
        self.assertFalse(Pending.objects.exists())
        self.assertFalse(User.objects.filter(hostname="Diğer").exists())

    def test_duplicate_pending_registration_is_reported_as_a_conflict(self):
        self.device.delete()
        Pending.objects.create(**self.details)
        Pending.objects.create(**{**self.details, "mac_address": "02aa.bbcc.dd11"})
        result = self.client.post(
            "/api/register-agent/", self.details, content_type="application/json"
        )
        self.assertEqual(result.status_code, 409)
        self.assertEqual(Pending.objects.count(), 2)
