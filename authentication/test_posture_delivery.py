import os
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils import timezone

from authentication.models.base import Pending, User
from authentication.models.butunluk_tablo import ButunlukTablo
from authentication.models.device_post_tablo import DevicePostTablo
from authentication.models.tehdit_tablo import Threat
from pmys_integration.models import RadCheck, RadUserGroup, TaskReceipt
from pmys_integration.radius import set_device_role


class PostureDeliveryTests(TestCase):
    def setUp(self):
        env = patch.dict(os.environ, PMYS_INTERNAL_TOKEN="test", PMYS_MODULE_ID="aeks")
        env.start()
        self.addCleanup(env.stop)
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL="test", HTTP_X_PMYS_USER="operator")
        self.device = User.objects.create(
            hostname="pardus",
            mac_address="AA:BB:CC:DD:EE:A1",
            ip_address="192.0.2.42",
            role=2,
            pmys_device_id=uuid4(),
            last_seen=timezone.now(),
        )

    def post(self, path, payload):
        return self.client.post(path, payload, content_type="application/json")

    def submit(self, **changes):
        payload = dict(device_id=self.device.pk, query_type="version_check")
        return self.post("/api/send-query-to-agent/", {**payload, **changes})

    def report(self, **changes):
        data = dict(
            device_id=str(self.device.pmys_device_id),
            task_id="abc",
            action="posture_query",
            success=True,
            result={"status": "active", "query_type": "firewall_check"},
        )
        return self.post("/internal/agent/result", {**data, **changes})

    def heartbeat(self, **changes):
        data = dict(
            device_id=str(self.device.pmys_device_id),
            inventory=dict(
                hostname="pardus", mac_address="aa:bb:cc:dd:ee:a1", ip_address="192.0.2.42"
            ),
            telemetry={"identity": {"integrity_hash": "a" * 64}},
        )
        return self.post("/internal/agent/heartbeat", {**data, **changes})

    @patch("authentication.views.device_posturing.submit_task", return_value={"id": "abc"})
    def test_only_package_query_has_a_parameter(self, send):
        for kind in ["version_check", "firewall_check", "package_search"]:
            response = self.submit(query_type=kind, query_param=" bash* ")
            self.assertEqual(response.status_code, 202)
            self.assertEqual(
                send.call_args.args[2],
                {
                    "query_type": kind,
                    "query_param": "bash*" if kind == "package_search" else None,
                },
            )

    @patch("authentication.views.device_posturing.submit_task", return_value={"id": "abc"})
    def test_invalid_inputs_are_rejected_before_dispatch(self, send):
        for parameter in [None, "    ", "bad name", "a" * 201, ["package"], "-bad", "üç"]:
            self.assertEqual(
                self.submit(query_type="package_search", query_param=parameter).status_code, 400
            )
        for value in [None, {}, [], False, 1.1, -1, "a", "1" * 200]:
            self.assertEqual(self.submit(device_id=value).status_code, 400)
        self.assertEqual(self.submit(query_type=[]).status_code, 400)
        self.assertEqual(self.post("/api/send-query-to-agent/", []).status_code, 400)
        send.assert_not_called()

    @patch("authentication.views.device_posturing.submit_task", return_value={"id": "abc"})
    def test_disconnected_device_is_not_queued(self, send):
        self.device.last_seen -= timedelta(hours=1)
        self.device.save()
        self.assertEqual(self.submit().status_code, 409)
        self.device.last_seen = timezone.now()
        self.device.pmys_device_id = None
        self.device.save()
        self.assertEqual(self.submit().status_code, 409)
        self.assertContains(self.client.get("/device-posturing/"), "Ajan bağlantısı yok")
        send.assert_not_called()

    def test_receipts_and_duplicate_results(self):
        self.assertEqual(self.client.get("/device-posturing/?task=abc").json(), {"completed": []})
        self.assertEqual(self.report().status_code, 200)
        self.assertEqual(self.report().json()["duplicate"], True)
        self.assertEqual(self.report(device_id=str(uuid4())).status_code, 409)
        self.assertEqual(DevicePostTablo.objects.count(), 1)
        self.assertEqual(
            self.client.get("/device-posturing/?task=abc&task=def").json(), {"completed": ["abc"]}
        )

    def test_unsuccessful_query_preserves_context(self):
        response = self.report(
            success=False,
            result={},
            error="Cihaz yanıt vermedi.",
            query={"query_type": "package_search", "query_param": "bash"},
        )
        self.assertEqual(response.status_code, 200)
        record = DevicePostTablo.objects.get()
        self.assertEqual((record.query_type, record.query_param), ("package_search", "bash"))
        page = self.client.get("/device-posturing/")
        self.assertContains(page, "Paket arama")
        self.assertContains(page, "Cihaz yanıt vermedi.")

    def test_unrelated_agent_actions_do_not_pollute_query_history(self):
        for name in ("collect-identity", "initialize-tpm"):
            response = self.report(action=name, task_id=name, result={"identity": {}})
            self.assertEqual(response.status_code, 200)
        self.assertFalse(DevicePostTablo.objects.exists())

    def test_invalid_result_does_not_consume_receipt(self):
        for data in [
            {"device_id": []},
            {"task_id": None},
            {"task_id": "t" * 129},
            {"success": "false"},
            {"result": ["invalid"]},
            {"result": None},
            {"result": {"query_type": ["bad"]}},
            {"result": {"query_type": "firewall_check", "status": []}},
            {"query": {"query_type": "package_search", "query_param": "a" * 300}},
            {"query": {"query_type": "version_check"}},
        ]:
            self.assertEqual(self.report(**data).status_code, 400, data)
        self.assertFalse(TaskReceipt.objects.exists())
        self.assertFalse(DevicePostTablo.objects.exists())

    def test_mapping_is_case_insensitive_and_collision_safe(self):
        self.assertEqual(self.heartbeat().status_code, 200)
        self.assertFalse(Pending.objects.exists())
        self.assertEqual(self.heartbeat(device_id=str(uuid4())).status_code, 409)
        self.assertEqual(
            self.heartbeat(inventory={"mac_address": "aa:bb:cc:dd:ee:a2"}).status_code, 409
        )
        self.assertFalse(Pending.objects.exists())

    def test_empty_telemetry_does_not_mark_known_device_as_compromised(self):
        self.device.device_unique_id = "known"
        self.device.save()
        self.assertEqual(self.heartbeat(telemetry={}).status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(self.device.status, "active")
        self.assertFalse(Threat.objects.exists())

    def test_invalid_heartbeat_does_not_change_target(self):
        for data in [
            {"inventory": []},
            {"telemetry": []},
            {"telemetry": {"identity": 1}},
            {"inventory": {"mac_address": "not-a-mac"}},
            {"device_id": 1},
        ]:
            self.assertEqual(self.heartbeat(**data).status_code, 400)
        self.assertFalse(Pending.objects.exists())

    def test_repeated_integrity_violation_quarantines_exact_device(self):
        set_device_role(self.device.mac_address, 2)
        RadUserGroup.objects.create(
            username=self.device.mac_address.replace(":", "-"), groupname="PERSONEL"
        )
        ButunlukTablo.objects.create(user=self.device, integrity_hash="b" * 64)
        for _ in range(2):
            self.assertEqual(self.heartbeat().status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(
            (self.device.status, self.device.old_role, self.device.role), ("quarantined", 2, 5)
        )
        self.assertEqual(RadCheck.objects.get().username, "KARAN")
        self.assertFalse(RadUserGroup.objects.exists())
        self.assertEqual(Threat.objects.count(), 1)
        self.assertEqual(ButunlukTablo.objects.get().integrity_hash, "b" * 64)

    def test_new_ip_for_same_agent_and_identity_is_not_a_new_machine(self):
        self.device.mac_address = self.device.mac_address.replace(":", "-")
        self.device.device_unique_id = "test-key"
        self.device.save()
        response = self.heartbeat(
            inventory={
                "hostname": "pardus",
                "mac_address": "aa:bb:cc:dd:ee:a1",
                "ip_address": "192.0.2.101",
            },
            telemetry={"identity": {"device_unique_id": "test-key"}},
        )
        self.assertEqual(response.status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(self.device.ip_address, "192.0.2.101")
        self.assertFalse(Threat.objects.exists())
        self.assertFalse(Pending.objects.exists())
        self.heartbeat(telemetry={"identity": {"device_unique_id": "different"}})
        self.device.refresh_from_db()
        self.assertEqual(self.device.role, 5)
        self.assertEqual(Threat.objects.count(), 1)

    @patch(
        "authentication.views.agent_management_api.set_device_role", side_effect=ValueError("test")
    )
    def test_failed_radius_write_rolls_back_partial_registration(self, update):
        ButunlukTablo.objects.create(user=self.device, integrity_hash="b" * 64)
        with self.assertLogs("authentication.views.agent_management_api", level="ERROR"):
            self.assertEqual(self.heartbeat().status_code, 503)
        self.device.refresh_from_db()
        self.assertEqual(self.device.role, 2)
        self.assertEqual(self.device.status, "active")
        self.assertFalse(Threat.objects.exists())
