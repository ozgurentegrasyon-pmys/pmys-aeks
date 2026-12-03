import json
import os
from unittest.mock import patch
from uuid import uuid4
from django.test import TestCase
from authentication.models.base import User, Pending
from authentication.models.device_post_tablo import DevicePostTablo
from .models import TaskReceipt


class IntegrationTests(TestCase):
    def setUp(self):
        self.environment = patch.dict(
            os.environ, {"PMYS_INTERNAL_TOKEN": "module-test-token", "PMYS_MODULE_ID": "aeks"}
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": "module-test-token",
            "HTTP_X_PMYS_USER": "test-admin",
        }
        self.device_id = str(uuid4())

    def post(self, path, data):
        return self.client.post(
            path, json.dumps(data), content_type="application/json", **self.headers
        )

    def test_gateway_rejects_untrusted_request(self):
        self.assertEqual(self.client.get("/").status_code, 403)
        self.assertEqual(self.client.get("/", HTTP_X_PMYS_INTERNAL="wrong").status_code, 403)

    def test_heartbeat_preserves_device_mapping(self):
        payload = {
            "device_id": self.device_id,
            "inventory": {
                "hostname": "test-device",
                "mac_address": "aa:bb:cc:dd:ee:ff",
                "ip_address": "192.0.2.2",
            },
            "telemetry": {"identity": {"device_unique_id": "a" * 64}},
        }
        response = self.post("/internal/agent/heartbeat", payload)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(str(Pending.objects.get().pmys_device_id), self.device_id)
        self.post("/internal/agent/heartbeat", payload)
        self.assertEqual(Pending.objects.count(), 1)

    def test_posture_results_are_idempotent(self):
        User.objects.create(
            pmys_device_id=self.device_id,
            hostname="test",
            ip_address="192.0.2.2",
            mac_address="aa:bb:cc:dd:ee:ff",
        )
        payload = {
            "device_id": self.device_id,
            "task_id": str(uuid4()),
            "action": "posture_query",
            "success": True,
            "result": {
                "query_type": "version_check",
                "status": "success",
                "data": {"os_name": "Pardus"},
            },
        }
        for _ in range(2):
            self.assertEqual(self.post("/internal/agent/result", payload).status_code, 200)
        self.assertEqual(DevicePostTablo.objects.count(), 1)
        self.assertEqual(TaskReceipt.objects.count(), 1)

    def test_gateway_pages_render_without_duplicate_navigation(self):
        with patch("subprocess.Popen"), patch("subprocess.run"):
            for path in (
                "/",
                "/devices/",
                "/pending/",
                "/device-posturing/",
                "/profile/",
                "/log_yonetimi/",
            ):
                response = self.client.get(path, **self.headers)
                self.assertEqual(response.status_code, 200, path)
                self.assertContains(response, "/apps/aeks/static/pmys-embed.css")
                self.assertNotContains(response, 'id="sidebar"')
