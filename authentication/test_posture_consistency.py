import os
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils.timezone import now

from authentication.models.admin_info import AdminUserInfo, ScreenLock
from authentication.models.base import User
from authentication.models.device_post_tablo import DevicePostTablo
from authentication.templatetags.custom_filters import format_posture_result
from pmys_integration.models import TaskReceipt


class QueryConsistencyTests(TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PMYS_INTERNAL_TOKEN="test"))
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL="test", HTTP_X_PMYS_USER="operator", HTTP_X_PMYS_SESSION="a" * 64
        )
        self.device = User.objects.create(
            hostname="pardus",
            ip_address="192.0.2.3",
            mac_address="02:00:00:00:00:03",
            pmys_device_id=uuid4(),
            last_seen=now(),
        )

    def post(self, path, payload):
        return self.client.post(path, payload, content_type="application/json")

    def deliver(self, result, **changes):
        payload = {
            "task_id": str(uuid4()),
            "action": "posture_query",
            "device_id": str(self.device.pmys_device_id),
            "status": "succeeded",
            "success": True,
            "result": result,
        }
        return self.post("/internal/agent/result", {**payload, **changes})

    def test_firewall_summary_has_one_localized_status(self):
        for status, label in (("active", "Etkin"), ("inactive", "Etkin değil")):
            result = format_posture_result({"status": status, "message": "Status: " + status})
            self.assertIn(label, result)
            self.assertNotIn("Status:", result)
            self.assertNotIn("Açıklama yok", result)

    def test_release_summary_uses_version_once_and_escapes_device_text(self):
        data = {"os_name": "Pardus <test>", "version_id": "25.0", "version": "25.0 (yirmibes)"}

        def render():
            return format_posture_result({"status": "success", "data": data})

        summary = render()
        self.assertIn("Pardus &lt;test&gt;", summary)
        self.assertEqual(summary.count("25.0"), 1)
        self.assertIn("yirmibes", summary)
        data["version"] = ""
        self.assertIn("25.0", render())
        data["version_id"] = ""
        self.assertNotIn("Bilinmiyor", render())

    def test_status_and_content_must_match_the_query(self):
        for result in (
            {"query_type": "version_check", "status": "active"},
            {"query_type": "version_check", "status": "success", "data": []},
            {"query_type": "version_check", "status": "success", "data": {"os_name": " "}},
            {
                "query_type": "version_check",
                "status": "success",
                "data": {"os_name": "Pardus", "version": {}},
            },
            {"query_type": "firewall_check", "status": "installed"},
            {"query_type": "firewall_check", "status": " "},
            {"query_type": "firewall_check", "status": "inactive", "message": []},
            {
                "query_type": "package_search",
                "query_param": "tree",
                "status": "installed",
                "data": "",
            },
            {
                "query_type": "package_search",
                "query_param": "tree",
                "status": "not_found",
                "data": "tree",
            },
            {
                "query_type": "package_search",
                "query_param": "tree",
                "status": "installed",
                "data": ["tree"],
            },
        ):
            with self.subTest(result=result):
                self.assertEqual(self.deliver(result).status_code, 400)
        self.assertFalse(TaskReceipt.objects.exists())
        self.assertFalse(DevicePostTablo.objects.exists())

    def test_wrong_package_reply_does_not_consume_task(self):
        task_id = str(uuid4())
        context = {"query_type": "package_search", "query_param": "bash"}
        answer = {**context, "status": "installed", "data": "bash"}
        wrong = {**answer, "query_param": "tree", "data": "tree"}
        self.assertEqual(self.deliver(wrong, task_id=task_id, query=context).status_code, 400)
        self.assertFalse(TaskReceipt.objects.exists())
        self.assertEqual(self.deliver(answer, task_id=task_id, query=context).status_code, 200)
        self.assertEqual(DevicePostTablo.objects.get().result_data["data"], "bash")

    def test_inconsistent_task_state_is_not_displayed_as_a_success(self):
        response = {"query_type": "firewall_check", "status": "active"}
        for state, success in (
            ("failed", True),
            ("cancelled", True),
            ("running", True),
            ("succeeded", False),
        ):
            with self.subTest(state=state, success=success):
                self.assertEqual(
                    self.deliver(response, status=state, success=success).status_code, 400
                )
        self.assertFalse(DevicePostTablo.objects.exists())

    def test_cancelled_and_failed_results_keep_their_reason(self):
        for state, error, text in (
            ("cancelled", "", "Sorgu iptal edildi."),
            ("failed", "Araç yok.", "Araç yok."),
        ):
            reply = self.deliver(
                {}, status=state, success=False, error=error, query={"query_type": "firewall_check"}
            )
            self.assertEqual(reply.status_code, 200)
            row = DevicePostTablo.objects.latest("pk")
            self.assertEqual(row.result_data["status"], "error")
            self.assertEqual(row.result_data["message"], text)

    def test_valid_agent_results_and_old_receipts_remain_compatible(self):
        for item in (
            {
                "query_type": "version_check",
                "status": "success",
                "data": {"os_name": "Pardus", "version_id": "25"},
            },
            {"query_type": "firewall_check", "status": "active", "message": "Status: active"},
            {"query_type": "firewall_check", "status": "inactive"},
            {
                "query_type": "package_search",
                "query_param": "lib*",
                "status": "installed",
                "data": "liba\nlibb",
            },
            {
                "query_type": "package_search",
                "query_param": "tree",
                "status": "not_found",
                "data": "",
            },
        ):
            self.assertEqual(self.deliver(item).status_code, 200)
        self.assertEqual(DevicePostTablo.objects.count(), 5)

    @patch("authentication.views.device_posturing.submit_task")
    def test_invalid_task_number_cannot_enter_polling(self, submit_task):
        for key in ("x" * 129, " ", "a\x00b", "abc\n"):
            with self.subTest(key=key):
                submit_task.return_value = {"id": key}
                response = self.post(
                    "/api/send-query-to-agent/",
                    {
                        "device_id": self.device.pk,
                        "query_type": "version_check",
                    },
                )
                self.assertEqual(response.status_code, 502)
                self.assertEqual(
                    self.client.get("/device-posturing/", {"task": key}).status_code, 400
                )

    def test_zero_is_not_a_result_number(self):
        self.assertEqual(self.client.delete("/api/posture-results/delete/0/").status_code, 400)

    def test_blank_lock_entry_is_rejected_without_attempt(self):
        admin = AdminUserInfo.objects.create(pk=1)
        admin.set_password("kilit testi")
        for action in ("start", "unlock"):
            self.assertEqual(self.post(f"/lock/{action}/", {"password": "   "}).status_code, 400)
        self.assertFalse(ScreenLock.objects.exists())
