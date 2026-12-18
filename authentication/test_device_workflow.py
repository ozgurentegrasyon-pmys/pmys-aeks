import os
import secrets
import subprocess
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.test import TestCase
from django.utils.timezone import now
from pmys_integration.models import RadCheck, RadUserGroup
from pmys_integration.radius import ROLE_GROUPS

from authentication.models import AdminUserInfo, Pending, User
from authentication.models.notification_tablo import Notification
from authentication.views.agent_management_api import process_registration


class DeviceWorkflowTests(TestCase):
    def setUp(self):
        env = patch.dict(
            os.environ, {"PMYS_INTERNAL_TOKEN": "device-tests", "PMYS_MODULE_ID": "aeks"}
        )
        env.start()
        self.addCleanup(env.stop)
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL="device-tests", HTTP_X_PMYS_USER="operator"
        )
        self.form = dict(
            hostname="İşyeri Ölçüm",
            mac_address="02:00:00:ab:cd:ef",
            ip_address="192.0.2.4",
            role="2",
        )
        self.device = User.objects.create(
            **self.form, last_seen=now(), device_unique_id="aeks-id", status="anonymous_registered"
        )
        self.role_path = "/forum_auth_yetki/"
        self.remove_path = f"/devices/delete/{self.device.pk}/"

    def submit(self, url, **data):
        return self.client.post(url, data, HTTP_ACCEPT="application/json")

    def test_all_search_modes_use_the_same_fields_and_case_folding(self):
        for path in (
            "/devices/",
            "/devices/all/",
            "/devices/online/",
            "/devices/anonymous/",
            self.role_path,
        ):
            for query in (
                " isyeri olcum ",
                "aeks-id",
                "02-00-00-AB-CD-EF",
                "020000abcdef",
                "192.0.2.4",
            ):
                with self.subTest(path=path, q=query):
                    response = self.client.get(path, {"q": query})
                    self.assertContains(response, self.device.hostname)
                    self.assertContains(response, 'data-success-path="/apps/aeks/devices/"')
                    self.assertContains(response, "data-pmys-form")

    def test_status_filters(self):
        old = User.objects.create(
            hostname="önceki",
            mac_address="02:00:00:00:00:23",
            ip_address="192.0.2.3",
            last_seen=now() - timedelta(days=1),
        )
        new = User.objects.create(
            hostname="yeni", mac_address="02:00:00:00:00:24", ip_address="192.0.2.2"
        )
        for mode, rows in (
            ("all", [self.device, old]),
            ("online", [self.device]),
            ("offline", [old]),
            ("anonymous", [self.device]),
        ):
            response = self.client.get("/devices/all/", {"status": mode})
            self.assertCountEqual(response.context["devices"], rows)
        self.assertContains(self.client.get(self.role_path), new.hostname)
        focus = self.client.get(self.role_path, {"device_id": new.pk})
        self.assertEqual(list(focus.context["users"]), [new])

    def test_form_validation_happens_before_writes(self):
        form = {**self.form, "mac_address": "02:00:00:00:00:01"}
        for edits in (
            {"ip_address": "bogus"},
            {"ip_address": "10.0.0.456"},
            {"hostname": "  "},
            {"role": "22"},
            {"mac_address": "invalid"},
            {"mac_address": "020000ABCDEF"},
        ):
            response = self.submit("/devices/add/", **{**form, **edits})
            self.assertEqual(response.status_code, 422)
        self.assertEqual(User.objects.count(), 1)
        self.assertFalse(RadCheck.objects.exists())

    def test_device_mutations_and_radius_paths(self):
        result = self.submit("/devices/add/", **{**self.form, "mac_address": "02-00-00-00-00-21"})
        self.assertEqual(result.status_code, 200)
        self.assertIn("shared_ip=1", result.json()["redirect"])
        row = User.objects.exclude(pk=self.device.pk).get()
        self.assertEqual(RadCheck.objects.get().username, "PERSONEL")
        RadUserGroup.objects.create(
            username=row.mac_address.replace(":", "-"), groupname="PERSONEL"
        )
        edited = {
            **self.form,
            "mac_address": "020000000022",
            "ip_address": "2001:db8::5",
            "role": "4",
        }
        self.assertEqual(self.submit(f"/devices/edit/{row.pk}/", **edited).status_code, 200)
        self.assertFalse(RadUserGroup.objects.exists())
        self.assertEqual(RadCheck.objects.get().username, "IOT")
        self.assertEqual(RadCheck.objects.get().value, "02:00:00:00:00:22")
        delete = self.submit(f"/devices/delete/{row.pk}/")
        self.assertEqual(delete.status_code, 200)
        self.assertEqual(urlsplit(delete.json()["redirect"]).path, "/apps/aeks/devices/")
        self.assertFalse(RadCheck.objects.exists())
        self.assertFalse(User.objects.filter(pk=row.pk).exists())

    @patch(
        "authentication.views.devices.clear_device_role", side_effect=RuntimeError("private-error")
    )
    def test_deletion_is_atomic(self, clear):
        response = self.submit(self.remove_path)
        self.assertTrue(User.objects.filter(pk=self.device.pk).exists())
        self.assertGreaterEqual(response.status_code, 400)
        self.assertNotIn(b"private-error", response.content)

    def test_stale_role_form_and_locked_device_cannot_change_the_rule(self):
        for update in ({"expected_role": "1"}, {"expected_role": "2", "locked": True}):
            if update.pop("locked", False):
                User.objects.filter(pk=self.device.pk).update(role=5, status="quarantined")
                update["expected_role"] = "5"
            before = User.objects.get().role
            result = self.submit(self.role_path, device_id=self.device.pk, role="3", **update)
            self.assertEqual(result.status_code, 409)
            self.assertEqual(User.objects.get().role, before)
        update = self.submit(f"/devices/edit/{self.device.pk}/", **self.form)
        self.assertEqual(update.status_code, 409)
        self.assertEqual(User.objects.get().role, 5)
        self.assertFalse(RadCheck.objects.exists())

    @patch("authentication.views.forum_auth_yetki.subprocess.run")
    def test_all_roles_preserve_the_query_and_keep_coa_diagnostics_private(self, run):
        secret = secrets.token_hex(16)
        AdminUserInfo.objects.create(switch_ip="192.0.2.9", coa_port=3799, shared_secret_key=secret)
        run.side_effect = [
            None,
            subprocess.TimeoutExpired("radclient", 15),
            subprocess.CalledProcessError(1, "radclient", stderr="Disconnect-NAK " + secret),
            subprocess.CalledProcessError(1, "radclient", stderr=None),
            None,
        ]
        for role, group in ROLE_GROUPS.items():
            response = self.submit(self.role_path, device_id=self.device.pk, role=role, q="İş & %")
            self.assertEqual(response.status_code, 200)
            values = parse_qs(urlsplit(response.json()["redirect"]).query)
            self.assertEqual(values["q"], ["İş & %"])
            self.assertIn("message", values)
            self.assertNotIn("**", str(values))
            self.assertNotIn(secret, str(values))
            self.assertNotIn(secret, str(run.call_args.args))
            self.assertEqual(RadCheck.objects.get().username, group)
            self.assertEqual(User.objects.get().role, role)

    @patch("authentication.views.freeradius_utils.remove_ca_certificate_from_freeradius")
    def test_rejecting_a_rotation_preserves_the_current_certificate_and_warns_once(self, remove):
        pending = Pending.objects.create(
            hostname="Deneme",
            device_unique_id=self.device.device_unique_id,
            mac_address=self.device.mac_address,
            ca_certificate_pem="new",
        )
        result = self.submit(f"/api/reject-device/{pending.pk}/")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["status"], "rejected")
        remove.assert_not_called()
        self.assertFalse(Pending.objects.exists())
        self.assertEqual(Notification.objects.filter(type="device_denied").count(), 1)
        self.assertEqual(self.submit(f"/api/reject-device/{pending.pk}/").status_code, 404)

    def test_approval_persists_access_for_the_next_registration(self):
        with patch(
            "authentication.views.admin_actions_api._handle_freeradius_addition", return_value=None
        ):
            pending = Pending.objects.create(
                hostname="Dizüstü",
                mac_address="02:00:00:00:00:42",
                ip_address="192.0.2.42",
                device_unique_id="cihaz-42",
            )
            result = self.submit(f"/api/approve-device/{pending.pk}/")
        self.assertEqual(result.status_code, 200)
        user = User.objects.get(pk=result.json()["user_id"])
        self.assertEqual(user.status, "active")
        self.assertEqual(RadCheck.objects.get().username, ROLE_GROUPS[user.role])
        self.assertFalse(Pending.objects.exists())
        self.assertTrue(
            process_registration(
                dict(
                    hostname=user.hostname,
                    ip_address=user.ip_address,
                    mac_address=user.mac_address,
                    device_unique_id=user.device_unique_id,
                )
            ).data["izin"]
        )

    @patch(
        "authentication.views.devices.remove_ca_certificate_from_freeradius",
        return_value=(False, "unavailable"),
    )
    def test_failed_certificate_removal_restores_device_and_role(self, remove):
        self.device.ca_certificate_pem = "test"
        self.device.save(update_fields=["ca_certificate_pem"])
        rule = RadCheck.objects.create(
            username="PERSONEL",
            attribute="Calling-Station-Id",
            value=self.device.mac_address,
            op="==",
        )
        response = self.submit(self.remove_path)
        self.assertEqual(response.status_code, 503)
        self.assertTrue(User.objects.filter(pk=self.device.pk).exists())
        self.assertTrue(RadCheck.objects.filter(pk=rule.pk).exists())
        remove.assert_called_once_with(self.device.device_unique_id)

    def test_decision_cannot_be_repeated_or_overridden(self):
        pending = Pending.objects.create(
            hostname="önceki", mac_address="02:00:00:00:00:09", status="rejected"
        )
        pending.save()
        self.assertEqual(Notification.objects.filter(type="device_denied").count(), 1)
        for action in ("approve", "reject"):
            response = self.submit(f"/api/{action}-device/{pending.pk}/")
            self.assertEqual(response.status_code, 404)
        self.assertEqual(Pending.objects.get().status, "rejected")

    @patch("authentication.views.admin_actions_api.add_ca_certificate_to_freeradius")
    def test_duplicate_hardware_identifier_is_rejected_before_certificate_changes(self, install):
        pending = Pending.objects.create(
            hostname="ikinci",
            mac_address="02:00:00:00:00:31",
            device_unique_id=self.device.device_unique_id,
        )
        response = self.submit(f"/api/approve-device/{pending.pk}/")
        self.assertEqual(response.status_code, 409)
        self.assertTrue(Pending.objects.filter(pk=pending.pk).exists())
        self.assertEqual(User.objects.count(), 1)
        install.assert_not_called()

    def test_failed_approval_leaves_only_the_failure_in_the_audit_trail(self):
        from authentication.models import LogYonetimi

        pending = Pending.objects.create(hostname="Eksik", mac_address="02:00:00:00:00:99")
        response = self.submit(f"/api/approve-device/{pending.pk}/")
        self.assertEqual(response.status_code, 400)
        event = LogYonetimi.objects.get()
        self.assertEqual(event.action_type, "Onay Başarısız")
        self.assertEqual(event.object_id, pending.pk)
        self.assertTrue(Pending.objects.filter(pk=pending.pk).exists())
        self.assertFalse(Notification.objects.filter(type="device_approved").exists())
