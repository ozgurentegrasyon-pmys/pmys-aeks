import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.contrib.auth import get_user_model
from django.db import DatabaseError, connections
from django.db.models.signals import pre_save
from django.test import Client, TestCase, TransactionTestCase, skipUnlessDBFeature
from django.utils.timezone import now
from pmys_integration.models import RadCheck, RadUserGroup, TaskReceipt

from authentication.models import AdminUserInfo, Pending, Threat, User


class DeviceConsistencyTests(TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PMYS_INTERNAL_TOKEN="consistency"))
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL="consistency", HTTP_X_PMYS_USER="viewer")
        self.values = dict(
            hostname="Ofis", role=2, ip_address="192.0.2.9", mac_address="02:aa:bb:cc:dd:11"
        )
        self.device = User.objects.create(**self.values)
        self.rule = RadCheck.objects.create(
            username="PERSONEL",
            attribute="Calling-Station-Id",
            value=self.device.mac_address.upper(),
        )

    def post(self, path, **values):
        return self.client.post(path, values, HTTP_ACCEPT="application/json")

    def duplicate(self):
        return User.objects.create(**{**self.values, "mac_address": "02AABBCCDD11", "role": 3})

    def test_removing_legacy_duplicate_preserves_other_devices_radius_rule(self):
        duplicate = self.duplicate()
        group = RadUserGroup.objects.create(username=self.device.mac_address, groupname="PERSONEL")
        response = self.post(f"/devices/delete/{duplicate.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.get(), self.device)
        self.assertEqual(list(RadCheck.objects.all()), [self.rule])
        self.assertEqual(list(RadUserGroup.objects.all()), [group])

    def test_correcting_legacy_duplicate_preserves_the_original_role(self):
        duplicate = self.duplicate()
        response = self.post(
            f"/devices/edit/{duplicate.pk}/",
            **{
                **self.values,
                "role": 4,
                "mac_address": "02:aa:bb:cc:dd:22",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            set(RadCheck.objects.values_list("username", "value")),
            {
                ("PERSONEL", "02:AA:BB:CC:DD:11"),
                ("IOT", "02:AA:BB:CC:DD:22"),
            },
        )

    def test_lookup_skips_padding_in_imported_addresses(self):
        User.objects.filter(pk=self.device.pk).update(mac_address=" 02aa.bbcc.dd11 ")
        response = self.post("/devices/add/", **self.values)
        self.assertEqual(response.status_code, 422)
        self.assertEqual(User.objects.count(), 1)
        self.assertEqual(list(RadCheck.objects.all()), [self.rule])

    def test_partial_address_filter_finds_compact_and_dotted_devices(self):
        for stored in ("02aabbccdd11", "02aa.bbcc.dd11", self.device.mac_address):
            User.objects.filter(pk=self.device.pk).update(mac_address=stored)
            for query in ("aa-bb-cc", "AA:BB:CC", "aabbcc"):
                with self.subTest(stored=stored, query=query):
                    response = self.client.get("/devices/", {"q": query})
                    self.assertEqual(list(response.context["devices"]), [self.device])

    @patch("authentication.views.forum_auth_yetki.subprocess.run")
    def test_coa_uses_only_the_network_profile_visible_in_settings(self, run):
        AdminUserInfo.objects.create(
            pk=2,
            username="Diğer",
            switch_ip="192.0.2.4",
            coa_port=3799,
            shared_secret_key="local-fixture",
        )
        response = self.post("/forum_auth_yetki/", device_id=self.device.pk, role=4)
        self.assertEqual(response.status_code, 200)
        run.assert_not_called()
        self.assertIn(
            "CoA ayarları eksik",
            parse_qs(urlsplit(response.json()["redirect"]).query)["message"][0],
        )

    @patch(
        "authentication.views.forum_auth_yetki.refresh_session",
        side_effect=DatabaseError("fixture error"),
    )
    def test_saved_role_is_reported_when_session_refresh_fails(self, refresh):
        self.client.raise_request_exception = False
        response = self.post("/forum_auth_yetki/", device_id=self.device.pk, role=4)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("fixture error", response.content.decode())
        self.assertIn(
            "bir sonraki bağlantıda",
            parse_qs(urlsplit(response.json()["redirect"]).query)["message"][0],
        )
        self.assertEqual(User.objects.get().role, 4)
        self.assertEqual(RadCheck.objects.get().username, "IOT")

    @patch(
        "authentication.views.device_posturing.submit_task", return_value={"id": "previous-task"}
    )
    def test_new_query_cannot_be_reported_as_already_completed(self, submit):
        from uuid import uuid4

        device_id = uuid4()
        User.objects.filter(pk=self.device.pk).update(last_seen=now(), pmys_device_id=device_id)
        TaskReceipt.objects.create(task_id="previous-task", device_id=device_id)
        response = self.post(
            "/api/send-query-to-agent/", device_id=self.device.pk, query_type="version_check"
        )
        self.assertEqual(response.status_code, 502)
        self.assertEqual(TaskReceipt.objects.count(), 1)

    def test_archived_events_do_not_increase_the_open_summary(self):
        for archived in (True, False):
            Threat.objects.create(
                user=self.device,
                mac_address=self.device.mac_address,
                threat_reason="Uyarı",
                is_archived=archived,
            )
        self.assertEqual(self.client.get("/internal/summary").json()["threats"], 1)
        self.assertEqual(self.client.get("/").context["threat_count"], 1)


@skipUnlessDBFeature("has_select_for_update")
class ConcurrentDeviceTests(TransactionTestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PMYS_INTERNAL_TOKEN="concurrent"))
        get_user_model().objects.create(username="pmys_operator")

    def parallel_registration(self, model, url):
        barrier = threading.Barrier(2, timeout=10)

        def pause_insert(sender, instance, **kwargs):
            if instance._state.adding:
                time.sleep(0.15)

        def submit(mac):
            try:
                client = Client(
                    HTTP_X_PMYS_INTERNAL="concurrent",
                    HTTP_X_PMYS_USER="operator",
                    HTTP_ACCEPT="application/json",
                )
                barrier.wait()
                response = client.post(
                    url,
                    {"mac_address": mac, "ip_address": "192.0.2.6", "hostname": "Salon", "role": 3},
                )
                return response.status_code
            finally:
                connections.close_all()

        pre_save.connect(pause_insert, sender=model)
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                return list(pool.map(submit, ("02:11:22:33:44:55", "0211.2233.4455")))
        finally:
            pre_save.disconnect(pause_insert, sender=model)

    def test_two_operators_cannot_create_a_duplicate_device_or_role(self):
        statuses = self.parallel_registration(User, "/devices/add/")
        self.assertCountEqual(statuses, [200, 422])
        self.assertEqual(User.objects.count(), 1)
        self.assertEqual(RadCheck.objects.count(), 1)

    def test_simultaneous_first_contact_creates_one_pending_registration(self):
        self.assertEqual(self.parallel_registration(Pending, "/api/register-agent/"), [202, 202])
        self.assertEqual(Pending.objects.count(), 1)

    def test_removing_both_duplicates_at_once_does_not_leave_an_orphaned_rule(self):
        addresses = ("02:11:22:33:44:55", "0211.2233.4455")
        ids = [
            User.objects.create(mac_address=mac, hostname="Ofis", ip_address="192.0.2.7").pk
            for mac in addresses
        ]
        RadCheck.objects.create(
            username="MISAFIR", attribute="Calling-Station-Id", value=addresses[0]
        )
        barrier = threading.Barrier(2, timeout=10)

        def remove(pk):
            try:
                client = Client(
                    HTTP_X_PMYS_INTERNAL="concurrent",
                    HTTP_X_PMYS_USER="operator",
                    HTTP_ACCEPT="application/json",
                )
                barrier.wait()
                return client.post(f"/devices/delete/{pk}/").status_code
            finally:
                connections.close_all()

        with patch(
            "authentication.views.devices.log_action", side_effect=lambda **kwargs: time.sleep(0.15)
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(list(pool.map(remove, ids)), [200, 200])
        self.assertFalse(User.objects.exists())
        self.assertFalse(RadCheck.objects.exists())
