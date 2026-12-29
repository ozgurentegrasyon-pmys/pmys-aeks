from datetime import timedelta
import os
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from authentication.models.base import User
from authentication.models.device_post_tablo import DevicePostTablo


class PostureHistoryTests(TestCase):
    def test_page_boundary_tied_dates_and_read_only_history(self):
        device = User.objects.create(
            hostname="fixture", mac_address="02:00:00:00:00:01", ip_address="192.0.2.1"
        )
        headers = {"HTTP_X_PMYS_INTERNAL": "test", "HTTP_X_PMYS_USER": "fixture-admin"}
        with patch.dict(os.environ, PMYS_INTERNAL_TOKEN="test"):
            for amount in (0, 200, 201):
                if amount:
                    missing = amount - DevicePostTablo.objects.count()
                    DevicePostTablo.objects.bulk_create(
                        [
                            DevicePostTablo(
                                device=device, query_type="version_check", result_data={}
                            )
                            for _ in range(missing)
                        ]
                    )
                    DevicePostTablo.objects.update(timestamp=timezone.now())
                view = self.client.get("/device-posturing/", **headers)
                page = view.context["posture_results"]
                self.assertEqual(len(page), min(200, amount))
                self.assertEqual(page.has_next(), amount == 201)
            self.assertContains(view, "?page=2")
            self.assertEqual(page[0].pk, DevicePostTablo.objects.latest("pk").pk)
            older = self.client.get("/device-posturing/?page=2", **headers)
            self.assertEqual(
                [x.pk for x in older.context["posture_results"]],
                [DevicePostTablo.objects.earliest("pk").pk],
            )
            self.assertEqual(DevicePostTablo.objects.count(), 201)

    def test_online_list_and_query_targets_share_the_cutoff(self):
        now = timezone.now()
        headers = {"HTTP_X_PMYS_INTERNAL": "test", "HTTP_X_PMYS_USER": "fixture-admin"}
        with (
            patch.dict(os.environ, PMYS_INTERNAL_TOKEN="test"),
            patch("django.utils.timezone.now", return_value=now),
        ):
            devices = [
                User.objects.create(
                    hostname=f"cihaz-{i}",
                    mac_address=f"02:00:00:00:00:0{i}",
                    ip_address=f"192.0.2.{i}",
                    last_seen=now - timedelta(seconds=seconds),
                )
                for i, seconds in enumerate([920, 960, 961], 1)
            ]
            online = self.client.get("/devices/online/", **headers).context["devices"]
            targets = self.client.get("/device-posturing/", **headers).context["online_devices"]
            expected = {device.pk for device in devices[:2]}
            self.assertSetEqual({device.pk for device in online}, expected)
            self.assertSetEqual({device.pk for device in targets}, expected)

    def test_repeated_delete_succeeds_and_retains_other_results(self):
        device = User.objects.create(
            hostname="cihaz", mac_address="02:00:00:00:00:01", ip_address="192.0.2.1"
        )
        results = [
            DevicePostTablo.objects.create(
                device=device, query_type="version_check", result_data={}
            )
            for _ in range(2)
        ]
        headers = {"HTTP_X_PMYS_INTERNAL": "test", "HTTP_X_PMYS_USER": "fixture-admin"}
        with patch.dict(os.environ, PMYS_INTERNAL_TOKEN="test"):
            for message in ("silindi", "zaten kaldırılmış"):
                response = self.client.delete(
                    f"/api/posture-results/delete/{results[0].pk}/", **headers
                )
                self.assertEqual(response.status_code, 200)
                self.assertIn(message, response.json()["message"])
        self.assertEqual(
            list(DevicePostTablo.objects.values_list("pk", flat=True)), [results[1].pk]
        )
