import os
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from authentication.models.base import User
from authentication.models.device_post_tablo import DevicePostTablo


class PostureHistoryTests(TestCase):
    def test_page_boundary_tied_dates_and_read_only_history(self):
        device = User.objects.create(hostname="fixture", mac_address="02:00:00:00:00:01", ip_address="192.0.2.1")
        headers = {"HTTP_X_PMYS_INTERNAL": "test", "HTTP_X_PMYS_USER": "fixture-admin"}
        with patch.dict(os.environ, PMYS_INTERNAL_TOKEN="test"):
            for amount in (0, 200, 201):
                if amount:
                    missing = amount - DevicePostTablo.objects.count()
                    DevicePostTablo.objects.bulk_create([
                        DevicePostTablo(device=device, query_type="version_check", result_data={})
                        for _ in range(missing)
                    ])
                    DevicePostTablo.objects.update(timestamp=timezone.now())
                view = self.client.get("/device-posturing/", **headers)
                page = view.context["posture_results"]
                self.assertEqual(len(page), min(200, amount))
                self.assertEqual(page.has_next(), amount == 201)
            self.assertContains(view, "?page=2")
            self.assertEqual(page[0].pk, DevicePostTablo.objects.latest("pk").pk)
            older = self.client.get("/device-posturing/?page=2", **headers)
            self.assertEqual([x.pk for x in older.context["posture_results"]], [DevicePostTablo.objects.earliest("pk").pk])
            self.assertEqual(DevicePostTablo.objects.count(), 201)
