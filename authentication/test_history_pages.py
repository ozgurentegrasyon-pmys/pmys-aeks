import os
import re
from html import unescape
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from authentication.models import LogYonetimi, Notification, User
from authentication.models.device_post_tablo import DevicePostTablo


class HistoryPageTests(TestCase):
    def setUp(self):
        token = patch.dict(os.environ, PMYS_INTERNAL_TOKEN="history-fixture")
        token.start()
        self.addCleanup(token.stop)
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL="history-fixture", HTTP_X_PMYS_USER="tester"
        )

    def check_pages(self, model, view, key, create, count, query=None):
        model.objects.all().delete()
        model.objects.bulk_create([create() for _ in range(count + 1)])
        expected = set(model.objects.values_list("pk", flat=True))
        initial = self.client.get(view, query or {})
        first = {entry.pk for entry in initial.context[key]}
        self.assertEqual(len(first), count)
        href = re.search(r'href="(\?page=2[^"]*)"', initial.content.decode())
        self.assertIsNotNone(href)
        newer = create()
        newer.save()
        second = self.client.get(view + unescape(href[1]))
        remaining = {entry.pk for entry in second.context[key]}
        self.assertEqual(remaining, expected - first)
        if query:
            self.assertEqual(second.context["query"], query["q"])
        updated = self.client.get(view, query or {})
        self.assertIn(newer.pk, [entry.pk for entry in updated.context[key]])

    def test_notifications(self):
        self.check_pages(
            Notification,
            "/notifications/",
            "notifications",
            lambda: Notification(message="Test", type="other"),
            30,
        )

    def test_filtered_logs(self):
        self.check_pages(
            LogYonetimi,
            "/log_yonetimi/",
            "logs",
            lambda: LogYonetimi(
                action_type="Kayıt", message="Özet + Sayım", action_time=timezone.now()
            ),
            30,
            {"q": "Özet + Sayım"},
        )

    def test_posture_results(self):
        device = User.objects.create(
            hostname="fixture", mac_address="02:00:00:00:00:01", ip_address="192.0.2.1"
        )
        self.check_pages(
            DevicePostTablo,
            "/device-posturing/",
            "posture_results",
            lambda: DevicePostTablo(device=device, query_type="version_check", result_data={}),
            200,
        )
