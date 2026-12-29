import os
from datetime import datetime, timezone as dt_timezone
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from authentication.models import ButunlukTablo, LogYonetimi, Notification, Threat, User


class EventFilterTests(TestCase):
    def setUp(self):
        token = patch.dict(os.environ, PMYS_INTERNAL_TOKEN="events-fixture")
        token.start()
        self.addCleanup(token.stop)
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL="events-fixture", HTTP_X_PMYS_USER="tester"
        )
        self.device = User.objects.create(
            hostname="Çankaya",
            mac_address="02:00:00:00:aa:01",
            ip_address="192.0.2.32",
            role=2,
            last_seen=timezone.now(),
        )

    def event(self, **fields):
        return Threat.objects.create(
            user=self.device,
            mac_address=self.device.mac_address,
            threat_reason="Kayıt",
            **fields,
        )

    def test_dashboard_open_card_and_chart_agree_with_the_filtered_list(self):
        opened = self.event()
        closed = self.event(is_resolved=True)
        archive = self.event(is_resolved=True, is_archived=True)
        overview = self.client.get("/")
        self.assertEqual(overview.context["threat_count"], 1)
        self.assertEqual(overview.context["resolved_threats_count"], 1)
        self.assertContains(overview, "/tehdit_analiz/?status=open")
        for status, expected in (
            ("open", [opened]),
            ("resolved", [closed]),
            ("archived", [archive]),
            ("all", [closed, opened]),
            ("other", [closed, opened]),
        ):
            page = self.client.get("/tehdit_analiz/", {"status": status, "q": "cankaya"})
            self.assertEqual(list(page.context["threats"]), expected, status)

    def test_incident_terms_match_turkish_labels_and_alternate_mac_formats(self):
        opened = self.event(threat_level="critical", threat_type="integrity")
        self.event(threat_level="low", threat_type="malware", is_resolved=True)
        for query in (
            "butunluk kritik",
            "ÇANKAYA BEKLİYOR",
            "02-00-00-00-AA-01 kritik",
            "02000000aa01 kritik",
        ):
            result = self.client.get("/tehdit_analiz/", {"q": query})
            self.assertEqual(list(result.context["threats"]), [opened], query)
        result = self.client.get("/tehdit_analiz/", {"q": "zararli cozuldu"})
        self.assertEqual(len(result.context["threats"]), 1)

    def test_integrity_search_and_empty_results(self):
        self.event(threat_level="critical", threat_type="integrity")
        ButunlukTablo.objects.create(user=self.device, integrity_status="compromised")
        for value in ("02-00-00-00-AA-01", "02000000aa01"):
            page = self.client.get("/butunluk-ihlal-analiz/", {"q": value})
            self.assertEqual(len(page.context["threat_records"]), 1)
            self.assertEqual(len(page.context["integrity_records"]), 1)
        page = self.client.get("/butunluk-ihlal-analiz/", {"q": "yok"})
        self.assertContains(page, "Aramanızla eşleşen bütünlük kaydı bulunamadı.")
        self.assertContains(page, "Aramanızla eşleşen ihlal bulunamadı.")

    @timezone.override("Europe/Istanbul")
    def test_log_filter_matches_local_day_and_displayed_actor(self):
        entry = LogYonetimi.objects.create(
            action_time=datetime(2026, 1, 1, 22, 7, 10, tzinfo=dt_timezone.utc),
            action_type="Özet",
            message="Güncelleme",
        )
        for query in ("Sistem", "02.01.2026 01:07:10", "ozet 01:07", "sistem 02.01.2026"):
            result = self.client.get("/log_yonetimi/", {"q": query})
            self.assertIn(entry, list(result.context["logs"]), query)

    def test_notifications_update_only_the_requested_page(self):
        Notification.objects.all().delete()
        Notification.objects.bulk_create(
            Notification(message=f"Kayıt {i}", type="other") for i in range(33)
        )
        page = self.client.get("/notifications/")
        self.assertContains(page, 'aria-label="Sonraki"')
        ids = [item.pk for item in page.context["notifications"]]
        self.assertEqual(len(ids), 30)
        newer = Notification.objects.create(message="Son bildirim", type="other")
        result = self.client.post(
            "/notifications/mark_as_read/",
            {"notification_ids": ids},
            content_type="application/json",
        )
        self.assertEqual(result.json()["unread_count"], 4)
        newer.refresh_from_db()
        self.assertFalse(newer.is_read)

    def test_uppercase_reference_is_the_same_measurement(self):
        ButunlukTablo.objects.create(user=self.device, integrity_hash="A" * 64)
        result = self.client.post(
            "/api/butunluk-ihlali/",
            {
                "mac_address": self.device.mac_address,
                "integrity_hash": "a" * 64,
            },
            content_type="application/json",
        )
        self.assertEqual(result.status_code, 200)
        self.assertFalse(Threat.objects.exists())
        self.device.refresh_from_db()
        self.assertEqual(self.device.role, 2)

    def test_incomplete_measurement_cannot_replace_a_reference(self):
        self.device.integrity_hash = "eksik"
        self.device.role, self.device.old_role, self.device.status = 5, 2, "quarantined"
        self.device.save()
        baseline = ButunlukTablo.objects.create(
            user=self.device, integrity_hash="a" * 64, integrity_status="compromised"
        )
        threat = self.event(threat_type="integrity")
        for route in ("resolve-threat", "butunluk/resolve"):
            self.assertEqual(self.client.post(f"/api/{route}/{threat.pk}/").status_code, 409)
        self.device.refresh_from_db()
        threat.refresh_from_db()
        baseline.refresh_from_db()
        self.assertEqual(self.device.role, 5)
        self.assertFalse(threat.is_resolved)
        self.assertEqual(baseline.integrity_hash, "a" * 64)
