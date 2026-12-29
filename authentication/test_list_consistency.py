import os
from datetime import datetime, timezone as utc
from unittest.mock import patch
from uuid import uuid4

from django.test import TestCase
from django.utils import timezone

from authentication.models import ButunlukTablo, LogYonetimi, Threat, User


class ListConsistencyTests(TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PMYS_INTERNAL_TOKEN="aeks-local"))
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL="aeks-local", HTTP_X_PMYS_USER="tester")
        self.device = User.objects.create(
            hostname="Gölbaşı Îmalât",
            ip_address="2001:db8::17",
            mac_address="02:ca:fe:00:10:ff",
            pmys_device_id=uuid4(),
            status="anonymous_registered",
            last_seen=timezone.now(),
        )

    def test_alternate_addresses_and_device_id_are_searchable_in_all_lists(self):
        for path in (
            "/devices/",
            "/devices/all/",
            "/devices/online/",
            "/devices/anonymous/",
            "/forum_auth_yetki/",
        ):
            for term in (
                "02CA.FE00.10FF",
                "2001:0db8:0:0:0:0:0:17",
                str(self.device.pmys_device_id),
                self.device.pmys_device_id.hex,
            ):
                with self.subTest(path=path, term=term):
                    page = self.client.get(path, {"q": "golbasi " + term})
                    self.assertContains(page, self.device.hostname)

    def test_compact_mac_in_old_records_accepts_formatted_search(self):
        address = "02CAFE0010FF"
        User.objects.filter(pk=self.device.pk).update(mac_address=address)
        threat = Threat.objects.create(user=self.device, mac_address=address, threat_reason="Örnek")
        value = "02:ca:fe:00:10:ff"
        self.assertContains(self.client.get("/devices/", {"q": value}), self.device.hostname)
        self.assertEqual(
            list(self.client.get("/tehdit_analiz/", {"q": value}).context["threats"]), [threat]
        )

    def test_online_details_match_the_real_status(self):
        for status, label in (
            ("quarantined", "Karantina"),
            ("anonymous_registered", "Anonim Kayıtlı"),
            ("threat_detected", "Tehdit Algılandı"),
            ("integrity_compromised", "Bütünlük İhlali"),
            ("revoked_cert", "Sertifika İptal Edildi"),
            ("active", "Aktif"),
        ):
            User.objects.filter(pk=self.device.pk).update(status=status)
            with self.subTest(status=status):
                page = self.client.get("/devices/online/")
                self.assertContains(page, "Çevrimiçi")
                self.assertContains(page, label)
                self.assertNotContains(page, "> Kayıtlı Cihaz")

    def test_unknown_filter_is_reset_to_all(self):
        page = self.client.get("/devices/all/", {"status": "süresi-doldu"})
        self.assertEqual(page.context["selected_status"], "all")
        self.assertEqual(list(page.context["devices"]), [self.device])

    def test_no_matches_are_not_reported_as_an_empty_inventory(self):
        for path in ("/devices/online/", "/devices/anonymous/", "/forum_auth_yetki/"):
            with self.subTest(path=path):
                self.assertContains(
                    self.client.get(path, {"q": "başka-bir-cihaz"}), "Aramanızla eşleşen"
                )

    def test_events_and_integrity_match_the_same_terms_as_devices(self):
        threat = Threat.objects.create(
            user=self.device,
            mac_address=self.device.mac_address,
            threat_type="integrity",
            threat_reason="Örnek",
        )
        check = ButunlukTablo.objects.create(user=self.device)
        for term in ("imalat", "02ca.fe00.10ff", "2001:db8:0:0::17"):
            with self.subTest(term=term):
                page = self.client.get("/butunluk-ihlal-analiz/", {"q": term})
                self.assertEqual(list(page.context["threat_records"]), [threat])
                self.assertEqual(list(page.context["integrity_records"]), [check])

    @timezone.override("Europe/Istanbul")
    def test_log_time_matches_only_the_displayed_timezone(self):
        rows = [
            LogYonetimi.objects.create(
                action_time=datetime(2026, 3, 1, hour, 7, 46, 800000, tzinfo=utc.utc),
                message="Deneme",
                action_type="Kayıt",
            )
            for hour in (19, 22)
        ]
        for value, expected in (
            ("22:07:46", rows[:1]),
            ("01:07:46", rows[1:]),
            ("19:07:46", []),
            ("2026-03-02", rows[1:]),
            ("02.03.2026 01:07", rows[1:]),
        ):
            with self.subTest(value=value):
                page = self.client.get("/log_yonetimi/", {"q": value})
                self.assertEqual(list(page.context["logs"]), expected)
