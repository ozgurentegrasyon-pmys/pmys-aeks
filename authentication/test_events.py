import io
import os
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from authentication.models import Notification, Pending, Suggestion, User
from authentication.models.LogEntry_tablo import LogYonetimi
from authentication.models.butunluk_tablo import ButunlukTablo
from authentication.models.tehdit_tablo import Threat
from authentication.models.todo import Todo
from pmys_integration.models import RadCheck, RadUserGroup
from pmys_integration.radius import set_device_role


class EventTests(TestCase):
    def setUp(self):
        self.token = patch.dict(os.environ, PMYS_INTERNAL_TOKEN="aeks-events-test")
        self.token.start()
        self.addCleanup(self.token.stop)
        self.client.defaults.update(
            HTTP_X_PMYS_USER="operator", HTTP_X_PMYS_INTERNAL="aeks-events-test"
        )
        self.device = User.objects.create(
            hostname="İşlem-Ölçüm",
            mac_address="02:00:00:00:00:21",
            ip_address="192.0.2.21",
            role=2,
            device_unique_id_509X_gercerligi=True,
        )
        set_device_role(self.device.mac_address, 2)

    def post(self, path, body=None):
        return self.client.post(path, {} if body is None else body, content_type="application/json")

    def report(self, value):
        return self.post(
            "/api/butunluk-ihlali/",
            {
                "mac_address": self.device.mac_address,
                "integrity_hash": value,
            },
        )

    def event(self, kind="malware", reason="İhlal"):
        return Threat.objects.create(
            user=self.device,
            mac_address=self.device.mac_address,
            threat_type=kind,
            threat_reason=reason,
        )

    def check_device(self, role, status, group):
        self.device.refresh_from_db()
        self.assertEqual((self.device.role, self.device.status), (role, status))
        self.assertEqual(RadCheck.objects.get().username, group)

    def test_both_views_resolve_to_the_same_role_and_digest(self):
        self.assertEqual(self.report("a" * 64).status_code, 201)
        for digest, action in (("b", "butunluk/resolve"), ("c", "resolve-threat")):
            RadUserGroup.objects.create(
                username=self.device.mac_address.replace(":", "-"), groupname="legacy"
            )
            for _ in range(2):
                self.assertEqual(self.report(digest * 64).status_code, 403)
            self.assertFalse(RadUserGroup.objects.exists())
            record = Threat.objects.get(is_resolved=False)
            self.check_device(5, "quarantined", "KARAN")
            self.assertEqual(self.device.old_role, 2)
            self.assertEqual(self.post(f"/api/{action}/{record.pk}/").status_code, 200)
            self.check_device(2, "active", "PERSONEL")
            self.assertIsNone(self.device.old_role)
            baseline = ButunlukTablo.objects.get()
            self.assertEqual(
                (baseline.integrity_hash, baseline.integrity_status), (digest * 64, "ok")
            )
            record.refresh_from_db()
            closed = record.resolved_at
            count = LogYonetimi.objects.count()
            self.assertEqual(self.post(f"/api/{action}/{record.pk}/").status_code, 200)
            record.refresh_from_db()
            self.assertEqual(record.resolved_at, closed)
            self.assertEqual(LogYonetimi.objects.count(), count)

    def test_active_and_revoked_incidents_do_not_restore_access(self):
        self.report("a" * 64)
        self.report("b" * 64)
        violation = Threat.objects.get()
        other = self.event()
        self.assertEqual(self.post(f"/api/resolve-threat/{violation.pk}/").status_code, 200)
        self.check_device(5, "quarantined", "KARAN")
        self.device.status = "revoked_cert"
        self.device.save()
        self.assertEqual(self.post(f"/api/resolve-threat/{other.pk}/").status_code, 200)
        self.check_device(5, "revoked_cert", "KARAN")

    def test_last_open_incident_controls_release(self):
        self.report("a" * 64)
        self.report("b" * 64)
        original = Threat.objects.get()
        other = self.event()
        self.post(f"/api/resolve-threat/{other.pk}/")
        self.check_device(5, "quarantined", "KARAN")
        self.assertEqual(self.report("a" * 64).status_code, 403)
        self.assertEqual(ButunlukTablo.objects.get().integrity_status, "compromised")
        self.post(f"/api/resolve-threat/{original.pk}/")
        self.check_device(2, "active", "PERSONEL")
        self.assertEqual(ButunlukTablo.objects.get().integrity_hash, "a" * 64)

    def test_certificate_review_cannot_be_skipped(self):
        self.report("a" * 64)
        self.report("b" * 64)
        record = Threat.objects.get()
        Pending.objects.create(
            mac_address=self.device.mac_address,
            is_device_known_in_db=True,
            status="awaiting_admin_approval",
        )
        for path in ("resolve-threat", "butunluk/resolve"):
            self.assertEqual(self.post(f"/api/{path}/{record.pk}/").status_code, 409)
        self.check_device(5, "quarantined", "KARAN")
        record.refresh_from_db()
        self.assertFalse(record.is_resolved)

    def test_integrity_actions_obey_type_and_state(self):
        for action in ("resolve-threat", "archive-threat", "butunluk/resolve", "butunluk/delete"):
            self.assertEqual(self.post(f"/api/{action}/16623/").status_code, 404)
        item = self.event()
        self.assertEqual(self.post(f"/api/butunluk/resolve/{item.pk}/").status_code, 404)
        self.assertEqual(self.post(f"/api/archive-threat/{item.pk}/").status_code, 409)
        self.assertEqual(self.post(f"/api/resolve-threat/{item.pk}/").status_code, 200)
        for _ in range(2):
            self.assertEqual(self.post(f"/api/archive-threat/{item.pk}/").status_code, 200)
        self.assertEqual(LogYonetimi.objects.filter(action_type="Tehdit Arşivlendi").count(), 1)
        self.assertNotContains(self.client.get("/tehdit_analiz/"), "İşlem-Ölçüm")
        violation = self.event("integrity")
        self.assertEqual(self.post(f"/api/butunluk/delete/{violation.pk}/").status_code, 409)
        self.assertTrue(Threat.objects.filter(pk=violation.pk).exists())

    def test_unregistered_device_incident_can_be_closed_without_authorizing_it(self):
        data = {"mac_address": "02:00:00:00:00:24", "integrity_hash": "c" * 64}
        for _ in range(2):
            self.assertEqual(self.post("/api/butunluk-ihlali/", data).status_code, 404)
        record = Threat.objects.get()
        self.assertEqual(self.post(f"/api/butunluk/resolve/{record.pk}/").status_code, 200)
        self.assertEqual(self.post(f"/api/butunluk/delete/{record.pk}/").status_code, 200)
        self.assertEqual(User.objects.count(), 1)
        self.check_device(2, "active", "PERSONEL")

    def test_unusable_integrity_reports_never_create_a_reference(self):
        for data in (
            [],
            {"mac_address": 3},
            {"mac_address": self.device.mac_address, "integrity_hash": []},
            {"mac_address": self.device.mac_address, "integrity_hash": "bilinmiyor"},
            {"mac_address": "nonexistent", "integrity_hash": "b" * 64},
            {"mac_address": self.device.mac_address, "integrity_hash": "b" * 65},
        ):
            self.assertEqual(self.post("/api/butunluk-ihlali/", data).status_code, 400)
        self.assertFalse(ButunlukTablo.objects.exists())

    def test_jobs_accept_only_nonempty_text_and_boolean_state(self):
        for body in ([], {"content": "  "}, {"content": [3]}, {"content": 14}):
            self.assertEqual(self.post("/add-todo/", body).status_code, 400)
        reply = self.post("/add-todo/", {"content": "  Günlükleri incele  "})
        self.assertEqual(reply.status_code, 201)
        task = Todo.objects.get()
        self.assertEqual(task.content, "Günlükleri incele")
        path = f"/update-todo/{task.pk}/"
        for body in ([], {}, {"is_completed": "false"}, {"content": None}, {"content": " "}):
            self.assertEqual(
                self.client.put(path, body, content_type="application/json").status_code, 400
            )
        updated = self.client.put(path, {"is_completed": True}, content_type="application/json")
        self.assertTrue(updated.json()["is_completed"])
        self.assertEqual(self.client.delete(f"/delete-todo/{task.pk}/").status_code, 200)
        self.assertFalse(Todo.objects.exists())

    def test_suggestions_are_current_deduplicated_and_dismissible(self):
        self.device.role = 3
        self.device.save(update_fields=["role"])
        entries = [self.event(reason=reason) for reason in ("Bir", "İki")]
        call_command("generate_suggestions", stdout=io.StringIO())
        item = Suggestion.objects.get()
        self.assertEqual(Notification.objects.filter(suggestion=item).count(), 1)
        self.post(f"/api/resolve-threat/{entries[1].pk}/")
        self.assertEqual(self.client.post("/suggestions/", {"action": "refresh"}).status_code, 200)
        item.refresh_from_db()
        self.assertIn("Bir", item.suggestion_text)
        self.assertNotIn("İki", item.suggestion_text)
        response = self.client.post(
            "/suggestions/", {"action": "dismiss", "suggestion_id": item.pk}
        )
        self.assertTrue(response.json()["success"])
        call_command("generate_suggestions", stdout=io.StringIO())
        self.assertFalse(Suggestion.objects.filter(is_dismissed=False).exists())
        for data in (
            {},
            {"action": "dismiss", "suggestion_id": "xyz"},
            {"action": "dismiss", "suggestion_id": "9" * 24},
        ):
            self.assertEqual(self.client.post("/suggestions/", data).status_code, 400)

    def test_logs_and_incidents_search_across_pages_and_turkish_letters(self):
        stamp = timezone.now()
        for i in range(62):
            LogYonetimi.objects.create(
                action_type="Güncelleme", action_time=stamp, message=f"İşlem Ölçüm {i}"
            )
        expected = list(LogYonetimi.objects.order_by("-pk").values_list("pk", flat=True))
        pages = []
        for n in range(1, 4):
            response = self.client.get("/log_yonetimi/", {"q": "islem olcum", "page": n})
            pages.extend(item.pk for item in response.context["logs"])
        self.assertEqual(pages, expected)
        self.event("integrity")
        for path in ("/tehdit_analiz/", "/butunluk-ihlal-analiz/"):
            self.assertContains(self.client.get(path, {"q": "olcum"}), self.device.hostname)

    def test_notifications_keep_newer_items_unread(self):
        first = Notification.objects.create(message="Birinci")
        second = Notification.objects.create(message="İkinci")
        self.assertEqual(self.client.get("/api/notifications/count/").json()["unread_count"], 2)
        reply = self.post("/notifications/mark_as_read/", {"notification_ids": [str(first.pk)]})
        self.assertEqual(reply.json()["unread_count"], 1)
        self.assertEqual(
            [
                r["id"]
                for r in self.client.get("/api/notifications/get_new/").json()["notifications"]
            ],
            [second.pk],
        )
