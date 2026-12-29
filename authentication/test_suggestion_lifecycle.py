import os
from unittest.mock import patch

from django.test import TestCase

from authentication.management.commands.generate_suggestions import refresh_suggestions
from authentication.models import Notification, Suggestion, Threat, User


class SuggestionLifecycleTests(TestCase):
    def setUp(self):
        token = patch.dict(os.environ, PMYS_INTERNAL_TOKEN="suggestion-test")
        token.start()
        self.addCleanup(token.stop)
        self.client.defaults.update(
            HTTP_X_PMYS_USER="tester", HTTP_X_PMYS_INTERNAL="suggestion-test"
        )
        self.device = User.objects.create(
            hostname="Örnek",
            mac_address="02:00:00:00:00:07",
            ip_address="192.0.2.7",
            role=3,
            device_unique_id_509X_gercerligi=True,
        )

    def incident(self):
        return Threat.objects.create(
            user=self.device, mac_address=self.device.mac_address, threat_reason="Tekrarlanan olay"
        )

    def dismiss(self):
        row = Suggestion.objects.get(is_dismissed=False)
        result = self.client.post("/suggestions/", {"action": "dismiss", "suggestion_id": row.pk})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(refresh_suggestions(), 0)
        self.assertFalse(Suggestion.objects.filter(is_dismissed=False).exists())
        return row.pk

    def test_same_message_from_a_new_incident_gets_its_own_suggestion(self):
        previous = self.incident()
        self.assertEqual(refresh_suggestions(), 1)
        old_id = self.dismiss()
        previous.is_resolved = True
        previous.save(update_fields=["is_resolved"])
        self.incident()
        self.assertEqual(refresh_suggestions(), 1)
        self.assertEqual(refresh_suggestions(), 0)
        row = Suggestion.objects.get(is_dismissed=False)
        self.assertNotEqual(row.pk, old_id)
        self.assertEqual(Notification.objects.filter(type="new_suggestion").count(), 2)
        self.assertEqual(Notification.objects.filter(suggestion=row).count(), 1)
        stale = self.client.post("/suggestions/", {"action": "dismiss", "suggestion_id": old_id})
        self.assertEqual(stale.status_code, 404)
        self.assertTrue(Suggestion.objects.filter(pk=row.pk, is_dismissed=False).exists())

    def test_certificate_issue_reappears_only_after_recovery(self):
        self.device.device_unique_id_509X_gercerligi = False
        self.device.save(update_fields=["device_unique_id_509X_gercerligi"])
        self.assertEqual(refresh_suggestions(), 1)
        old_id = self.dismiss()
        self.device.device_unique_id_509X_gercerligi = True
        self.device.save(update_fields=["device_unique_id_509X_gercerligi"])
        self.assertEqual(refresh_suggestions(), 0)
        self.assertFalse(Suggestion.objects.filter(pk=old_id).exists())
        self.device.device_unique_id_509X_gercerligi = False
        self.device.save(update_fields=["device_unique_id_509X_gercerligi"])
        self.assertEqual(refresh_suggestions(), 1)
        self.assertEqual(Suggestion.objects.filter(is_dismissed=False).count(), 1)
        self.assertEqual(Notification.objects.filter(type="new_suggestion").count(), 2)
