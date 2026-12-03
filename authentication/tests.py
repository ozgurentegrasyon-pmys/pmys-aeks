from django.test import TestCase

import json
from django.test import RequestFactory
from .models import Notification
from .views.notifications import mark_notifications_as_read


class NotificationReadTests(TestCase):
    def mark(self, body):
        request = RequestFactory().post("/", data=json.dumps(body), content_type="application/json")
        return mark_notifications_as_read(request)

    def test_accepts_browser_ids_and_is_idempotent(self):
        item = Notification.objects.create(message="Deneme")
        for _ in range(2):
            self.assertEqual(self.mark({"notification_ids": [str(item.pk)]}).status_code, 200)
        item.refresh_from_db()
        self.assertTrue(item.is_read)

    def test_invalid_batch_leaves_all_items_unread(self):
        item = Notification.objects.create(message="Deneme")
        for body in [
            [],
            {},
            {"notification_ids": str(item.pk)},
            {"notification_ids": [item.pk, "invalid"]},
        ]:
            with self.subTest(body=body):
                self.assertEqual(self.mark(body).status_code, 400)
        item.refresh_from_db()
        self.assertFalse(item.is_read)
