import os
from unittest.mock import patch

from django.test import TestCase

from authentication.models.todo import Todo


class GatewayPathTests(TestCase):
    def setUp(self):
        token = patch.dict(os.environ, PMYS_INTERNAL_TOKEN="test-gateway")
        token.start()
        self.addCleanup(token.stop)
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL="test-gateway", HTTP_X_PMYS_USER="tester")

    def test_filter_paths_are_preserved_when_the_form_is_submitted_again(self):
        for prefix in ("/apps/aeks", "/api/modules/aeks"):
            for text in ("/reports/Şubat", "/api/", "/devices/7"):
                with self.subTest(prefix=prefix, text=text):
                    page = self.client.get("/devices/", {"q": text}, HTTP_X_FORWARDED_PREFIX=prefix)
                    self.assertContains(page, f'value="{text}"')
                    self.assertContains(page, f'action="{prefix}/devices/"')

    def test_dashboard_links_and_literal_paths_are_kept_separate(self):
        Todo.objects.create(content='"/logs/ekip" ve "/reports/hafta"')
        for prefix in ("/apps/aeks", "/api/modules/aeks"):
            with self.subTest(prefix=prefix):
                page = self.client.get("/", HTTP_X_FORWARDED_PREFIX=prefix)
                self.assertContains(page, "&quot;/logs/ekip&quot; ve &quot;/reports/hafta&quot;")
                for name in ("add-todo", "update-todo", "delete-todo"):
                    self.assertContains(page, f"{prefix}/{name}/")
