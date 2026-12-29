from uuid import uuid4

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase


class TaskReceiptUpgradeTests(TransactionTestCase):
    def test_previous_receipt_survives_upgrade(self):
        previous = [("pmys_integration", "0003_radius_groups")]
        current = [("pmys_integration", "0004_taskreceipt_result_digest")]
        executor = MigrationExecutor(connection)
        targets = executor.loader.graph.leaf_nodes()
        self.addCleanup(lambda: MigrationExecutor(connection).migrate(targets))
        source = executor.migrate(previous).apps.get_model("pmys_integration", "TaskReceipt")
        uid = uuid4()
        row = source.objects.create(task_id="before-upgrade", device_id=uid)
        upgraded = (
            MigrationExecutor(connection)
            .migrate(current)
            .apps.get_model("pmys_integration", "TaskReceipt")
        )
        restored = upgraded.objects.get(pk=row.pk)
        self.assertEqual((restored.task_id, restored.device_id), ("before-upgrade", uid))
        self.assertEqual(restored.received_at, row.received_at)
        self.assertIsNone(restored.result_digest)
