from django.db import models


class TaskReceipt(models.Model):
    task_id = models.CharField(max_length=128, unique=True)
    device_id = models.UUIDField()
    received_at = models.DateTimeField(auto_now_add=True)
    result_digest = models.CharField(max_length=64, null=True, editable=False)


class RadCheck(models.Model):
    username = models.CharField(max_length=64, db_index=True)
    attribute = models.CharField(max_length=64)
    op = models.CharField(max_length=2, default="==")
    value = models.CharField(max_length=253)

    class Meta:
        db_table = "radcheck"


class RadUserGroup(models.Model):
    username = models.CharField(max_length=64, db_index=True)
    groupname = models.CharField(max_length=64)
    priority = models.IntegerField(default=1, db_default=1)

    class Meta:
        db_table = "radusergroup"


class RadGroupReply(models.Model):
    groupname = models.CharField(max_length=64, db_index=True)
    attribute = models.CharField(max_length=64)
    op = models.CharField(max_length=2, default=":=")
    value = models.CharField(max_length=253)

    class Meta:
        db_table = "radgroupreply"
