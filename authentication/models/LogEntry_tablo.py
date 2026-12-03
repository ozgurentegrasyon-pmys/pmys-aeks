from django.db import models
from django.utils import timezone
from django.contrib.contenttypes.models import ContentType
from django.contrib.contenttypes.fields import GenericForeignKey
from django.conf import settings


class LogYonetimi(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        verbose_name="Kullanıcı",
    )
    action_time = models.DateTimeField(default=timezone.now, verbose_name="Eylem Zamanı")
    action_type = models.CharField(max_length=100, verbose_name="Eylem Tipi")
    message = models.TextField(blank=True, verbose_name="Mesaj")
    content_type = models.ForeignKey(
        ContentType,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="authentication_log_set",
    )
    object_id = models.PositiveIntegerField(null=True, blank=True)
    content_object = GenericForeignKey("content_type", "object_id")

    class Meta:
        db_table = "log_yonetimi"
        verbose_name = "Sistem Logu"
        verbose_name_plural = "Sistem Logları"
        ordering = ["-action_time"]

    def __str__(self):
        user_info = self.user.username if self.user else "Anonim Kullanıcı"
        return (
            f"{self.action_type} - {user_info} - {self.action_time.strftime('%Y-%m-%d %H:%M:%S')}"
        )
