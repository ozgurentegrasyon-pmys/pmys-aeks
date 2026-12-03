from django.db import models
from authentication.models.base import User


class DevicePostTablo(models.Model):
    device = models.ForeignKey(User, on_delete=models.CASCADE, related_name="posture_results")
    query_type = models.CharField(
        max_length=50, help_text="Sorgu türü (örneğin: 'firewall', 'version', 'app')"
    )
    query_param = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        help_text="Sorgu parametresi (örneğin: 'VLC' veya 'nginx')",
    )
    result_data = models.JSONField(help_text="Ajanın döndüğü JSON verisi")
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.device.hostname} - {self.query_type} - {self.timestamp}"

    class Meta:
        verbose_name = "Cihaz Postürleme Sonucu"
        verbose_name_plural = "Cihaz Postürleme Sonuçları"
        ordering = ["-timestamp"]
