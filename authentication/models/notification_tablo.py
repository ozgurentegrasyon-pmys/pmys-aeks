from django.db import models
from .base import User, Pending
from .oneri_tablo import Suggestion
from .tehdit_tablo import Threat


class Notification(models.Model):
    TYPE_CHOICES = (
        ("new_device", "Yeni Cihaz Bağlantısı"),
        ("threat_detected", "Tehdit Algılandı"),
        ("device_approved", "Cihaz Onaylandı"),
        ("device_denied", "Cihaz Reddedildi"),
        ("new_suggestion", "Yeni Öneri"),
        ("other", "Diğer"),
    )
    type = models.CharField(max_length=50, choices=TYPE_CHOICES, verbose_name="Bildirim Türü")
    message = models.TextField(verbose_name="Bildirim Mesajı")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Oluşturulma Tarihi")
    is_read = models.BooleanField(default=False, verbose_name="Okundu Bilgisi")
    user = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, verbose_name="İlgili Kullanıcı"
    )
    pending_device = models.ForeignKey(
        Pending,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        verbose_name="İlgili Cihaz (Bekleyen)",
    )
    threat = models.ForeignKey(
        Threat, on_delete=models.SET_NULL, null=True, blank=True, verbose_name="İlgili Tehdit"
    )
    suggestion = models.ForeignKey(
        Suggestion, on_delete=models.SET_NULL, null=True, blank=True, verbose_name="İlgili Öneri"
    )

    class Meta:
        verbose_name = "Bildirim"
        verbose_name_plural = "Bildirimler"
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.get_type_display()}] - {self.message[:50]}..."
