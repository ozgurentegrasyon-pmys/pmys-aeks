from django.db import models
from authentication.models.base import User


class Threat(models.Model):
    THREAT_LEVEL_CHOICES = (
        ("low", "Düşük"),
        ("medium", "Orta"),
        ("high", "Yüksek"),
        ("critical", "Kritik"),
    )
    THREAT_TYPE_CHOICES = (
        ("integrity", "Bütünlük İhlali"),
        ("scan", "Ağ Taraması"),
        ("malware", "Zararlı Yazılım"),
        ("anomaly", "Anormal Davranış"),
        ("unknown", "Bilinmeyen"),
    )
    user = models.ForeignKey(
        User, on_delete=models.CASCADE, null=True, blank=True, verbose_name="İlgili Cihaz"
    )
    mac_address = models.CharField(max_length=17, verbose_name="MAC Adresi", db_index=True)
    threat_reason = models.TextField(verbose_name="Tehdit Nedeni")
    threat_level = models.CharField(
        max_length=10, choices=THREAT_LEVEL_CHOICES, default="low", verbose_name="Tehdit Seviyesi"
    )
    threat_type = models.CharField(
        max_length=20, choices=THREAT_TYPE_CHOICES, default="unknown", verbose_name="Tehdit Tipi"
    )
    detected_at = models.DateTimeField(auto_now_add=True, verbose_name="Tespit Tarihi")
    is_resolved = models.BooleanField(default=False, verbose_name="Çözüldü mü?")
    resolved_at = models.DateTimeField(null=True, blank=True, verbose_name="Çözülme Tarihi")
    is_archived = models.BooleanField(default=False, verbose_name="Arşivlendi mi?")
    notes = models.TextField(null=True, blank=True, verbose_name="Admin Notları")

    class Meta:
        db_table = "threats"
        verbose_name = "Tespit Edilen Tehdit"
        verbose_name_plural = "Tespit Edilen Tehditler"
        ordering = ["-detected_at"]

    def __str__(self):
        return f"{self.get_threat_type_display()} - {self.mac_address} ({self.get_threat_level_display()})"
