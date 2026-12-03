from django.db import models
from .base import User


class Suggestion(models.Model):
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        help_text="Önerinin ilişkili olduğu kullanıcı.",
    )
    mac_address = models.CharField(max_length=17, null=True, blank=True, verbose_name="MAC Adresi")
    suggestion_text = models.TextField(verbose_name="Öneri Metni")
    suggestion_type = models.CharField(
        max_length=50,
        verbose_name="Öneri Tipi",
        choices=[
            ("threat_unresolved", "Çözülmemiş Tehdit"),
            ("admin_privileges", "Yönetici Yetkisi Kontrolü"),
            ("quarantine_issue", "Karantina Sorunu"),
            ("inactive_device", "Pasif Cihaz"),
            ("certificate_issue", "Sertifika Sorunu"),
            ("hardware_mismatch", "Donanım Uyuşmazlığı"),
        ],
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Oluşturulma Tarihi")
    is_dismissed = models.BooleanField(default=False, verbose_name="Yoksayıldı mı?")

    class Meta:
        db_table = "suggestions"
        verbose_name = "Yönetici Önerisi"
        verbose_name_plural = "Yönetici Önerileri"
        ordering = ["-created_at"]

    def __str__(self):
        return f"Öneri ({self.mac_address}): {self.suggestion_text[:50]}..."
