from django.db import models
from authentication.models.base import User


class ButunlukTablo(models.Model):
    INTEGRITY_STATUS_CHOICES = (("ok", "Sorun Yok"), ("compromised", "İhlal Tespit Edildi"))
    user = models.OneToOneField(
        User, on_delete=models.CASCADE, related_name="integrity_record", verbose_name="Kullanıcı"
    )
    mac_address = models.CharField(max_length=17, blank=True, null=True, verbose_name="MAC Adresi")
    hostname = models.CharField(max_length=255, blank=True, null=True, verbose_name="Host Adı")
    ip_address = models.GenericIPAddressField(blank=True, null=True, verbose_name="IP Adresi")
    integrity_hash = models.CharField(
        max_length=255, blank=True, null=True, verbose_name="Bütünlük Hash Değeri"
    )
    integrity_status = models.CharField(
        max_length=20,
        choices=INTEGRITY_STATUS_CHOICES,
        default="ok",
        verbose_name="Bütünlük Durumu",
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Oluşturulma Tarihi")
    updated_at = models.DateTimeField(auto_now=True, verbose_name="Güncellenme Tarihi")

    class Meta:
        verbose_name = "Bütünlük Kaydı"
        verbose_name_plural = "Bütünlük Kayıtları"

    def __str__(self):
        return f"{self.hostname or self.user.hostname} için Bütünlük Kaydı"
