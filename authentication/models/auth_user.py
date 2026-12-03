from django.db import models


class AuthenticationUser(models.Model):
    device_unique_id = models.CharField(
        max_length=255, unique=True, verbose_name="Cihaz Benzersiz Kimliği"
    )
    certificate_revocation_status = models.CharField(
        max_length=10,
        choices=[("valid", "Geçerli"), ("revoked", "İptal Edildi"), ("pending", "Beklemede")],
        default="pending",
        verbose_name="Sertifika İptal Durumu",
    )
    last_seen = models.DateTimeField(null=True, blank=True, verbose_name="Son Görülme Zamanı")
    device_manufacturer = models.CharField(
        max_length=100, blank=True, null=True, verbose_name="Cihaz Üreticisi"
    )
    device_model = models.CharField(
        max_length=100, blank=True, null=True, verbose_name="Cihaz Modeli"
    )

    class Meta:
        db_table = "authentication_user"
        verbose_name = "Kimlik Doğrulama Cihazı"
        verbose_name_plural = "Kimlik Doğrulama Cihazları"

    def __str__(self):
        return self.device_unique_id
