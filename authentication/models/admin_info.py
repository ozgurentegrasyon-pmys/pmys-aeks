from django.db import models
from django.contrib.auth.hashers import make_password, check_password


class AdminUserInfo(models.Model):
    username = models.CharField(
        max_length=100, default="Admin", unique=True, verbose_name="Yönetici Kullanıcı Adı"
    )
    password_hash = models.CharField(
        max_length=128, blank=True, null=True, verbose_name="Şifre Hash"
    )
    ap_ip = models.GenericIPAddressField(
        protocol="IPv4", blank=True, null=True, verbose_name="Erişim Noktası (AP) IP Adresi"
    )
    firewall_ip = models.GenericIPAddressField(
        protocol="IPv4", blank=True, null=True, verbose_name="Güvenlik Duvarı (Firewall) IP Adresi"
    )
    coa_port = models.IntegerField(
        blank=True, null=True, verbose_name="CoA (Change of Authorization) Portu"
    )
    switch_ip = models.GenericIPAddressField(
        protocol="IPv4", blank=True, null=True, verbose_name="Anahtar (Switch) IP Adresi"
    )
    shared_secret_key = models.CharField(
        max_length=255, blank=True, null=True, verbose_name="Paylaşılan Gizli Anahtar (RADIUS/CoA)"
    )

    network_revision = models.PositiveBigIntegerField(default=0)

    class Meta:
        db_table = "admin_user_info"
        verbose_name = "Yönetici Bilgisi"
        verbose_name_plural = "Yönetici Bilgileri"

    def __str__(self):
        return self.username

    def set_password(self, raw_password):
        self.password_hash = make_password(raw_password)
        self.save(update_fields=None if self._state.adding else ["password_hash"])

    def check_password(self, raw_password):
        if not self.password_hash:
            return False
        return check_password(raw_password, self.password_hash)

    def remove_password(self):
        self.password_hash = None
        self.save(update_fields=None if self._state.adding else ["password_hash"])

    def has_password(self):
        return self.password_hash is not None and self.password_hash != ""


class ScreenLock(models.Model):
    session_key = models.CharField(max_length=64, primary_key=True)
    locked_at = models.DateTimeField(auto_now_add=True, db_index=True)
