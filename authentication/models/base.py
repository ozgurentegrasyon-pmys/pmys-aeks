from django.db import models
from django.utils import timezone
import datetime


class User(models.Model):
    ONLINE_WINDOW = datetime.timedelta(minutes=16)
    pmys_device_id = models.UUIDField(null=True, blank=True, unique=True)
    ip_address = models.CharField(max_length=50)
    hostname = models.TextField()
    mac_address = models.CharField(max_length=17)
    tpm_ek_key = models.TextField(null=True, blank=True, verbose_name="TPM Endorsement Key")
    bios_uuid = models.CharField(max_length=50, null=True, blank=True)
    baseboard_serial = models.CharField(max_length=50, null=True, blank=True)
    disk_serial = models.CharField(max_length=50, null=True, blank=True)
    cpu_model = models.TextField(null=True, blank=True)
    device_unique_id = models.CharField(max_length=64, unique=True, null=True, blank=True)
    device_unique_id_509X = models.TextField(
        null=True, blank=True, verbose_name="Cihaz Kimlik Sertifikası (X.509)"
    )
    device_unique_id_509X_gercerligi = models.BooleanField(
        default=False, verbose_name="Cihaz Kimlik X.509 Geçerliliği"
    )
    guvenlik_durumu_puani = models.FloatField(default=0.0, verbose_name="Güvenlik Durumu Puanı")
    last_seen = models.DateTimeField(null=True, blank=True)
    registered_at = models.DateTimeField(auto_now_add=True)
    certificate_serial_number = models.CharField(max_length=64, unique=True, null=True, blank=True)
    certificate_thumbprint = models.CharField(max_length=64, unique=True, null=True, blank=True)
    certificate_revocation_status = models.CharField(max_length=20, default="valid")
    ca_certificate_pem = models.TextField(null=True, blank=True)
    device_manufacturer = models.CharField(
        max_length=100, blank=True, null=True, verbose_name="Cihaz Üreticisi"
    )
    device_model = models.CharField(
        max_length=100, blank=True, null=True, verbose_name="Cihaz Modeli"
    )
    integrity_hash = models.CharField(
        max_length=64, null=True, blank=True, verbose_name="Dosya Bütünlüğü Hash'i"
    )
    old_role = models.PositiveSmallIntegerField(null=True, blank=True, verbose_name="Eski Rol")
    USER_STATUS_CHOICES = [
        ("active", "Aktif"),
        ("anonymous_registered", "Anonim Kayıtlı"),
        ("threat_detected", "Tehdit Algılandı"),
        ("integrity_compromised", "Bütünlük İhlali"),
        ("revoked_cert", "Sertifika İptal Edildi"),
    ]
    status = models.CharField(
        max_length=50, choices=USER_STATUS_CHOICES, default="active", verbose_name="Cihaz Durumu"
    )
    threat_reason = models.TextField(null=True, blank=True, verbose_name="Tehdit/İhlal Nedeni")
    ROLE_CHOICES_ACCES_AUTH_1_5 = [
        (1, "Admin (MGMT VLAN 13)"),
        (2, "Personnel (VLAN 10)"),
        (3, "Guest (VLAN 11)"),
        (4, "IoT (VLAN 12)"),
        (5, "Quarantine (KARAN VLAN 20)"),
    ]
    vlan_id = models.PositiveSmallIntegerField(
        null=True, blank=True, verbose_name="Atanan VLAN ID (RADIUS Grubundan Gelir)"
    )
    role = models.PositiveSmallIntegerField(
        choices=ROLE_CHOICES_ACCES_AUTH_1_5, default=3, verbose_name="Cihaz Rolü"
    )

    def get_radius_group_name(self):
        ROLE_TO_GROUP = {1: "MGMT", 2: "PERSONEL", 3: "MISAFIR", 4: "IOT", 5: "KARAN"}
        return ROLE_TO_GROUP.get(self.role, "KARAN")

    class Meta:
        db_table = "users"
        verbose_name = "Kayıtlı Cihaz"
        verbose_name_plural = "Kayıtlı Cihazlar"

    def __str__(self):
        return self.hostname

    @property
    def is_online(self):
        if self.last_seen:
            online_threshold = timezone.now() - self.ONLINE_WINDOW
            return self.last_seen >= online_threshold
        return False

    def has_connected_before(self):
        return self.last_seen is not None

    def get_security_score(self):
        score = 0
        if self.tpm_ek_key:
            score += 1.0
        if self.device_unique_id_509X_gercerligi:
            score += 0.5
        if self.device_unique_id:
            score += 2.0
        if self.last_seen and timezone.now() - self.last_seen < datetime.timedelta(days=8):
            score += 1.5
        return score


class Pending(models.Model):
    REVIEW_STATUSES = ("awaiting_admin_approval", "threat", "anonymous", "integrity_compromised")
    pmys_device_id = models.UUIDField(null=True, blank=True, unique=True)
    ip_address = models.CharField(max_length=50, null=True, blank=True)
    hostname = models.TextField(null=True, blank=True)
    mac_address = models.CharField(max_length=17, null=True, blank=True)
    tpm_ek_key = models.TextField(null=True, blank=True)
    bios_uuid = models.CharField(max_length=50, null=True, blank=True)
    baseboard_serial = models.CharField(max_length=50, null=True, blank=True)
    disk_serial = models.CharField(max_length=50, null=True, blank=True)
    cpu_model = models.TextField(null=True, blank=True)
    device_unique_id = models.CharField(max_length=64, null=True, blank=True)
    device_unique_id_509X = models.TextField(
        null=True, blank=True, verbose_name="Cihaz Kimlik Sertifikası (X.509)"
    )
    integrity_hash = models.CharField(
        max_length=64, null=True, blank=True, verbose_name="Dosya Bütünlüğü Hash'i"
    )
    system_time = models.DateTimeField(auto_now_add=True)
    certificate_serial_number = models.CharField(max_length=64, null=True, blank=True)
    certificate_thumbprint = models.CharField(max_length=64, null=True, blank=True)
    ca_certificate_pem = models.TextField(null=True, blank=True)
    device_manufacturer = models.CharField(
        max_length=100, blank=True, null=True, verbose_name="Cihaz Üreticisi"
    )
    device_model = models.CharField(
        max_length=100, blank=True, null=True, verbose_name="Cihaz Modeli"
    )
    freeradius_cert_valid = models.BooleanField(default=False)
    freeradius_cert_check_message = models.CharField(max_length=500, blank=True, null=True)
    is_device_known_in_db = models.BooleanField(default=False)
    is_tpm_present = models.BooleanField(default=False)
    is_tpm_cert_509_valid = models.BooleanField(default=False)
    tpm_cert_validation_message = models.CharField(max_length=500, blank=True, null=True)
    is_unique_id_present = models.BooleanField(default=False)
    is_unique_id_cert_509_valid = models.BooleanField(default=False)
    unique_id_cert_validation_message = models.CharField(max_length=500, blank=True, null=True)
    STATUS_CHOICES = [
        ("awaiting_admin_approval", "Yönetici Onayı Bekleniyor"),
        ("approved", "Onaylandı"),
        ("rejected", "Reddedildi"),
        ("threat", "Tehdit (TPM Değişikliği)"),
        ("anonymous", "Anonim (Kayıtlı Değil)"),
        ("integrity_compromised", "Bütünlük Bozuldu (Diğer Donanım Değişiklikleri)"),
    ]
    status = models.CharField(
        max_length=50, choices=STATUS_CHOICES, default="awaiting_admin_approval"
    )
    approval_notes = models.TextField(null=True, blank=True, verbose_name="Onay Notları")
    threat_reason = models.TextField(null=True, blank=True, verbose_name="Tehdit Nedeni")

    class Meta:
        db_table = "pending"
        unique_together = (("device_unique_id", "mac_address"),)
        verbose_name = "Bekleyen Cihaz"
        verbose_name_plural = "Bekleyen Cihazlar"

    def __str__(self):
        return f"{self.ip_address} - {self.hostname}"

    def get_security_score(self):
        score = 0.0
        if self.is_device_known_in_db:
            score += 1.5
        if self.is_tpm_present:
            score += 1.0
        if self.is_unique_id_present:
            score += 2
        if self.is_unique_id_cert_509_valid:
            score += 0.5
        if self.status in ["threat", "integrity_compromised"]:
            score = max(0, score - 4.0)
        return score
