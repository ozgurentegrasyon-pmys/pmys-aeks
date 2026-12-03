import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        ("contenttypes", "0002_remove_content_type_name"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="AdminUserInfo",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "username",
                    models.CharField(
                        default="Admin",
                        max_length=100,
                        unique=True,
                        verbose_name="Yönetici Kullanıcı Adı",
                    ),
                ),
                (
                    "password_hash",
                    models.CharField(
                        blank=True, max_length=128, null=True, verbose_name="Şifre Hash"
                    ),
                ),
                (
                    "ap_ip",
                    models.GenericIPAddressField(
                        blank=True,
                        null=True,
                        protocol="IPv4",
                        verbose_name="Erişim Noktası (AP) IP Adresi",
                    ),
                ),
                (
                    "firewall_ip",
                    models.GenericIPAddressField(
                        blank=True,
                        null=True,
                        protocol="IPv4",
                        verbose_name="Güvenlik Duvarı (Firewall) IP Adresi",
                    ),
                ),
                (
                    "coa_port",
                    models.IntegerField(
                        blank=True, null=True, verbose_name="CoA (Change of Authorization) Portu"
                    ),
                ),
                (
                    "switch_ip",
                    models.GenericIPAddressField(
                        blank=True,
                        null=True,
                        protocol="IPv4",
                        verbose_name="Anahtar (Switch) IP Adresi",
                    ),
                ),
                (
                    "shared_secret_key",
                    models.CharField(
                        blank=True,
                        max_length=255,
                        null=True,
                        verbose_name="Paylaşılan Gizli Anahtar (RADIUS/CoA)",
                    ),
                ),
            ],
            options={
                "verbose_name": "Yönetici Bilgisi",
                "verbose_name_plural": "Yönetici Bilgileri",
                "db_table": "admin_user_info",
            },
        ),
        migrations.CreateModel(
            name="AuthenticationUser",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "device_unique_id",
                    models.CharField(
                        max_length=255, unique=True, verbose_name="Cihaz Benzersiz Kimliği"
                    ),
                ),
                (
                    "certificate_revocation_status",
                    models.CharField(
                        choices=[
                            ("valid", "Geçerli"),
                            ("revoked", "İptal Edildi"),
                            ("pending", "Beklemede"),
                        ],
                        default="pending",
                        max_length=10,
                        verbose_name="Sertifika İptal Durumu",
                    ),
                ),
                (
                    "last_seen",
                    models.DateTimeField(blank=True, null=True, verbose_name="Son Görülme Zamanı"),
                ),
                (
                    "device_manufacturer",
                    models.CharField(
                        blank=True, max_length=100, null=True, verbose_name="Cihaz Üreticisi"
                    ),
                ),
                (
                    "device_model",
                    models.CharField(
                        blank=True, max_length=100, null=True, verbose_name="Cihaz Modeli"
                    ),
                ),
            ],
            options={
                "verbose_name": "Kimlik Doğrulama Cihazı",
                "verbose_name_plural": "Kimlik Doğrulama Cihazları",
                "db_table": "authentication_user",
            },
        ),
        migrations.CreateModel(
            name="NetworkScanDevice",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("ip_address", models.GenericIPAddressField(unique=True, verbose_name="IP Adresi")),
                (
                    "mac_address",
                    models.CharField(
                        blank=True, max_length=17, null=True, verbose_name="MAC Adresi"
                    ),
                ),
                (
                    "hostname",
                    models.CharField(
                        blank=True, max_length=255, null=True, verbose_name="Hostname"
                    ),
                ),
                ("status", models.CharField(default="Aktif", max_length=50, verbose_name="Durum")),
                (
                    "vendor",
                    models.CharField(blank=True, max_length=255, null=True, verbose_name="Üretici"),
                ),
                ("is_registered", models.BooleanField(default=False, verbose_name="Tanımlı")),
                (
                    "last_scanned",
                    models.DateTimeField(auto_now=True, verbose_name="Son Tarama Zamanı"),
                ),
            ],
            options={
                "verbose_name": "Ağ Tarama Cihazı",
                "verbose_name_plural": "Ağ Tarama Cihazları",
                "db_table": "ag_tarama_sistem",
            },
        ),
        migrations.CreateModel(
            name="TargetNetwork",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "network_cidr",
                    models.CharField(
                        help_text="Örn: 192.168.1.0/24 veya 192.168.1.1-254",
                        max_length=45,
                        unique=True,
                        verbose_name="Ağ CIDR",
                    ),
                ),
                ("is_active", models.BooleanField(default=True, verbose_name="Aktif")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={
                "verbose_name": "Hedef Ağ Bloğu",
                "verbose_name_plural": "Hedef Ağ Blokları",
                "db_table": "targetnetwork",
            },
        ),
        migrations.CreateModel(
            name="Todo",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("content", models.TextField()),
                ("is_completed", models.BooleanField(default=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={
                "verbose_name": "Yapılacak İş",
                "verbose_name_plural": "Yapılacaklar Listesi",
                "ordering": ["is_completed", "-created_at"],
            },
        ),
        migrations.CreateModel(
            name="User",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("ip_address", models.CharField(max_length=50)),
                ("hostname", models.TextField()),
                ("mac_address", models.CharField(max_length=17)),
                (
                    "tpm_ek_key",
                    models.TextField(blank=True, null=True, verbose_name="TPM Endorsement Key"),
                ),
                ("bios_uuid", models.CharField(blank=True, max_length=50, null=True)),
                ("baseboard_serial", models.CharField(blank=True, max_length=50, null=True)),
                ("disk_serial", models.CharField(blank=True, max_length=50, null=True)),
                ("cpu_model", models.TextField(blank=True, null=True)),
                (
                    "device_unique_id",
                    models.CharField(blank=True, max_length=64, null=True, unique=True),
                ),
                (
                    "device_unique_id_509X",
                    models.TextField(
                        blank=True, null=True, verbose_name="Cihaz Kimlik Sertifikası (X.509)"
                    ),
                ),
                (
                    "device_unique_id_509X_gercerligi",
                    models.BooleanField(
                        default=False, verbose_name="Cihaz Kimlik X.509 Geçerliliği"
                    ),
                ),
                (
                    "guvenlik_durumu_puani",
                    models.FloatField(default=0.0, verbose_name="Güvenlik Durumu Puanı"),
                ),
                ("last_seen", models.DateTimeField(blank=True, null=True)),
                ("registered_at", models.DateTimeField(auto_now_add=True)),
                (
                    "certificate_serial_number",
                    models.CharField(blank=True, max_length=64, null=True, unique=True),
                ),
                (
                    "certificate_thumbprint",
                    models.CharField(blank=True, max_length=64, null=True, unique=True),
                ),
                ("certificate_revocation_status", models.CharField(default="valid", max_length=20)),
                ("ca_certificate_pem", models.TextField(blank=True, null=True)),
                (
                    "device_manufacturer",
                    models.CharField(
                        blank=True, max_length=100, null=True, verbose_name="Cihaz Üreticisi"
                    ),
                ),
                (
                    "device_model",
                    models.CharField(
                        blank=True, max_length=100, null=True, verbose_name="Cihaz Modeli"
                    ),
                ),
                (
                    "integrity_hash",
                    models.CharField(
                        blank=True, max_length=64, null=True, verbose_name="Dosya Bütünlüğü Hash'i"
                    ),
                ),
                (
                    "old_role",
                    models.PositiveSmallIntegerField(
                        blank=True, null=True, verbose_name="Eski Rol"
                    ),
                ),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("active", "Aktif"),
                            ("anonymous_registered", "Anonim Kayıtlı"),
                            ("threat_detected", "Tehdit Algılandı"),
                            ("integrity_compromised", "Bütünlük İhlali"),
                            ("revoked_cert", "Sertifika İptal Edildi"),
                        ],
                        default="active",
                        max_length=50,
                        verbose_name="Cihaz Durumu",
                    ),
                ),
                (
                    "threat_reason",
                    models.TextField(blank=True, null=True, verbose_name="Tehdit/İhlal Nedeni"),
                ),
                (
                    "vlan_id",
                    models.PositiveSmallIntegerField(
                        blank=True,
                        null=True,
                        verbose_name="Atanan VLAN ID (RADIUS Grubundan Gelir)",
                    ),
                ),
                (
                    "role",
                    models.PositiveSmallIntegerField(
                        choices=[
                            (1, "Admin (MGMT VLAN 13)"),
                            (2, "Personnel (VLAN 10)"),
                            (3, "Guest (VLAN 11)"),
                            (4, "IoT (VLAN 12)"),
                            (5, "Quarantine (KARAN VLAN 20)"),
                        ],
                        default=3,
                        verbose_name="Cihaz Rolü",
                    ),
                ),
            ],
            options={
                "verbose_name": "Kayıtlı Cihaz",
                "verbose_name_plural": "Kayıtlı Cihazlar",
                "db_table": "users",
            },
        ),
        migrations.CreateModel(
            name="LogYonetimi",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "action_time",
                    models.DateTimeField(
                        default=django.utils.timezone.now, verbose_name="Eylem Zamanı"
                    ),
                ),
                ("action_type", models.CharField(max_length=100, verbose_name="Eylem Tipi")),
                ("message", models.TextField(blank=True, verbose_name="Mesaj")),
                ("object_id", models.PositiveIntegerField(blank=True, null=True)),
                (
                    "content_type",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="authentication_log_set",
                        to="contenttypes.contenttype",
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        to=settings.AUTH_USER_MODEL,
                        verbose_name="Kullanıcı",
                    ),
                ),
            ],
            options={
                "verbose_name": "Sistem Logu",
                "verbose_name_plural": "Sistem Logları",
                "db_table": "log_yonetimi",
                "ordering": ["-action_time"],
            },
        ),
        migrations.CreateModel(
            name="Pending",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("ip_address", models.CharField(blank=True, max_length=50, null=True)),
                ("hostname", models.TextField(blank=True, null=True)),
                ("mac_address", models.CharField(blank=True, max_length=17, null=True)),
                ("tpm_ek_key", models.TextField(blank=True, null=True)),
                ("bios_uuid", models.CharField(blank=True, max_length=50, null=True)),
                ("baseboard_serial", models.CharField(blank=True, max_length=50, null=True)),
                ("disk_serial", models.CharField(blank=True, max_length=50, null=True)),
                ("cpu_model", models.TextField(blank=True, null=True)),
                ("device_unique_id", models.CharField(blank=True, max_length=64, null=True)),
                (
                    "device_unique_id_509X",
                    models.TextField(
                        blank=True, null=True, verbose_name="Cihaz Kimlik Sertifikası (X.509)"
                    ),
                ),
                (
                    "integrity_hash",
                    models.CharField(
                        blank=True, max_length=64, null=True, verbose_name="Dosya Bütünlüğü Hash'i"
                    ),
                ),
                ("system_time", models.DateTimeField(auto_now_add=True)),
                (
                    "certificate_serial_number",
                    models.CharField(blank=True, max_length=64, null=True),
                ),
                ("certificate_thumbprint", models.CharField(blank=True, max_length=64, null=True)),
                ("ca_certificate_pem", models.TextField(blank=True, null=True)),
                (
                    "device_manufacturer",
                    models.CharField(
                        blank=True, max_length=100, null=True, verbose_name="Cihaz Üreticisi"
                    ),
                ),
                (
                    "device_model",
                    models.CharField(
                        blank=True, max_length=100, null=True, verbose_name="Cihaz Modeli"
                    ),
                ),
                ("freeradius_cert_valid", models.BooleanField(default=False)),
                (
                    "freeradius_cert_check_message",
                    models.CharField(blank=True, max_length=500, null=True),
                ),
                ("is_device_known_in_db", models.BooleanField(default=False)),
                ("is_tpm_present", models.BooleanField(default=False)),
                ("is_tpm_cert_509_valid", models.BooleanField(default=False)),
                (
                    "tpm_cert_validation_message",
                    models.CharField(blank=True, max_length=500, null=True),
                ),
                ("is_unique_id_present", models.BooleanField(default=False)),
                ("is_unique_id_cert_509_valid", models.BooleanField(default=False)),
                (
                    "unique_id_cert_validation_message",
                    models.CharField(blank=True, max_length=500, null=True),
                ),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("awaiting_admin_approval", "Yönetici Onayı Bekleniyor"),
                            ("approved", "Onaylandı"),
                            ("rejected", "Reddedildi"),
                            ("threat", "Tehdit (TPM Değişikliği)"),
                            ("anonymous", "Anonim (Kayıtlı Değil)"),
                            (
                                "integrity_compromised",
                                "Bütünlük Bozuldu (Diğer Donanım Değişiklikleri)",
                            ),
                        ],
                        default="awaiting_admin_approval",
                        max_length=50,
                    ),
                ),
                (
                    "approval_notes",
                    models.TextField(blank=True, null=True, verbose_name="Onay Notları"),
                ),
                (
                    "threat_reason",
                    models.TextField(blank=True, null=True, verbose_name="Tehdit Nedeni"),
                ),
            ],
            options={
                "verbose_name": "Bekleyen Cihaz",
                "verbose_name_plural": "Bekleyen Cihazlar",
                "db_table": "pending",
                "unique_together": {("device_unique_id", "mac_address")},
            },
        ),
        migrations.CreateModel(
            name="Threat",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "mac_address",
                    models.CharField(db_index=True, max_length=17, verbose_name="MAC Adresi"),
                ),
                ("threat_reason", models.TextField(verbose_name="Tehdit Nedeni")),
                (
                    "threat_level",
                    models.CharField(
                        choices=[
                            ("low", "Düşük"),
                            ("medium", "Orta"),
                            ("high", "Yüksek"),
                            ("critical", "Kritik"),
                        ],
                        default="low",
                        max_length=10,
                        verbose_name="Tehdit Seviyesi",
                    ),
                ),
                (
                    "threat_type",
                    models.CharField(
                        choices=[
                            ("integrity", "Bütünlük İhlali"),
                            ("scan", "Ağ Taraması"),
                            ("malware", "Zararlı Yazılım"),
                            ("anomaly", "Anormal Davranış"),
                            ("unknown", "Bilinmeyen"),
                        ],
                        default="unknown",
                        max_length=20,
                        verbose_name="Tehdit Tipi",
                    ),
                ),
                (
                    "detected_at",
                    models.DateTimeField(auto_now_add=True, verbose_name="Tespit Tarihi"),
                ),
                ("is_resolved", models.BooleanField(default=False, verbose_name="Çözüldü mü?")),
                (
                    "resolved_at",
                    models.DateTimeField(blank=True, null=True, verbose_name="Çözülme Tarihi"),
                ),
                ("is_archived", models.BooleanField(default=False, verbose_name="Arşivlendi mi?")),
                ("notes", models.TextField(blank=True, null=True, verbose_name="Admin Notları")),
                (
                    "user",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.CASCADE,
                        to="authentication.user",
                        verbose_name="İlgili Cihaz",
                    ),
                ),
            ],
            options={
                "verbose_name": "Tespit Edilen Tehdit",
                "verbose_name_plural": "Tespit Edilen Tehditler",
                "db_table": "threats",
                "ordering": ["-detected_at"],
            },
        ),
        migrations.CreateModel(
            name="Suggestion",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "mac_address",
                    models.CharField(
                        blank=True, max_length=17, null=True, verbose_name="MAC Adresi"
                    ),
                ),
                ("suggestion_text", models.TextField(verbose_name="Öneri Metni")),
                (
                    "suggestion_type",
                    models.CharField(
                        choices=[
                            ("threat_unresolved", "Çözülmemiş Tehdit"),
                            ("admin_privileges", "Yönetici Yetkisi Kontrolü"),
                            ("quarantine_issue", "Karantina Sorunu"),
                            ("inactive_device", "Pasif Cihaz"),
                            ("certificate_issue", "Sertifika Sorunu"),
                            ("hardware_mismatch", "Donanım Uyuşmazlığı"),
                        ],
                        max_length=50,
                        verbose_name="Öneri Tipi",
                    ),
                ),
                (
                    "created_at",
                    models.DateTimeField(auto_now_add=True, verbose_name="Oluşturulma Tarihi"),
                ),
                ("is_dismissed", models.BooleanField(default=False, verbose_name="Yoksayıldı mı?")),
                (
                    "user",
                    models.ForeignKey(
                        blank=True,
                        help_text="Önerinin ilişkili olduğu kullanıcı.",
                        null=True,
                        on_delete=django.db.models.deletion.CASCADE,
                        to="authentication.user",
                    ),
                ),
            ],
            options={
                "verbose_name": "Yönetici Önerisi",
                "verbose_name_plural": "Yönetici Önerileri",
                "db_table": "suggestions",
                "ordering": ["-created_at"],
            },
        ),
        migrations.CreateModel(
            name="Notification",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "type",
                    models.CharField(
                        choices=[
                            ("new_device", "Yeni Cihaz Bağlantısı"),
                            ("threat_detected", "Tehdit Algılandı"),
                            ("device_approved", "Cihaz Onaylandı"),
                            ("device_denied", "Cihaz Reddedildi"),
                            ("new_suggestion", "Yeni Öneri"),
                            ("other", "Diğer"),
                        ],
                        max_length=50,
                        verbose_name="Bildirim Türü",
                    ),
                ),
                ("message", models.TextField(verbose_name="Bildirim Mesajı")),
                (
                    "created_at",
                    models.DateTimeField(auto_now_add=True, verbose_name="Oluşturulma Tarihi"),
                ),
                ("is_read", models.BooleanField(default=False, verbose_name="Okundu Bilgisi")),
                (
                    "pending_device",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        to="authentication.pending",
                        verbose_name="İlgili Cihaz (Bekleyen)",
                    ),
                ),
                (
                    "suggestion",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        to="authentication.suggestion",
                        verbose_name="İlgili Öneri",
                    ),
                ),
                (
                    "threat",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        to="authentication.threat",
                        verbose_name="İlgili Tehdit",
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        to="authentication.user",
                        verbose_name="İlgili Kullanıcı",
                    ),
                ),
            ],
            options={
                "verbose_name": "Bildirim",
                "verbose_name_plural": "Bildirimler",
                "ordering": ["-created_at"],
            },
        ),
        migrations.CreateModel(
            name="DevicePostTablo",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "query_type",
                    models.CharField(
                        help_text="Sorgu türü (örneğin: 'firewall', 'version', 'app')",
                        max_length=50,
                    ),
                ),
                (
                    "query_param",
                    models.CharField(
                        blank=True,
                        help_text="Sorgu parametresi (örneğin: 'VLC' veya 'nginx')",
                        max_length=255,
                        null=True,
                    ),
                ),
                ("result_data", models.JSONField(help_text="Ajanın döndüğü JSON verisi")),
                ("timestamp", models.DateTimeField(auto_now_add=True)),
                (
                    "device",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="posture_results",
                        to="authentication.user",
                    ),
                ),
            ],
            options={
                "verbose_name": "Cihaz Postürleme Sonucu",
                "verbose_name_plural": "Cihaz Postürleme Sonuçları",
                "ordering": ["-timestamp"],
            },
        ),
        migrations.CreateModel(
            name="ButunlukTablo",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "mac_address",
                    models.CharField(
                        blank=True, max_length=17, null=True, verbose_name="MAC Adresi"
                    ),
                ),
                (
                    "hostname",
                    models.CharField(
                        blank=True, max_length=255, null=True, verbose_name="Host Adı"
                    ),
                ),
                (
                    "ip_address",
                    models.GenericIPAddressField(blank=True, null=True, verbose_name="IP Adresi"),
                ),
                (
                    "integrity_hash",
                    models.CharField(
                        blank=True, max_length=255, null=True, verbose_name="Bütünlük Hash Değeri"
                    ),
                ),
                (
                    "integrity_status",
                    models.CharField(
                        choices=[("ok", "Sorun Yok"), ("compromised", "İhlal Tespit Edildi")],
                        default="ok",
                        max_length=20,
                        verbose_name="Bütünlük Durumu",
                    ),
                ),
                (
                    "created_at",
                    models.DateTimeField(auto_now_add=True, verbose_name="Oluşturulma Tarihi"),
                ),
                (
                    "updated_at",
                    models.DateTimeField(auto_now=True, verbose_name="Güncellenme Tarihi"),
                ),
                (
                    "user",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="integrity_record",
                        to="authentication.user",
                        verbose_name="Kullanıcı",
                    ),
                ),
            ],
            options={
                "verbose_name": "Bütünlük Kaydı",
                "verbose_name_plural": "Bütünlük Kayıtları",
            },
        ),
    ]
