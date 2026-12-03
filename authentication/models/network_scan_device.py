from django.db import models


class NetworkScanDevice(models.Model):
    ip_address = models.GenericIPAddressField(unique=True, verbose_name="IP Adresi")
    mac_address = models.CharField(max_length=17, blank=True, null=True, verbose_name="MAC Adresi")
    hostname = models.CharField(max_length=255, blank=True, null=True, verbose_name="Hostname")
    status = models.CharField(max_length=50, default="Aktif", verbose_name="Durum")
    vendor = models.CharField(max_length=255, blank=True, null=True, verbose_name="Üretici")
    is_registered = models.BooleanField(default=False, verbose_name="Tanımlı")
    last_scanned = models.DateTimeField(auto_now=True, verbose_name="Son Tarama Zamanı")

    class Meta:
        db_table = "ag_tarama_sistem"
        verbose_name = "Ağ Tarama Cihazı"
        verbose_name_plural = "Ağ Tarama Cihazları"

    def __str__(self):
        return f"{self.ip_address} - {self.hostname}"


class TargetNetwork(models.Model):
    network_cidr = models.CharField(
        max_length=45,
        unique=True,
        verbose_name="Ağ CIDR",
        help_text="Örn: 192.168.1.0/24 veya 192.168.1.1-254",
    )
    is_active = models.BooleanField(default=True, verbose_name="Aktif")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.network_cidr

    class Meta:
        db_table = "targetnetwork"
        verbose_name = "Hedef Ağ Bloğu"
        verbose_name_plural = "Hedef Ağ Blokları"
