import fcntl
import ipaddress
import os
from pathlib import Path
import subprocess

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from authentication.inventory import selected_networks
from authentication.models.base import User
from authentication.models.network_scan_device import NetworkScanDevice, TargetNetwork


def arp_addresses():
    try:
        lines = Path("/proc/net/arp").read_text().splitlines()[1:]
    except OSError:
        return {}
    addresses = {}
    for line in lines:
        fields = line.split()
        if len(fields) >= 4 and fields[2] == "0x2" and fields[3] != "00:00:00:00:00:00":
            addresses[fields[0]] = fields[3].lower()
    return addresses


def reachable(address):
    result = subprocess.run(
        ["ping", "-4", "-n", "-c", "1", "-W", "1", str(address)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=4,
        check=False,
    )
    if result.returncode not in (0, 1):
        raise CommandError("ICMP sorgusu çalıştırılamadı. Önceki envanter korundu.")
    return result.returncode == 0


class Command(BaseCommand):
    help = "Yönetici tarafından seçilen tanımlı yerel ağların cihaz envanterini yeniler."

    def add_arguments(self, parser):
        parser.add_argument("--networks", nargs="+", required=True)

    def handle(self, *args, **options):
        active = set(
            TargetNetwork.objects.filter(is_active=True).values_list("network_cidr", flat=True)
        )
        try:
            networks = selected_networks(options["networks"], active)
        except ValueError as error:
            raise CommandError(str(error)) from error
        descriptor = os.open(
            "/tmp/pmys-aeks-inventory.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(descriptor, "r+") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise CommandError("Bir envanter yenilemesi zaten çalışıyor.") from error
            self.update_inventory(networks)

    def update_inventory(self, networks):
        targets = {str(address) for network in networks for address in network.hosts()}
        try:
            online = {ip for ip in sorted(targets, key=ipaddress.IPv4Address) if reachable(ip)}
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CommandError(
                "Erişilebilirlik denetimi tamamlanamadı. Önceki envanter korundu."
            ) from error
        hardware = arp_addresses()
        known = {device.ip_address: device for device in User.objects.filter(ip_address__in=online)}
        with transaction.atomic():
            for ip in online:
                defaults = {"status": "Aktif", "is_registered": ip in known}
                if ip in known:
                    defaults["hostname"] = known[ip].hostname
                if ip in hardware:
                    defaults["mac_address"] = hardware[ip]
                NetworkScanDevice.objects.update_or_create(ip_address=ip, defaults=defaults)
            NetworkScanDevice.objects.filter(ip_address__in=targets - online).update(status="Pasif")
