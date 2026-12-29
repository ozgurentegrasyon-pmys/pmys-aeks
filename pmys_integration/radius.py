from django.db.models.functions import Upper

from authentication.device_address import matching_mac, normalized_mac

from .models import RadCheck


ROLE_GROUPS = {1: "MGMT", 2: "PERSONEL", 3: "MISAFIR", 4: "IOT", 5: "KARAN"}


def clear_device_role(mac_address):
    RadCheck.objects.alias(group_name=Upper("username")).filter(
        matching_mac(mac_address, "value"),
        attribute="Calling-Station-Id",
        op="==",
        group_name__in=ROLE_GROUPS.values(),
    ).delete()


def set_device_role(mac_address, role):
    group = ROLE_GROUPS[role]
    mac = normalized_mac(mac_address)
    if not mac:
        raise ValueError("Cihazın MAC adresi geçersiz.")
    clear_device_role(mac)
    RadCheck.objects.create(
        username=group,
        attribute="Calling-Station-Id",
        op="==",
        value=mac.upper(),
    )
