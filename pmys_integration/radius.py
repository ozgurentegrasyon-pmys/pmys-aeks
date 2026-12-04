from django.db.models import Q
from django.db.models.functions import Upper

from .models import RadCheck


ROLE_GROUPS = {1: "MGMT", 2: "PERSONEL", 3: "MISAFIR", 4: "IOT", 5: "KARAN"}


def clear_device_role(mac_address):
    colon = mac_address.replace("-", ":")
    dash = colon.replace(":", "-")
    RadCheck.objects.alias(group_name=Upper("username")).filter(
        Q(value__iexact=colon) | Q(value__iexact=dash),
        attribute="Calling-Station-Id",
        op="==",
        group_name__in=ROLE_GROUPS.values(),
    ).delete()


def set_device_role(mac_address, role):
    group = ROLE_GROUPS[role]
    clear_device_role(mac_address)
    RadCheck.objects.create(
        username=group,
        attribute="Calling-Station-Id",
        op="==",
        value=mac_address.replace("-", ":").upper(),
    )
