import re

from django.db import connection
from django.db.models import F, Q, Value
from django.db.models.functions import Lower, Trim
from django.db.models.lookups import Exact


def normalized_mac(value):
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    if not re.fullmatch(
        r"[0-9a-f]{12}|[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}",
        value,
    ):
        return None
    digits = re.sub(r"[:.-]", "", value)
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def lock_mac(*values):
    if connection.vendor != "postgresql":
        return
    addresses = {address for value in values if (address := normalized_mac(value))}
    with connection.cursor() as cursor:
        for mac in sorted(addresses):
            key = int("4145" + mac.replace(":", ""), 16)
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])


def matching_mac(value, field="mac_address"):
    mac = normalized_mac(value)
    if not mac:
        return Q(pk__in=[])
    digits = mac.replace(":", "")
    dotted = ".".join(digits[i : i + 4] for i in range(0, 12, 4))
    address = Lower(Trim(F(field)))
    match = Q()
    for form in (mac, mac.replace(":", "-"), digits, dotted):
        match |= Q(Exact(address, Value(form)))
    return match
