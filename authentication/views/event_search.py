import re
from ipaddress import IPv6Address
from uuid import UUID

from django.db import connections
from django.db.models import Case, F, Func, Q, TextField, Value, When
from django.db.models.functions import Cast, Coalesce, Lower, Replace


SOURCE = "çÇğĞıİIöÖşŞüÜâÂîÎûÛ"
TARGET = "ccggiiioossuuaaiiuu"
REPLACEMENTS = str.maketrans(SOURCE, TARGET)


def normalize(value):
    return str(value or "").translate(REPLACEMENTS).lower()


def search_variants(term):
    yield term
    if re.fullmatch(
        r"(?:[0-9a-f]{2}(?:[:-]?[0-9a-f]{2}){5}|[0-9a-f]{4}(?:[.][0-9a-f]{4}){2})", term
    ):
        digits = re.sub(r"[:.-]", "", term)
        pairs = [digits[index : index + 2] for index in range(0, 12, 2)]
        yield digits
        yield ":".join(pairs)
        yield "-".join(pairs)
        yield ".".join(digits[index : index + 4] for index in range(0, 12, 4))
    elif re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", term):
        key = UUID(term)
        yield str(key)
        yield key.hex
    elif term.count(":") >= 2:
        try:
            ip = IPv6Address(term)
        except ValueError:
            return
        yield ip.compressed
        if not ip.scope_id:
            yield ip.exploded


def search_records(rows, query, *fields, device_ids=False):
    terms = list(dict.fromkeys(normalize(query).split()))
    if not terms:
        return rows
    parts = [
        Coalesce(Cast(F(field), TextField()), Value(""), output_field=TextField())
        for field in fields
    ]
    text = Func(
        *parts, template="(%(expressions)s)", arg_joiner=" || ' ' || ", output_field=TextField()
    )
    db = connections[rows.db]
    if db.vendor == "sqlite":
        db.ensure_connection()
        db.connection.create_function("aeks_normalize", 1, normalize)
        expression = Func(text, function="aeks_normalize", output_field=TextField())
    else:
        expression = Lower(
            Func(text, Value(SOURCE), Value(TARGET), function="TRANSLATE", output_field=TextField())
        )
    rows = rows.alias(search_text=expression)
    for term in terms:
        match = Q()
        for value in dict.fromkeys(search_variants(term)):
            match |= Q(search_text__contains=value)
        if device_ids and term.isascii() and term.isdecimal() and len(term) < 19:
            match |= Q(pk=int(term))
        if "mac_address" in fields and re.fullmatch(
            r"[0-9a-f]{2}(?:[:-]?[0-9a-f]{2}){1,4}|[0-9a-f]{4}[.][0-9a-f]{4}", term
        ):
            compact = Lower(F("mac_address"))
            for separator in (":", "-", "."):
                compact = Replace(compact, Value(separator), Value(""))
            rows = rows.alias(search_mac=compact)
            match |= Q(search_mac__contains=re.sub(r"[:.-]", "", term))
        rows = rows.filter(match)
    return rows


def choice_label(field, choices):
    return Case(
        *(When(**{field: code}, then=Value(label)) for code, label in choices),
        default=Value(""),
        output_field=TextField(),
    )


def search_threats(rows, query):
    if not query:
        return rows
    from authentication.models import Threat

    rows = rows.alias(
        type_label=choice_label("threat_type", Threat.THREAT_TYPE_CHOICES),
        level_label=choice_label("threat_level", Threat.THREAT_LEVEL_CHOICES),
        state_label=choice_label(
            "is_resolved", ((False, "Bekliyor Çözülmedi Açık"), (True, "Çözüldü"))
        ),
    )
    return search_records(
        rows,
        query,
        "mac_address",
        "threat_reason",
        "user__hostname",
        "user__ip_address",
        "type_label",
        "level_label",
        "state_label",
    )
