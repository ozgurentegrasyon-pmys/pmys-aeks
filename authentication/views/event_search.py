from django.db import connections
from django.db.models import F, Func, TextField, Value
from django.db.models.functions import Cast, Concat, Lower


SOURCE = "çÇğĞıİIöÖşŞüÜ"
TARGET = "ccggiiioossuu"
REPLACEMENTS = str.maketrans(SOURCE, TARGET)


def normalize(value):
    return str(value or "").translate(REPLACEMENTS).lower()


def search_records(rows, query, *fields):
    terms = normalize(query).split()
    if not terms:
        return rows
    parts = []
    for field in fields:
        parts.extend([Cast(F(field), TextField()), Value(" ")])
    text = Concat(*parts, output_field=TextField())
    db = connections[rows.db]
    if db.vendor == "sqlite":
        db.ensure_connection()
        db.connection.create_function("aeks_normalize", 1, normalize)
        expression = Func(text, function="aeks_normalize", output_field=TextField())
    else:
        expression = Lower(Func(
            text, Value(SOURCE), Value(TARGET), function="TRANSLATE", output_field=TextField()
        ))
    rows = rows.alias(search_text=expression)
    for term in terms:
        rows = rows.filter(search_text__contains=term)
    return rows
