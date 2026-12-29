import re

from django.db.models import CharField, Func, IntegerField, Value
from django.db.models.functions import Cast, Coalesce, Extract, LPad, TruncDate
from django.shortcuts import render
from django.views.decorators.http import require_GET

from .history import history_page
from authentication.models import LogYonetimi
from .event_search import search_records


def local_log_time():
    def part(unit):
        value = Cast(Cast(Extract("action_time", unit), IntegerField()), CharField())
        return LPad(value, 2, Value("0"))

    return Func(
        part("day"),
        Value("."),
        part("month"),
        Value("."),
        Cast(Extract("action_time", "year"), CharField()),
        Value(" "),
        part("hour"),
        Value(":"),
        part("minute"),
        Value(":"),
        part("second"),
        template="(%(expressions)s)",
        arg_joiner=" || ",
        output_field=CharField(),
    )


@require_GET
def log_olay_yonetimi_view(request):
    query = request.GET.get("q", "").strip()
    rows = LogYonetimi.objects.select_related("user").alias(
        shown_user=Coalesce("user__username", Value("Sistem"), output_field=CharField())
    )
    fields = ["action_type", "message", "shown_user"]
    if re.search(r"\d", query):
        rows = rows.alias(local_time=local_log_time(), local_date=TruncDate("action_time"))
        fields.extend(("local_time", "local_date"))
    rows = search_records(rows, query, *fields).order_by("-action_time", "-pk")
    logs = history_page(request, rows, 30)
    return render(request, "authentication/log_olay_yonetimi.html", {"logs": logs, "query": query})
