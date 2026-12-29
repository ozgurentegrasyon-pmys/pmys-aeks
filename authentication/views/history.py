import re

from django.core.paginator import Paginator
from django.db.models import Max


def history_page(request, rows, size):
    value = request.GET.get("snapshot", "")
    latest = rows.aggregate(last=Max("pk"))["last"] or 0
    snapshot = min(int(value), latest) if re.fullmatch(r"[1-9][0-9]{0,18}", value) else latest
    page = Paginator(rows.filter(pk__lte=snapshot), size).get_page(request.GET.get("page"))
    page.snapshot = snapshot
    return page
