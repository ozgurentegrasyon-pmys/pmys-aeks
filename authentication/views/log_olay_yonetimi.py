from django.core.paginator import Paginator
from django.shortcuts import render
from django.views.decorators.http import require_GET

from authentication.models import LogYonetimi
from .event_search import search_records


@require_GET
def log_olay_yonetimi_view(request):
    query = request.GET.get("q", "").strip()
    rows = search_records(
        LogYonetimi.objects.select_related("user"), query,
        "action_type", "message", "user__username", "action_time"
    ).order_by("-action_time", "-pk")
    logs = Paginator(rows, 30).get_page(request.GET.get("page", 1))
    return render(request, "authentication/log_olay_yonetimi.html", {"logs": logs, "query": query})
