from django.shortcuts import render
from django.views.decorators.http import require_GET

from authentication.models import ButunlukTablo, Threat
from .event_search import search_records


@require_GET
def butunluk_ihlal_analiz_view(request):
    query = request.GET.get("q", "").strip()
    incidents = Threat.objects.select_related("user").filter(threat_type="integrity", is_archived=False)
    records = ButunlukTablo.objects.select_related("user")
    context = {
        "threat_records": search_records(
            incidents, query, "user__hostname", "user__ip_address", "mac_address", "threat_reason"
        ).order_by("-detected_at", "-pk"),
        "integrity_records": search_records(
            records, query, "hostname", "ip_address", "mac_address", "user__hostname",
            "user__ip_address", "user__mac_address"
        ).order_by("hostname", "-pk"),
        "query": query,
    }
    return render(request, "authentication/butunluk_ihlal_analiz.html", context)
