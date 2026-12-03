from django.shortcuts import render
from django.db.models import Q
from authentication.models.tehdit_tablo import Threat
from authentication.models.butunluk_tablo import ButunlukTablo


def butunluk_ihlal_analiz_view(request):
    query = request.GET.get("q", "")
    tehdit_kayitlari = Threat.objects.filter(threat_type="integrity").order_by("-detected_at")
    all_integrity_records = ButunlukTablo.objects.all().order_by("hostname")
    if query:
        tehdit_kayitlari = tehdit_kayitlari.filter(
            Q(user__hostname__icontains=query)
            | Q(user__ip_address__icontains=query)
            | Q(mac_address__icontains=query)
            | Q(threat_reason__icontains=query)
        )
        all_integrity_records = all_integrity_records.filter(
            Q(hostname__icontains=query)
            | Q(ip_address__icontains=query)
            | Q(mac_address__icontains=query)
        )
    context = {
        "threat_records": tehdit_kayitlari,
        "integrity_records": all_integrity_records,
        "query": query,
    }
    return render(request, "authentication/butunluk_ihlal_analiz.html", context)
