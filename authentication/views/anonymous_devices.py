from django.shortcuts import render
from django.db.models import Q
from authentication.models.base import User


def anonymous_devices_view(request):
    query = request.GET.get("q")
    base_queryset = User.objects.filter(status="anonymous_registered")
    if query:
        devices = base_queryset.filter(
            Q(hostname__icontains=query)
            | Q(ip_address__icontains=query)
            | Q(mac_address__icontains=query)
        ).order_by("hostname")
    else:
        devices = base_queryset.order_by("hostname")
    context = {"devices": devices, "query": query}
    return render(request, "authentication/anonim_cihazlar.html", context)
