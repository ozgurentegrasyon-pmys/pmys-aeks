from django.shortcuts import render
from django.utils import timezone

from authentication.models.base import User

from .devices import device_rows, filter_devices


def online_devices_view(request):
    query = request.GET.get("q", "").strip()
    devices = filter_devices(
        User.objects.filter(last_seen__gte=timezone.now() - User.ONLINE_WINDOW), query
    )
    return render(
        request,
        "authentication/online_tum_cihazlar.html",
        {"devices": device_rows(devices), "query": query},
    )
