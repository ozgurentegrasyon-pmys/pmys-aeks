from django.shortcuts import render
from django.utils import timezone

from authentication.models.base import User

from .devices import device_rows, filter_devices


def all_devices_view(request):
    query = request.GET.get("q", "").strip()
    status_filter = request.GET.get("status", "all")
    if status_filter not in ("online", "offline", "anonymous"):
        status_filter = "all"
    devices = User.objects.filter(last_seen__isnull=False)
    if status_filter == "online":
        online_threshold = timezone.now() - User.ONLINE_WINDOW
        devices = devices.filter(last_seen__gte=online_threshold)
    elif status_filter == "offline":
        online_threshold = timezone.now() - User.ONLINE_WINDOW
        devices = devices.filter(last_seen__lt=online_threshold)
    elif status_filter == "anonymous":
        devices = devices.filter(status="anonymous_registered")
    devices = filter_devices(devices, query)
    context = {"devices": device_rows(devices), "query": query, "selected_status": status_filter}
    return render(request, "authentication/daha_once_ve_simdi_baglanmis_cihazlar.html", context)
