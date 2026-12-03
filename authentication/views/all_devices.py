from django.shortcuts import render
from django.db.models import Q
from django.utils import timezone
from authentication.models.base import User


def all_devices_view(request):
    query = request.GET.get("q")
    status_filter = request.GET.get("status", "all")
    devices = User.objects.filter(last_seen__isnull=False)
    if status_filter == "online":
        online_threshold = timezone.now() - User.ONLINE_WINDOW
        devices = devices.filter(last_seen__gte=online_threshold)
    elif status_filter == "offline":
        online_threshold = timezone.now() - User.ONLINE_WINDOW
        devices = devices.filter(last_seen__lt=online_threshold)
    elif status_filter == "anonymous":
        devices = devices.filter(status="anonymous_registered")
    if query:
        devices = devices.filter(
            Q(hostname__icontains=query)
            | Q(ip_address__icontains=query)
            | Q(mac_address__icontains=query)
            | Q(device_unique_id__icontains=query)
        )
    devices = devices.order_by("hostname", "id")
    context = {"devices": devices, "query": query, "selected_status": status_filter}
    return render(request, "authentication/daha_once_ve_simdi_baglanmis_cihazlar.html", context)
