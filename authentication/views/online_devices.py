from django.shortcuts import render
from authentication.models.base import User


def online_devices_view(request):
    query = request.GET.get("q")
    all_devices = User.objects.all().order_by("hostname")
    online_devices = [device for device in all_devices if device.is_online]
    if query:
        online_devices = [
            device
            for device in online_devices
            if query.lower() in device.hostname.lower()
            or query.lower() in device.ip_address.lower()
            or query.lower() in device.mac_address.lower()
            or (device.device_unique_id and query.lower() in device.device_unique_id.lower())
            or (device.id and query.lower() in str(device.id).lower())
        ]
    return render(
        request,
        "authentication/online_tum_cihazlar.html",
        {"devices": online_devices, "query": query},
    )
