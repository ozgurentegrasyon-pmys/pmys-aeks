from django.shortcuts import render

from authentication.models.base import User

from .devices import filter_devices


def anonymous_devices_view(request):
    query = request.GET.get("q", "").strip()
    devices = filter_devices(User.objects.filter(status="anonymous_registered"), query)
    return render(
        request, "authentication/anonim_cihazlar.html", {"devices": devices, "query": query}
    )
