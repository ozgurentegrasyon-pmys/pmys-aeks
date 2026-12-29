from django.shortcuts import render

from authentication.models.base import Pending

from .devices import record_revision


def pending_list_view(request):
    devices = Pending.objects.filter(status__in=Pending.REVIEW_STATUSES).order_by(
        "-system_time", "-pk"
    )
    for device in devices:
        device.form_revision = record_revision(device)
    return render(request, "authentication/pending_list.html", {"pending_devices": devices})
