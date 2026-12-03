from django.shortcuts import render
from authentication.models.base import Pending


def pending_list_view(request):
    pending_devices = Pending.objects.filter(
        status__in=Pending.REVIEW_STATUSES
    ).order_by("-system_time")
    return render(request, "authentication/pending_list.html", {"pending_devices": pending_devices})
