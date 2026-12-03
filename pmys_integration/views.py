from uuid import UUID
from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST
from authentication.models.base import User, Pending
from authentication.models.tehdit_tablo import Threat
from authentication.models.device_post_tablo import DevicePostTablo
from authentication.views.agent_management_api import process_registration
from .common import body
from .models import TaskReceipt


@require_POST
def heartbeat(request):
    try:
        data = body(request)
        device_id = UUID(data["device_id"])
        inventory = data.get("inventory", {})
        telemetry = data.get("telemetry", {})
        information = dict(telemetry.get("identity", {}))
        information.update(
            hostname=inventory.get("hostname", ""),
            mac_address=str(inventory.get("mac_address", "")).lower(),
            ip_address=inventory.get("ip_address", ""),
        )
        if not information["mac_address"]:
            return JsonResponse({"error": "MAC address is required"}, status=400)
        with transaction.atomic():
            response = process_registration(information)
            if response.status_code >= 500:
                raise ValueError("Device registration failed")
            User.objects.filter(mac_address=information["mac_address"]).update(
                pmys_device_id=device_id, last_seen=timezone.now()
            )
            Pending.objects.filter(mac_address=information["mac_address"]).update(
                pmys_device_id=device_id
            )
        return JsonResponse({"ok": True, "registration": response.data})
    except (KeyError, ValueError, TypeError):
        return JsonResponse({"error": "Invalid heartbeat"}, status=400)


@require_POST
def result(request):
    try:
        data = body(request)
        device_id = UUID(data["device_id"])
        task_id = str(data["task_id"])
        with transaction.atomic():
            _, created = TaskReceipt.objects.get_or_create(
                task_id=task_id, defaults={"device_id": device_id}
            )
            if not created:
                return JsonResponse({"ok": True, "duplicate": True})
            device = User.objects.filter(pmys_device_id=device_id).first()
            if not device:
                raise ValueError("Device is not registered")
            payload = (
                data.get("result", {})
                if data.get("success")
                else {"status": "error", "message": data.get("error", "")}
            )
            DevicePostTablo.objects.create(
                device=device,
                query_type=payload.get("query_type", data.get("action", "")),
                query_param=payload.get("query_param"),
                result_data=payload,
            )
        return JsonResponse({"ok": True})
    except (KeyError, ValueError, TypeError):
        return JsonResponse({"error": "Invalid task result"}, status=400)


@require_GET
def summary(request):
    return JsonResponse(
        {
            "module": "aeks",
            "devices": User.objects.count(),
            "pending": Pending.objects.filter(status__in=Pending.REVIEW_STATUSES).count(),
            "threats": Threat.objects.filter(is_resolved=False).count(),
            "connected": User.objects.filter(
                last_seen__gte=timezone.now() - User.ONLINE_WINDOW
            ).count(),
        }
    )
