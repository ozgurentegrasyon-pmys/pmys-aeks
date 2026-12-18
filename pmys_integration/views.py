from uuid import UUID

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from authentication.models.base import Pending, User
from authentication.models.device_post_tablo import DevicePostTablo
from authentication.models.tehdit_tablo import Threat
from authentication.views.agent_management_api import matching_mac, normalized_mac, process_registration

from .common import body
from .models import TaskReceipt


def device_uuid(data):
    value = data["device_id"]
    if not isinstance(value, str):
        raise ValueError
    return UUID(value)


def identity_conflict(device_id, mac):
    for model in (Pending, User):
        records = list(
            model.objects.select_for_update()
            .filter(matching_mac(mac) | Q(pmys_device_id=device_id))
            .values_list("pmys_device_id", "mac_address")[:2]
        )
        if len(records) > 1 or any(
            uid not in (None, device_id) or normalized_mac(address) != mac for uid, address in records
        ):
            return True
    return False


@require_POST
def heartbeat(request):
    try:
        data = body(request)
        device_id = device_uuid(data)
        inventory = data.get("inventory", {})
        telemetry = data.get("telemetry", {})
        if not isinstance(inventory, dict) or not isinstance(telemetry, dict):
            raise ValueError
        identity = telemetry.get("identity", {})
        mac = normalized_mac(inventory.get("mac_address"))
        if not mac or not isinstance(identity, dict):
            raise ValueError
        if not identity or telemetry.get("available") is False:
            return JsonResponse({"ok": True, "registration": None})
        information = {
            **identity,
            "hostname": inventory.get("hostname") or identity.get("hostname") or "",
            "mac_address": mac,
            "ip_address": inventory.get("ip_address") or identity.get("ip_address") or "",
        }
        for field, limit in {
            "hostname": 255, "ip_address": 50, "device_unique_id": 64, "integrity_hash": 64,
            "bios_uuid": 50, "baseboard_serial": 50, "disk_serial": 50, "device_manufacturer": 100,
            "device_model": 100, "cpu_model": 4096, "tpm_ek_key": 65536,
            "device_unique_id_509X": 65536, "client_certificate_pem": 65536, "ca_certificate_chain_pem": 65536,
        }.items():
            value = information.get(field)
            if value is not None and (not isinstance(value, str) or len(value) > limit or "\x00" in value):
                raise ValueError
        with transaction.atomic():
            if identity_conflict(device_id, mac):
                return JsonResponse({"error": "Cihaz kimliği veya MAC adresi başka bir kayda ait."}, status=409)
            response = process_registration(information, agent_id=device_id)
            if response.status_code >= 500:
                return JsonResponse({"error": "Cihaz kaydı tamamlanamadı."}, status=503)
            if response.status_code == 400:
                return JsonResponse(response.data, status=400)
            User.objects.filter(matching_mac(mac)).update(
                pmys_device_id=device_id, last_seen=timezone.now()
            )
            Pending.objects.filter(matching_mac(mac)).update(pmys_device_id=device_id)
        return JsonResponse({"ok": True, "registration": response.data})
    except (KeyError, ValueError, TypeError):
        return JsonResponse({"error": "Invalid heartbeat"}, status=400)
    except IntegrityError:
        return JsonResponse({"error": "Cihaz kimliği güncellenemedi."}, status=409)


def query_result(data):
    context = data.get("query", {})
    result = data.get("result", {})
    if not isinstance(context, dict) or type(data.get("success")) is not bool:
        raise ValueError
    if not data["success"]:
        message = data.get("error") or (
            "Sorgu iptal edildi." if data.get("status") == "cancelled" else "Sorgu tamamlanamadı."
        )
        if not isinstance(message, str):
            raise ValueError
        result = {"status": "error", "message": message[:1000]}
    if not isinstance(result, dict) or not isinstance(result.get("status"), str):
        raise ValueError
    kind = context.get("query_type") or result.get("query_type")
    if not kind and not data["success"]:
        kind = "posture_query"
    if kind not in ("version_check", "package_search", "firewall_check", "posture_query"):
        raise ValueError
    if result.get("query_type", kind) != kind:
        raise ValueError
    parameter = None
    if kind == "package_search":
        parameter = context.get("query_param", result.get("query_param"))
        if not isinstance(parameter, str) or not parameter.strip() or len(parameter) > 255:
            raise ValueError
    return {**result, "query_type": kind, "query_param": parameter}


@require_POST
def result(request):
    try:
        data = body(request)
        device_id = device_uuid(data)
        task_id = data["task_id"]
        if not isinstance(task_id, str) or not task_id.strip() or len(task_id) > 128 or "\x00" in task_id:
            raise ValueError
        with transaction.atomic():
            receipt, created = TaskReceipt.objects.get_or_create(
                task_id=task_id, defaults={"device_id": device_id}
            )
            if not created:
                if receipt.device_id != device_id:
                    return JsonResponse({"error": "Görev başka bir cihaza ait."}, status=409)
                return JsonResponse({"ok": True, "duplicate": True})
            if data.get("action") in ("collect-identity", "initialize-tpm"):
                return JsonResponse({"ok": True})
            if data.get("action") != "posture_query":
                raise ValueError
            device = User.objects.select_for_update().filter(pmys_device_id=device_id).first()
            if not device:
                raise ValueError
            payload = query_result(data)
            DevicePostTablo.objects.create(
                device=device, query_type=payload["query_type"],
                query_param=payload["query_param"], result_data=payload,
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
