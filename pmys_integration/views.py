import hashlib
import json
from uuid import UUID

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from authentication.models.base import Pending, User
from authentication.models.device_post_tablo import DevicePostTablo
from authentication.models.tehdit_tablo import Threat
from authentication.device_address import lock_mac, matching_mac, normalized_mac
from authentication.views.agent_management_api import process_registration
from authentication.views.device_posturing import PACKAGE_NAME, valid_task_id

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
            uid not in (None, device_id) or normalized_mac(address) != mac
            for uid, address in records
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
            "hostname": 255,
            "ip_address": 50,
            "device_unique_id": 64,
            "integrity_hash": 64,
            "bios_uuid": 50,
            "baseboard_serial": 50,
            "disk_serial": 50,
            "device_manufacturer": 100,
            "device_model": 100,
            "cpu_model": 4096,
            "tpm_ek_key": 65536,
            "device_unique_id_509X": 65536,
            "client_certificate_pem": 65536,
            "ca_certificate_chain_pem": 65536,
        }.items():
            value = information.get(field)
            if value is not None and (
                not isinstance(value, str) or len(value) > limit or "\x00" in value
            ):
                raise ValueError
        with transaction.atomic():
            lock_mac(mac)
            if identity_conflict(device_id, mac):
                return JsonResponse(
                    {"error": "Cihaz kimliği veya MAC adresi başka bir kayda ait."}, status=409
                )
            response = process_registration(information, agent_id=device_id)
            if response.status_code >= 500:
                return JsonResponse({"error": "Cihaz kaydı tamamlanamadı."}, status=503)
            if response.status_code in (400, 409):
                return JsonResponse(response.data, status=response.status_code)
            devices = User.objects.filter(matching_mac(mac))
            if response.status_code == 202 or response.data.get("status") == "denied":
                devices = devices.filter(pmys_device_id=device_id, last_seen__isnull=False)
            devices.update(pmys_device_id=device_id, last_seen=timezone.now())
            Pending.objects.filter(matching_mac(mac)).update(pmys_device_id=device_id)
        return JsonResponse({"ok": True, "registration": response.data})
    except (KeyError, ValueError, TypeError):
        return JsonResponse({"error": "Invalid heartbeat"}, status=400)
    except IntegrityError:
        return JsonResponse({"error": "Cihaz kimliği güncellenemedi."}, status=409)


def valid_query_reply(kind, result):
    status = result.get("status")
    message = result.get("message", "")
    if not isinstance(message, str) or "\x00" in message:
        return False
    value = result.get("data")
    if kind == "firewall_check":
        return status in ("active", "inactive")
    if kind == "version_check":
        if status != "success" or not isinstance(value, dict):
            return False
        return all(
            isinstance(value.get(key, ""), str) and "\x00" not in value.get(key, "")
            for key in ("os_name", "version_id", "version", "id_like")
        ) and bool(value.get("os_name", "").strip())
    if kind == "package_search":
        if status == "not_found":
            return value in (None, "")
        return (
            status == "installed"
            and isinstance(value, str)
            and "\x00" not in value
            and bool(value.strip())
        )
    return False


def query_result(data):
    context = data.get("query", {})
    result = data.get("result", {})
    success = data.get("success")
    state = data.get("status")
    if not isinstance(context, dict) or type(success) is not bool:
        raise ValueError
    if state is not None and (
        state not in ("succeeded", "failed", "cancelled") or (state == "succeeded") != success
    ):
        raise ValueError
    if not success:
        if not context and isinstance(result, dict):
            context = result
        message = data.get("error") or (
            "Sorgu iptal edildi." if state == "cancelled" else "Sorgu tamamlanamadı."
        )
        if not isinstance(message, str) or "\x00" in message:
            raise ValueError
        result = {"status": "error", "message": message[:1000]}
    if not isinstance(result, dict):
        raise ValueError
    kind = context.get("query_type") or result.get("query_type")
    if not kind and not success:
        kind = "posture_query"
    if kind not in ("version_check", "package_search", "firewall_check", "posture_query"):
        raise ValueError
    if result.get("query_type", kind) != kind or (success and not valid_query_reply(kind, result)):
        raise ValueError
    parameter = None
    if kind == "package_search":
        parameter = context.get("query_param", result.get("query_param"))
        if not isinstance(parameter, str) or not PACKAGE_NAME.fullmatch(parameter):
            raise ValueError
        if result.get("query_param", parameter) != parameter:
            raise ValueError
    elif any(item.get("query_param") not in (None, "") for item in (context, result)):
        raise ValueError
    return {**result, "query_type": kind, "query_param": parameter}


@require_POST
def result(request):
    try:
        data = body(request)
        device_id = device_uuid(data)
        task_id = data["task_id"]
        if not valid_task_id(task_id):
            raise ValueError
        action = data.get("action")
        if action not in ("posture_query", "collect-identity", "initialize-tpm"):
            raise ValueError
        payload = query_result(data) if action == "posture_query" else data.get("result")
        content = json.dumps(
            [action, data.get("success"), payload],
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        digest = hashlib.sha256(content.encode()).hexdigest()
        with transaction.atomic():
            receipt, created = TaskReceipt.objects.get_or_create(
                task_id=task_id, defaults={"device_id": device_id, "result_digest": digest}
            )
            if not created:
                if receipt.device_id != device_id:
                    return JsonResponse({"error": "Görev başka bir cihaza ait."}, status=409)
                if receipt.result_digest is not None and receipt.result_digest != digest:
                    return JsonResponse(
                        {"error": "Bu görev için farklı bir sonuç kaydedilmiş."}, status=409
                    )
                return JsonResponse({"ok": True, "duplicate": True})
            if action != "posture_query":
                return JsonResponse({"ok": True})
            device = User.objects.select_for_update().filter(pmys_device_id=device_id).first()
            if not device:
                raise ValueError
            DevicePostTablo.objects.create(
                device=device,
                query_type=payload["query_type"],
                query_param=payload["query_param"],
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
            "threats": Threat.objects.filter(is_resolved=False, is_archived=False).count(),
            "connected": User.objects.filter(
                last_seen__gte=timezone.now() - User.ONLINE_WINDOW
            ).count(),
        }
    )
