from ipaddress import IPv4Address
from urllib.parse import unquote

from django.db import transaction
from django.views.decorators.cache import never_cache
from rest_framework.decorators import api_view
from rest_framework.response import Response

from authentication.models.admin_info import AdminUserInfo
from authentication.utils import log_action


NETWORK_FIELDS = ("ap_ip", "switch_ip", "firewall_ip", "coa_port", "shared_secret_key")


def public_network_settings(admin):
    return {
        "revision": admin.network_revision,
        "ap_ip": admin.ap_ip or "",
        "switch_ip": admin.switch_ip or "",
        "firewall_ip": admin.firewall_ip or "",
        "coa_port": admin.coa_port,
        "has_shared_secret": bool(admin.shared_secret_key),
    }


def validated_changes(payload):
    if not isinstance(payload, dict) or set(payload) - {*NETWORK_FIELDS, "revision"}:
        raise ValueError("Tanınmayan ağ ayarı.")
    if type(payload.get("revision")) is not int or payload["revision"] < 0:
        raise ValueError("Güncel ayarları yükleyip yeniden deneyin.")
    result = {}
    for key in NETWORK_FIELDS:
        if key not in payload:
            continue
        value = payload[key]
        if key == "shared_secret_key":
            if value in ("", None):
                continue
            if (
                not isinstance(value, str)
                or not value.strip()
                or len(value) > 255
                or not value.isprintable()
            ):
                raise ValueError(
                    "Paylaşılan anahtar en çok 255 yazdırılabilir karakter içerebilir."
                )
            result[key] = value
        elif value in ("", None):
            result[key] = None
        elif key == "coa_port":
            if type(value) is int:
                port = value
            elif (
                isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 5
            ):
                port = int(value)
            else:
                raise ValueError("CoA portu 1 ile 65535 arasında bir tam sayı olmalıdır.")
            if not 1 <= port <= 65535:
                raise ValueError("CoA portu 1 ile 65535 arasında bir tam sayı olmalıdır.")
            result[key] = port
        else:
            try:
                if not isinstance(value, str):
                    raise ValueError()
                address = IPv4Address(value)
                if address.is_multicast or address.is_unspecified or int(address) == 0xFFFFFFFF:
                    raise ValueError()
            except ValueError:
                raise ValueError("Ağ cihazı için geçerli bir tekil IPv4 adresi girin.") from None
            result[key] = str(address)
    return result


@never_cache
@api_view(["GET", "PATCH", "POST"])
def network_settings(request):
    if request.method == "GET":
        admin = AdminUserInfo.objects.filter(pk=1).first() or AdminUserInfo(pk=1)
        return Response(public_network_settings(admin))
    actor = getattr(request._request, "pmys_username", "")
    if not actor and request.path_info.startswith("/internal/"):
        actor = unquote(request.headers.get("X-PMYS-Actor", ""))
    if not actor or len(actor) > 150 or not actor.isprintable():
        return Response({"error": "Yönetici kimliği gerekli."}, status=403)
    try:
        changes = validated_changes(request.data)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=422)
    with transaction.atomic():
        records = AdminUserInfo.objects.select_for_update()
        admin = records.filter(pk=1).first()
        if admin is None:
            admin = AdminUserInfo(pk=1)
            if request.data["revision"] == 0 and any(
                getattr(admin, key) != value for key, value in changes.items()
            ):
                admin, _ = records.get_or_create(pk=1)
        if admin.network_revision != request.data["revision"]:
            return Response(
                {"error": "Ağ ayarları değişti. Güncel değerleri yükleyip yeniden deneyin."},
                status=409,
            )
        dirty = {key: value for key, value in changes.items() if getattr(admin, key) != value}
        if dirty:
            for key, value in dirty.items():
                setattr(admin, key, value)
            admin.network_revision += 1
            admin.save(update_fields=[*dirty, "network_revision"])
            log_action(
                user=request.user,
                action_type="Ağ ayarları güncellendi",
                message=f"{actor} ağ ve RADIUS ayarlarını güncelledi.",
            )
        return Response({**public_network_settings(admin), "message": "Ağ ayarları kaydedildi."})
