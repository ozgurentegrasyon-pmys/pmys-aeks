import json
from pathlib import Path
import subprocess
import sys
from threading import Thread

from django.conf import settings
from django.utils import timezone
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from authentication.inventory import inventory_network, selected_networks
from authentication.models.network_scan_device import NetworkScanDevice, TargetNetwork
from authentication.utils import log_action


def error(message, status):
    return JsonResponse({"status": "error", "message": message}, status=status)


def administrator(request):
    return request.headers.get("X-PMYS-Administrator") == "1"


def body(request):
    try:
        data = json.loads(request.body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Geçerli JSON gönderin.") from exc
    if not isinstance(data, dict):
        raise ValueError("Bir JSON nesnesi gönderin.")
    return data


@require_GET
def ag_tarama_sistem_view_1(request):
    devices = NetworkScanDevice.objects.order_by("ip_address")
    latest = devices.order_by("-last_scanned").values_list("last_scanned", flat=True).first()
    return render(
        request,
        "authentication/ag_tarama_sistem.html",
        {
            "scanned_devices": devices,
            "last_scan_time": latest,
            "selected_page": "ag_tarama_sistem",
            "can_manage_inventory": administrator(request),
        },
    )


@require_POST
def ag_tarama_sistem_view_2(request):
    if not administrator(request):
        return error("Ağ envanterini yenilemek için yönetici yetkisi gerekir.", 403)
    try:
        active = set(
            TargetNetwork.objects.filter(is_active=True).values_list("network_cidr", flat=True)
        )
        networks = selected_networks(body(request).get("networks_to_scan"), active)
    except ValueError as exc:
        return error(str(exc), 400)
    args = [
        sys.executable,
        str(Path(settings.BASE_DIR) / "manage.py"),
        "run_network_scan_command",
        "--networks",
        *(str(net) for net in networks),
    ]
    try:
        child = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        Thread(target=child.wait, daemon=True).start()
    except OSError:
        return error("Envanter yenilemesi başlatılamadı.", 503)
    log_action(
        user=request.user,
        action_type="Ağ envanteri",
        message="Yerel ağ envanteri yenilemesi istendi.",
    )
    return JsonResponse(
        {"status": "success", "message": "Envanter yenileme isteği alındı."}, status=202
    )


@require_http_methods(["GET", "POST"])
def manage_target_networks(request):
    if request.method == "GET":
        rows = []
        for obj in TargetNetwork.objects.order_by("-created_at"):
            try:
                display = str(inventory_network(obj.network_cidr))
                active = obj.is_active
            except ValueError:
                display = "Desteklenmeyen önceki ağ tanımı"
                active = False
            rows.append(
                {
                    "id": obj.pk,
                    "network_cidr": display,
                    "is_active": active,
                    "created_at": timezone.localtime(obj.created_at).strftime("%d.%m.%Y %H:%M"),
                }
            )
        return JsonResponse({"networks": rows})
    if not administrator(request):
        return error("Hedef ağları değiştirmek için yönetici yetkisi gerekir.", 403)
    try:
        network = inventory_network(body(request).get("network_cidr"))
    except ValueError as exc:
        return error(str(exc), 400)
    obj, created = TargetNetwork.objects.get_or_create(network_cidr=str(network))
    if not created:
        return error("Bu ağ zaten tanımlı.", 409)
    log_action(
        user=request.user, action_type="Hedef ağ", message=f"Yerel ağ {obj.network_cidr} eklendi."
    )
    return JsonResponse({"status": "success", "message": "Ağ eklendi."}, status=201)


@require_http_methods(["DELETE"])
def delete_target_network(request, network_id):
    if not administrator(request):
        return error("Hedef ağları değiştirmek için yönetici yetkisi gerekir.", 403)
    deleted, _ = TargetNetwork.objects.filter(pk=network_id).delete()
    if not deleted:
        return error("Ağ bulunamadı.", 404)
    log_action(user=request.user, action_type="Hedef ağ", message="Yerel ağ tanımı kaldırıldı.")
    return JsonResponse({"status": "success", "message": "Ağ kaldırıldı."})
