import re

import requests
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .history import history_page
from authentication.models.base import User
from authentication.models.device_post_tablo import DevicePostTablo
from pmys_integration.common import submit_task
from pmys_integration.models import TaskReceipt


PACKAGE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.+:*-]{0,199}")
QUERY_LABELS = {
    "firewall_check": "Güvenlik duvarı",
    "version_check": "İşletim sistemi sürümü",
    "package_search": "Paket arama",
    "posture_query": "Cihaz sorgusu",
}


def valid_task_id(key):
    return isinstance(key, str) and 0 < len(key) <= 128 and key.isprintable() and key == key.strip()


@require_GET
def device_posturing_view(request):
    tasks = request.GET.getlist("task")
    if tasks:
        if len(tasks) > 100 or not all(valid_task_id(key) for key in tasks):
            return JsonResponse({"error": "Geçersiz görev listesi."}, status=400)
        completed = TaskReceipt.objects.filter(task_id__in=tasks).values_list("task_id", flat=True)
        return JsonResponse({"completed": list(completed)})
    online_threshold = timezone.now() - User.ONLINE_WINDOW
    online_devices = User.objects.filter(last_seen__gte=online_threshold).order_by(
        "-last_seen", "-pk"
    )
    history = DevicePostTablo.objects.select_related("device").order_by("-timestamp", "-pk")
    page = history_page(request, history, 200)
    for row in page.object_list:
        row.query_label = QUERY_LABELS.get(row.query_type, row.query_type)
    return render(
        request,
        "authentication/device_posturing.html",
        {"online_devices": online_devices, "posture_results": page},
    )


def failure(message, code):
    return Response({"status": "error", "message": message}, status=code)


@api_view(["POST"])
def send_query_to_agent(request):
    if not isinstance(request.data, dict):
        return failure("Geçersiz sorgu.", 400)
    device_id = str(request.data.get("device_id", ""))
    if not re.fullmatch("[1-9][0-9]{0,18}", device_id) or int(device_id) >= 2**63:
        return failure("Geçerli bir cihaz seçin.", 400)
    kind = request.data.get("query_type")
    if kind not in ("firewall_check", "version_check", "package_search"):
        return failure("Geçersiz sorgu türü.", 400)
    parameter = None
    if kind == "package_search":
        value = request.data.get("query_param")
        if not isinstance(value, str) or not PACKAGE_NAME.fullmatch(value.strip()):
            return failure("Geçerli bir paket adı girin.", 400)
        parameter = value.strip()
    device = User.objects.filter(pk=device_id).first()
    if not device:
        return failure("Cihaz bulunamadı.", 404)
    if not device.pmys_device_id:
        return failure("Bu cihazın ajan bağlantısı yok.", 409)
    if not device.is_online:
        return failure("Cihaz artık çevrimiçi değil. Listeyi yenileyin.", 409)
    started = timezone.now()
    try:
        task = submit_task(
            device.pmys_device_id, "posture_query", {"query_type": kind, "query_param": parameter}
        )
    except requests.HTTPError as exc:
        if exc.response is not None and exc.response.status_code in (404, 409):
            return failure("Cihaz kaydını ve AEKS bağlantısını kontrol edin.", 409)
        return failure("Sorgu sıraya alınamadı.", 503)
    except (ValueError, requests.RequestException):
        return failure("Görev hizmetine ulaşılamadı.", 503)
    if not isinstance(task, dict) or not valid_task_id(task.get("id")):
        return failure("Görev numarası alınamadı.", 502)
    receipt = TaskReceipt.objects.filter(task_id=task["id"]).first()
    if receipt and (receipt.device_id != device.pmys_device_id or receipt.received_at < started):
        return failure("Görev numarası daha önce kullanılmış. Sorguyu yeniden gönderin.", 502)
    return Response(
        {"status": "queued", "message": "Sorgu sıraya alındı.", "task_id": task["id"]}, status=202
    )


@api_view(["DELETE"])
def delete_posture_result(request, result_id):
    if not 0 < result_id < 2**63:
        return failure("Geçersiz sonuç numarası.", 400)
    count, _ = DevicePostTablo.objects.filter(pk=result_id).delete()
    message = "Sorgu sonucu silindi." if count else "Sorgu sonucu zaten kaldırılmış."
    return Response({"status": "success", "message": message})
