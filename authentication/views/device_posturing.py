from pmys_integration.common import submit_task
from django.core.paginator import Paginator
from django.shortcuts import render
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from authentication.models.base import User
from authentication.models.device_post_tablo import DevicePostTablo
from django.utils import timezone
import requests


def device_posturing_view(request):
    online_threshold = timezone.now() - User.ONLINE_WINDOW
    online_devices = User.objects.filter(last_seen__gte=online_threshold).order_by("-last_seen")
    history = DevicePostTablo.objects.select_related("device").order_by("-timestamp", "-pk")
    page = Paginator(history, 200).get_page(request.GET.get("page"))
    return render(
        request,
        "authentication/device_posturing.html",
        {"online_devices": online_devices, "posture_results": page},
    )


@api_view(["POST"])
def send_query_to_agent(request):
    device_id = request.data.get("device_id")
    query_type = request.data.get("query_type")
    if query_type not in {"firewall_check", "version_check", "package_search"}:
        return Response({"status": "error", "message": "Geçersiz sorgu türü"}, status=400)
    try:
        device = User.objects.get(id=device_id)
        task = submit_task(
            device.pmys_device_id,
            "posture_query",
            {"query_type": query_type, "query_param": request.data.get("query_param")},
        )
        return Response(
            {
                "status": "queued",
                "message": "Sorgu ajana gönderildi. Sonuçlar tamamlandığında tabloda görünür.",
                "task_id": task["id"],
            },
            status=202,
        )
    except User.DoesNotExist:
        return Response({"status": "error", "message": "Cihaz bulunamadı"}, status=404)
    except (ValueError, requests.RequestException):
        return Response({"status": "error", "message": "Görev gönderilemedi"}, status=503)


@api_view(["DELETE"])
@permission_classes([])
def delete_posture_result(request, result_id):
    count, _ = DevicePostTablo.objects.filter(pk=result_id).delete()
    message = "Sorgu sonucu silindi." if count else "Sorgu sonucu zaten kaldırılmış."
    return Response({"status": "success", "message": message})
