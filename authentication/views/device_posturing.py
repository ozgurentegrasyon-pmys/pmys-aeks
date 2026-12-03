from pmys_integration.common import submit_task
from django.shortcuts import render, get_object_or_404
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework import status
from authentication.models.base import User
from authentication.models.device_post_tablo import DevicePostTablo
from datetime import timedelta
from django.utils import timezone
import requests
import logging

logger = logging.getLogger(__name__)


def device_posturing_view(request):
    try:
        record_count = DevicePostTablo.objects.count()
        if record_count > 200:
            old_records_to_delete = DevicePostTablo.objects.order_by("timestamp")[200:]
            deleted_count, _ = old_records_to_delete.delete()
            logger.info(f"Veritabanından {deleted_count} adet eski DevicePostTablo kaydı silindi.")
        online_threshold = timezone.now() - timedelta(minutes=15)
        online_devices = User.objects.filter(last_seen__gte=online_threshold).order_by("-last_seen")
        posture_results = DevicePostTablo.objects.all().order_by("-timestamp")[:200]
        context = {"online_devices": online_devices, "posture_results": posture_results}
        return render(request, "authentication/device_posturing.html", context)
    except Exception as e:
        logger.error(f"device_posturing_view'da bir hata oluştu: {e}")
        return render(
            request,
            "authentication/device_posturing.html",
            {"online_devices": [], "error_message": "Cihazlar listelenirken bir hata oluştu."},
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
    try:
        record = get_object_or_404(DevicePostTablo, id=result_id)
        record.delete()
        logger.info(f"ID {result_id} olan sorgu sonucu başarıyla silindi.")
        return Response(
            {"status": "success", "message": "Sorgu sonucu başarıyla silindi."},
            status=status.HTTP_200_OK,
        )
    except Exception as e:
        logger.error(f"Sorgu sonucu silinirken bir hata oluştu: {e}")
        return Response(
            {"status": "error", "message": f"Bir hata oluştu: {str(e)}"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
