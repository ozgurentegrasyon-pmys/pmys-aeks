from django.shortcuts import render
from django.http import JsonResponse
from .history import history_page
from authentication.models import Notification
from django.views.decorators.http import require_GET
import json


@require_GET
def get_notifications(request):
    notifications = Notification.objects.all().order_by("-created_at", "-pk")
    context = {"notifications": history_page(request, notifications, 30)}
    return render(request, "authentication/bildirimler.html", context)


def mark_notifications_as_read(request):
    if request.method != "POST":
        return JsonResponse(
            {"success": False, "message": "Bu HTTP yöntemi desteklenmiyor."}, status=405
        )
    try:
        data = json.loads(request.body)
    except (ValueError, UnicodeDecodeError):
        return JsonResponse(
            {"success": False, "message": "Geçerli bir JSON nesnesi gönderin."}, status=400
        )
    ids = data.get("notification_ids") if isinstance(data, dict) else None
    if not isinstance(ids, list):
        return JsonResponse(
            {"success": False, "message": "Bildirim kimlikleri liste olarak gönderilmelidir."},
            status=400,
        )
    keys = []
    for value in ids:
        if (
            type(value) not in (int, str)
            or not str(value).isascii()
            or not str(value).isdecimal()
            or len(str(value)) > 19
        ):
            return JsonResponse(
                {"success": False, "message": "Bildirim kimliği geçersiz."}, status=400
            )
        key = int(value)
        if not 0 < key <= 2**63 - 1:
            return JsonResponse(
                {"success": False, "message": "Bildirim kimliği geçersiz."}, status=400
            )
        keys.append(key)
    updated = Notification.objects.filter(id__in=keys, is_read=False).update(is_read=True)
    return JsonResponse(
        {
            "success": True,
            "message": "Bildirimler okundu olarak işaretlendi.",
            "updated": updated,
            "unread_count": Notification.objects.filter(is_read=False).count(),
        }
    )


@require_GET
def get_unread_notification_count(request):
    unread_count = Notification.objects.filter(is_read=False).count()
    return JsonResponse({"unread_count": unread_count})


@require_GET
def get_new_notifications(request):
    try:
        new_notifications = Notification.objects.filter(is_read=False).order_by(
            "-created_at", "-pk"
        )
        notification_list = [
            {
                "id": notif.id,
                "message": notif.message,
                "type": notif.type,
                "display_type": notif.get_type_display(),
            }
            for notif in new_notifications
        ]
        return JsonResponse({"success": True, "notifications": notification_list})
    except Exception:
        return JsonResponse({"success": False, "message": "Bildirimler alınamadı."}, status=500)
