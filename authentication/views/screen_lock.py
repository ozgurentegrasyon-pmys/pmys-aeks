from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.http import require_POST
import json
from authentication.models.admin_info import AdminUserInfo
from django.urls import reverse
from authentication.utils import log_action
from django.utils import timezone


def lock_screen_view(request):
    is_locked = request.session.get("is_locked", False)
    elapsed_seconds = 0
    if is_locked and "lock_timestamp" in request.session:
        current_timestamp = int(timezone.now().timestamp())
        lock_timestamp = request.session.get("lock_timestamp", current_timestamp)
        elapsed_seconds = current_timestamp - lock_timestamp
    return render(
        request,
        "authentication/lock.html",
        {"is_locked": is_locked, "elapsed_seconds": elapsed_seconds},
    )


@require_POST
def start_lock(request):
    try:
        admin_info, _ = AdminUserInfo.objects.get_or_create(pk=1)
        if not admin_info.has_password():
            log_action(
                user=request.user,
                action_type="Hata (Ekran Kilidi)",
                message=f"Yönetici {request.user.username}, şifresi olmadan ekran kilidini başlatmaya çalışıldı.",
            )
            return JsonResponse(
                {
                    "status": "error",
                    "has_no_password": True,
                    "message": "Önce kendinize bir şifre ayarlamanız gerekiyor. Profil/Ayarlar sayfasından yapabilirsiniz.",
                },
                status=400,
            )
        data = json.loads(request.body)
        password = data.get("password")
        if not password:
            log_action(
                user=request.user,
                action_type="Hata (Ekran Kilidi)",
                message=f"Yönetici {request.user.username}, şifre girmeden ekran kilidini başlatmaya çalıştı.",
            )
            return JsonResponse({"status": "error", "message": "Şifre girilmedi."}, status=400)
        if admin_info.check_password(password):
            request.session["is_locked"] = True
            request.session["lock_timestamp"] = int(timezone.now().timestamp())
            log_action(
                user=request.user,
                action_type="Ekran Kilitlendi",
                message=f"Yönetici {request.user.username}, ekranı başarıyla kilitledi.",
            )
            return JsonResponse({"status": "success", "message": "Kilit aktif."})
        else:
            log_action(
                user=request.user,
                action_type="Hata (Ekran Kilidi)",
                message=f"Yönetici {request.user.username}, ekranı kilitlerken yanlış şifre girdi.",
            )
            return JsonResponse({"status": "error", "message": "Yanlış şifre."}, status=401)
    except Exception as e:
        log_action(
            user=request.user,
            action_type="Hata (Ekran Kilidi)",
            message=f"Yönetici {request.user.username}, ekranı kilitlerken bir hata oluştu: {str(e)}",
        )
        return JsonResponse({"status": "error", "message": str(e)}, status=500)


@require_POST
def unlock_screen_view(request):
    try:
        data = json.loads(request.body)
        password = data.get("password")
        admin_info, _ = AdminUserInfo.objects.get_or_create(pk=1)
        if not password:
            log_action(
                user=request.user,
                action_type="Hata (Ekran Kilidi)",
                message=f"Yönetici {request.user.username}, şifre girmeden kilidi açmaya çalıştı.",
            )
            return JsonResponse({"status": "error", "message": "Şifre girilmedi."}, status=400)
        if admin_info.check_password(password):
            request.session["is_locked"] = False
            request.session["lock_timestamp"] = 0
            log_action(
                user=request.user,
                action_type="Ekran Kilidi Açıldı",
                message=f"Yönetici {request.user.username}, ekran kilidini başarıyla açtı.",
            )
            return JsonResponse(
                {
                    "status": "success",
                    "message": "Kilit kaldırıldı.",
                    "redirect_url": reverse("dashboard"),
                }
            )
        else:
            log_action(
                user=request.user,
                action_type="Hata (Ekran Kilidi)",
                message=f"Yönetici {request.user.username}, ekran kilidini açarken yanlış şifre girdi.",
            )
            return JsonResponse({"status": "error", "message": "Yanlış şifre."}, status=401)
    except Exception as e:
        log_action(
            user=request.user,
            action_type="Hata (Ekran Kilidi)",
            message=f"Yönetici {request.user.username}, ekran kilidini açarken bir hata oluştu: {str(e)}",
        )
        return JsonResponse({"status": "error", "message": str(e)}, status=500)


def screen_lock_status_view(request):
    lock_status = request.session.get("is_locked", False)
    return JsonResponse({"is_locked": lock_status, "timer": 0})
