import json
from datetime import timedelta

from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from authentication.models.admin_info import AdminUserInfo, ScreenLock
from authentication.utils import log_action


def state(request):
    locked = getattr(request, "pmys_locked_at", None)
    return {
        "is_locked": bool(locked),
        "timer": max(0, int((timezone.now() - locked).total_seconds())) if locked else 0,
    }


@never_cache
@require_GET
def lock_screen_view(request):
    admin = AdminUserInfo.objects.filter(pk=1).first()
    return render(
        request,
        "authentication/lock.html",
        {
            **state(request),
            "has_password": bool(admin and admin.has_password()),
            "can_manage": request.headers.get("X-PMYS-Administrator") == "1",
        },
    )


def failure(message, status=400, **extra):
    return JsonResponse({"status": "error", "message": message, **extra}, status=status)


@transaction.atomic
def change_lock(request, lock):
    try:
        data = json.loads(request.body)
    except (ValueError, UnicodeError):
        return failure("Geçersiz istek.")
    password = data.get("password") if isinstance(data, dict) else None
    if not isinstance(password, str) or not password.strip() or len(password) > 1024:
        return failure("Kilit parolasını girin.")
    if not request.pmys_session:
        return failure("Oturum bilgisi alınamadı. Yeniden giriş yapın.", 403)
    admin = AdminUserInfo.objects.select_for_update().filter(pk=1).first()
    if not admin or not admin.has_password():
        return failure("AEKS ekran kilidi parolası belirlenmemiş.", has_no_password=True)
    if not admin.check_password(password):
        log_action(request.user, "Ekran kilidi", "Kilit parolası doğrulanamadı.")
        return failure("Kilit parolası yanlış.", 401)
    result = {"status": "success", "is_locked": lock}
    if lock:
        ScreenLock.objects.filter(locked_at__lt=timezone.now() - timedelta(days=7)).delete()
        _, changed = ScreenLock.objects.get_or_create(session_key=request.pmys_session)
        result["message"] = "AEKS ekranı kilitlendi."
    else:
        changed, _ = ScreenLock.objects.filter(session_key=request.pmys_session).delete()
        result.update(message="Kilit açıldı.", redirect_url=reverse("dashboard"))
    if changed:
        log_action(request.user, "Ekran kilidi", result["message"])
    return JsonResponse(result)


@require_POST
def start_lock(request):
    return change_lock(request, True)


@require_POST
def unlock_screen_view(request):
    return change_lock(request, False)


@never_cache
@require_GET
def screen_lock_status_view(request):
    return JsonResponse(state(request))
