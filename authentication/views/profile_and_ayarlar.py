from django.db import transaction
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET
from rest_framework.decorators import api_view
from rest_framework.response import Response

from authentication.models.admin_info import AdminUserInfo, ScreenLock
from authentication.utils import log_action
from authentication.views.network_settings import public_network_settings


@never_cache
@api_view(["GET"])
def get_admin_info(request):
    admin = AdminUserInfo.objects.filter(pk=1).first() or AdminUserInfo(pk=1)
    return Response(
        {
            "username": admin.username,
            "has_password": admin.has_password(),
            "can_manage": request.headers.get("X-PMYS-Administrator") == "1",
            **public_network_settings(admin),
        }
    )


def check_current(request, admin):
    if not admin.has_password():
        return
    current = request.data.get("current_password")
    if not isinstance(current, str) or not current or len(current) > 1024:
        return Response({"error": "Mevcut kilit parolasını girin."}, status=400)
    if not admin.check_password(current):
        log_action(request.user, "Ayar değişikliği reddedildi", "Kilit parolası doğrulanamadı.")
        return Response({"error": "Mevcut kilit parolası yanlış."}, status=401)


@api_view(["POST"])
@transaction.atomic
def update_admin_username(request):
    value = request.data.get("new_username") if isinstance(request.data, dict) else None
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > 100
        or not value.isprintable()
    ):
        return Response({"error": "1 ile 100 karakter arasında geçerli bir ad girin."}, status=400)
    value = value.strip()
    if AdminUserInfo.objects.exclude(pk=1).filter(username=value).exists():
        return Response({"error": "Bu ad kullanılıyor."}, status=409)
    admin, _ = AdminUserInfo.objects.select_for_update().get_or_create(pk=1)
    denied = check_current(request, admin)
    if denied is not None:
        return denied
    if request.data.get("expected_username", admin.username) != admin.username:
        return Response(
            {
                "error": "Yönetici adı değişti. Güncel adı yükleyip yeniden deneyin.",
                "current_username": admin.username,
            },
            status=409,
        )
    if admin.username != value:
        admin.username = value
        admin.save(update_fields=["username"])
        log_action(request.user, "Yönetici adı değiştirildi", "AEKS yönetici adı güncellendi.")
    return Response({"message": "Yönetici adı kaydedildi.", "username": admin.username})


@api_view(["POST"])
@transaction.atomic
def set_admin_password(request):
    new = request.data.get("new_password") if isinstance(request.data, dict) else None
    if not isinstance(new, str) or not new.strip() or len(new) > 1024:
        return Response({"error": "Geçerli bir kilit parolası girin."}, status=400)
    admin, _ = AdminUserInfo.objects.select_for_update().get_or_create(pk=1)
    denied = check_current(request, admin)
    if denied is not None:
        return denied
    admin.set_password(new)
    log_action(
        request.user, "Kilit parolası değiştirildi", "AEKS ekran kilidi parolası kaydedildi."
    )
    return Response({"message": "Kilit parolası kaydedildi.", "has_password": True})


@api_view(["POST"])
@transaction.atomic
def remove_admin_password(request):
    if not isinstance(request.data, dict):
        return Response({"error": "Geçersiz istek."}, status=400)
    admin = AdminUserInfo.objects.select_for_update().filter(pk=1).first()
    if admin and admin.has_password():
        denied = check_current(request, admin)
        if denied is not None:
            return denied
        admin.remove_password()
        ScreenLock.objects.all().delete()
        log_action(
            request.user, "Kilit parolası kaldırıldı", "AEKS ekran kilidi parolası kaldırıldı."
        )
    return Response({"message": "Kilit parolası kaldırıldı.", "has_password": False})


@require_GET
def profile_page(request):
    return render(request, "authentication/profile_and_ayarlar.html")
