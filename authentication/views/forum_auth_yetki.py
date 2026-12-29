import logging
import subprocess
from tempfile import NamedTemporaryFile
from urllib.parse import urlencode

from django.db import DatabaseError, transaction
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from pmys_integration.radius import ROLE_GROUPS, set_device_role

from authentication.device_address import matching_mac, normalized_mac
from authentication.models import AdminUserInfo, User
from authentication.utils import log_action

from .devices import (
    clear_group,
    device_locked,
    device_rows,
    filter_devices,
    role_choices,
    stale_record,
)

logger = logging.getLogger(__name__)


def role_result(request, query, status=200, **notice):
    url = reverse("forum_yetki_new") + "?" + urlencode({"q": query, **notice})
    if request.get_preferred_type(["text/html", "application/json"]) == "application/json":
        if status >= 400:
            return JsonResponse(notice, status=status)
        return JsonResponse({"redirect": url})
    return redirect(url)


def refresh_session(mac):
    settings = AdminUserInfo.objects.filter(pk=1).first()
    if not settings or not (
        settings.switch_ip and settings.coa_port and settings.shared_secret_key
    ):
        return "CoA ayarları eksik. Yeni rol bir sonraki bağlantıda uygulanacak."
    try:
        with NamedTemporaryFile("w", encoding="utf-8") as secret:
            secret.write(settings.shared_secret_key + "\n")
            secret.flush()
            subprocess.run(
                [
                    "radclient",
                    "-S",
                    secret.name,
                    f"{settings.switch_ip}:{settings.coa_port}",
                    "disconnect",
                ],
                input=f"Calling-Station-Id = {mac}\n",
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
        return "Oturum sonlandırıldı. Yeni rol yeniden bağlanıldığında uygulanacak."
    except subprocess.CalledProcessError as error:
        output = (error.stderr or "") + (error.stdout or "")
        if "Session-Context-Not-Found" in output or "No valid Session" in output:
            return "Açık oturum bulunamadı. Yeni rol bir sonraki bağlantıda uygulanacak."
        if "Disconnect-NAK" in output:
            return (
                "Ağ cihazı oturumu kapatmayı reddetti. Yeni rol bir sonraki bağlantıda uygulanacak."
            )
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        logger.warning("Oturum sonlandırma isteği tamamlanamadı.")
    return "Oturum kapatılamadı. Yeni rol bir sonraki bağlantıda uygulanacak."


def forum_auth_yetki(request):
    query = request.GET.get("q", "").strip()
    if request.method == "POST":
        query = request.POST.get("q", "").strip()
        row_id = request.POST.get("device_id", "")
        role = request.POST.get("role")
        if not row_id.isascii() or not row_id.isdecimal() or len(row_id) > 18:
            return role_result(request, query, 400, error="Geçerli bir cihaz seçin.")
        if role not in {str(value) for value in ROLE_GROUPS}:
            return role_result(request, query, 400, error="Geçerli bir cihaz rolü seçin.")
        role = int(role)
        try:
            with transaction.atomic():
                device = User.objects.select_for_update().filter(pk=row_id).first()
                if not device:
                    return role_result(request, query, 404, error="Cihaz artık kayıtlı değil.")
                if stale_record(request.POST, device):
                    return role_result(
                        request, query, 409, error="Cihaz bilgileri değişti. Sayfayı yenileyin."
                    )
                expected = request.POST.get("expected_role")
                if expected is not None and expected != str(device.role):
                    return role_result(
                        request, query, 409, error="Cihazın rolü değişti. Sayfayı yenileyin."
                    )
                if device_locked(device) and role != 5:
                    return role_result(
                        request, query, 409, error="Önce cihazın güvenlik kısıtlamasını giderin."
                    )
                mac = normalized_mac(device.mac_address)
                if not mac:
                    return role_result(
                        request, query, 409, error="Önce cihazın MAC adresini düzeltin."
                    )
                if User.objects.exclude(pk=device.pk).filter(matching_mac(mac)).exists():
                    return role_result(
                        request, query, 409, error="MAC adresi birden fazla cihazla eşleşiyor."
                    )
                previous = device.get_radius_group_name()
                device.role = role
                device.save(update_fields=["role"])
                set_device_role(device.mac_address, role)
                clear_group(device.mac_address)
                log_action(
                    user=request.user,
                    action_type="Rol Ataması Başarılı (Calling-Station-Id/CoA)",
                    message=f"{device.hostname} cihazının önceki grubu {previous}, yeni grubu {ROLE_GROUPS[role]}.",
                    related_object=device,
                )
        except Exception:
            logger.exception("Cihaz rolü kaydedilemedi")
            return role_result(
                request, query, 500, error="Rol kaydedilemedi. Cihaz kaydını kontrol edin."
            )
        try:
            result = refresh_session(mac)
        except DatabaseError:
            logger.warning("Rol kaydedildi ancak CoA ayarları okunamadı.")
            result = "Oturum yenilenemedi. Yeni rol bir sonraki bağlantıda uygulanacak."
        return role_result(
            request, query, message=f"{device.hostname} cihazının rolü güncellendi. {result}"
        )
    users = filter_devices(User.objects.all(), query)
    focus = request.GET.get("device_id", "")
    error = request.GET.get("error")
    if focus:
        if focus.isascii() and focus.isdecimal() and len(focus) <= 18:
            users = users.filter(pk=focus)
            if not users:
                error = "Cihaz bulunamadı."
        else:
            users = users.none()
            error = "Geçerli bir cihaz seçin."
    roles = role_choices()
    return render(
        request,
        "authentication/new_forum_auth_yetki.html",
        {
            "users": device_rows(users, roles),
            "roles": roles,
            "message": request.GET.get("message"),
            "error": error,
            "q": query,
            "focused": focus,
        },
    )
