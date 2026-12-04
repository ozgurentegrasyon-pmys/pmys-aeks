import logging
import subprocess
from urllib.parse import urlencode

from django.db import transaction
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse

from authentication.models import AdminUserInfo, User
from authentication.utils import log_action
from pmys_integration.radius import ROLE_GROUPS, set_device_role

logger = logging.getLogger(__name__)

def role_result(request, query, **notice):
    url = reverse("forum_yetki_new") + "?" + urlencode({"q": query, **notice})
    if request.get_preferred_type(["text/html", "application/json"]) == "application/json":
        return JsonResponse({"redirect": url})
    return redirect(url)


def forum_auth_yetki(request):
    search_query = request.GET.get("q", "")
    if request.method == "POST":
        user_id = request.POST.get("device_id")
        selected_role_str = request.POST.get("role")
        search_query = request.POST.get("q", "")
        try:
            selected_role = int(selected_role_str)
            new_radcheck_username = ROLE_GROUPS[selected_role]
        except (KeyError, ValueError, TypeError):
            error = "Geçerli bir cihaz rolü seçin."
            log_action(
                user=request.user,
                action_type="Hata (Yetkilendirme)",
                message=f"Yönetici {request.user.username}, geçersiz bir rol atamaya çalıştı.",
            )
            return role_result(request, search_query, error=error)
        try:
            with transaction.atomic():
                user_instance = get_object_or_404(User.objects.select_for_update(), pk=user_id)
                old_role_display = user_instance.get_role_display()
                user_instance.role = selected_role
                user_instance.save(update_fields=["role"])
                set_device_role(user_instance.mac_address, selected_role)
            admin_info = AdminUserInfo.objects.first()
            if (
                not admin_info
                or not admin_info.switch_ip
                or (not admin_info.coa_port)
                or (not admin_info.shared_secret_key)
            ):
                coa_message = "**UYARI:** Yönetici/RADIUS bilgileri eksik, CoA Disconnect isteği gönderilemedi."
                logger.warning(f"CoA bilgileri eksik: {user_instance.hostname}")
            else:
                mac_address_coa_format = user_instance.mac_address
                try:
                    subprocess.run(
                        [
                            "radclient",
                            "-x",
                            f"{admin_info.switch_ip}:{admin_info.coa_port}",
                            "disconnect",
                            admin_info.shared_secret_key,
                        ],
                        input=f"Calling-Station-Id = {mac_address_coa_format}\n",
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=15,
                    )
                    logger.info(f"CoA Disconnect başarılı. Cihaz: {user_instance.hostname}")
                    coa_message = (
                        "CoA Disconnect isteği başarıyla gönderildi. Cihazın oturumu kesildi."
                    )
                except subprocess.CalledProcessError as coa_e:
                    logger.error(
                        f"CoA Disconnect gönderilirken hata oluştu. Cihaz: {user_instance.hostname}, Hata: {coa_e.stderr.strip()}",
                        exc_info=True,
                    )
                    error_output = coa_e.stderr.strip()
                    if (
                        "Session-Context-Not-Found" in error_output
                        or "No valid Session" in error_output
                    ):
                        coa_message = "**BİLGİ:** CoA Disconnect isteği reddedildi (Hata: Oturum Bulunamadı). Cihaz muhtemelen zaten bağlı değil veya oturumu kapalı. Yeni rol, cihaz bir sonraki bağlandığında devreye girecektir."
                    elif "Disconnect-NAK" in error_output:
                        coa_message = f"**UYARI:** Rol güncellendi ANCAK CoA Disconnect isteği reddedildi (NAK). Sunucu detay: {error_output}"
                    else:
                        coa_message = f"**UYARI:** Rol güncellendi ANCAK CoA Disconnect isteği gönderilemedi. Hata: {error_output}"
                except Exception as coa_gen_e:
                    logger.error(
                        f"CoA Disconnect sırasında genel hata oluştu: {coa_gen_e}", exc_info=True
                    )
                    coa_message = (
                        "**GENEL HATA:** CoA Disconnect sırasında bilinmeyen bir hata oluştu."
                    )
            log_action(
                user=request.user,
                action_type="Rol Ataması Başarılı (Calling-Station-Id/CoA)",
                message=f"Yönetici {request.user.username}, '{user_instance.hostname}' cihazına rolünü '{old_role_display}' -> '{new_radcheck_username}' (Calling-Station-Id) olarak güncelledi. CoA Durumu: {coa_message}",
                related_object=user_instance,
            )
            message = (
                f"Cihazın ({user_instance.hostname}) rolü başarıyla güncellendi. {coa_message}"
            )
            return role_result(request, search_query, message=message)
        except Exception as e:
            logger.error(f"Cihaz rolü atanırken genel hata oluştu: {e}", exc_info=True)
            error = "Rol güncellemesi tamamlanamadı. Cihaz kaydını kontrol edin."
            log_action(
                user=request.user,
                action_type="Hata (Rol Ataması)",
                message=f"Yönetici {request.user.username}, cihazına rol atarken bir hata oluştu: {str(e)}",
            )
            return role_result(request, search_query, error=error)
    if search_query:
        users = User.objects.filter(
            Q(hostname__icontains=search_query)
            | Q(ip_address__icontains=search_query)
            | Q(mac_address__icontains=search_query)
        )
    else:
        users = User.objects.filter(last_seen__isnull=False)
    role_labels = {"MGMT": "Yönetim", "PERSONEL": "Personel", "MISAFIR": "Misafir", "IOT": "IoT cihazı", "KARAN": "Karantina"}
    roles_with_descriptions = [
        {"value": value, "name": role_labels.get(group, group), "desc": f"RADIUS grubu: {group}"}
        for value, group in ROLE_GROUPS.items()
    ]
    context = {
        "users": users,
        "roles": roles_with_descriptions,
        "message": request.GET.get("message") if request.GET.get("message") else None,
        "error": request.GET.get("error") if request.GET.get("error") else None,
        "q": search_query,
    }
    return render(request, "authentication/new_forum_auth_yetki.html", context)
