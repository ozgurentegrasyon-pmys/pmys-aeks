from django.shortcuts import render, get_object_or_404, redirect
from authentication.models import User, AdminUserInfo
from django.db.models import Q
import logging
import psycopg2
from django.conf import settings
from pmys_integration.radius import ROLE_GROUPS
from authentication.utils import log_action
import subprocess

logger = logging.getLogger(__name__)

ROLE_TO_GROUP_MAP = ROLE_GROUPS
MAC_AUTH_ATTRIBUTE = "Calling-Station-Id"
MAC_AUTH_OP = "=="


def forum_auth_yetki(request):
    search_query = request.GET.get("q", "")
    if request.method == "POST":
        user_id = request.POST.get("device_id")
        selected_role_str = request.POST.get("role")
        search_query = request.POST.get("q", "")
        try:
            selected_role = int(selected_role_str)
            new_radcheck_username = ROLE_TO_GROUP_MAP.get(selected_role)
            if not new_radcheck_username:
                raise ValueError("Seçilen rol ID'si geçerli bir KULLANICI ADINA sahip değil.")
        except (ValueError, TypeError) as e:
            error = f"Hata: Lütfen geçerli bir rol seçimi yapın. Detay: {str(e)}"
            log_action(
                user=request.user,
                action_type="Hata (Yetkilendirme)",
                message=f"Yönetici {request.user.username}, geçersiz bir rol atamaya çalıştı.",
            )
            return redirect(f"{request.path}?q={search_query}&error={error}")
        user_instance = None
        try:
            user_instance = get_object_or_404(User, id=user_id)
            old_role_display = user_instance.get_role_display()
            mac_address = user_instance.mac_address.upper()
            user_instance.role = selected_role
            user_instance.save()
            conn = None
            try:
                conn = psycopg2.connect(
                    dbname=settings.DATABASES["default"]["NAME"],
                    user=settings.DATABASES["default"]["USER"],
                    password=settings.DATABASES["default"]["PASSWORD"],
                    host=settings.DATABASES["default"]["HOST"],
                    port=settings.DATABASES["default"]["PORT"],
                )
                cursor = conn.cursor()
                cursor.execute(
                    "DELETE FROM radcheck WHERE attribute = %s AND value = %s;",
                    (MAC_AUTH_ATTRIBUTE, mac_address),
                )
                cursor.execute(
                    "INSERT INTO radcheck (username, attribute, op, value) VALUES (%s, %s, %s, %s);",
                    (new_radcheck_username, MAC_AUTH_ATTRIBUTE, MAC_AUTH_OP, mac_address),
                )
                conn.commit()
                cursor.close()
            except Exception as db_e:
                logger.error(
                    f"FreeRADIUS DB (radcheck - Calling-Station-Id) güncellenirken hata oluştu: {db_e}",
                    exc_info=True,
                )
                raise Exception(f"Veritabanı güncelleme hatası: {str(db_e)}")
            finally:
                if conn:
                    conn.close()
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
            return redirect(f"{request.path}?q={search_query}&message={message}")
        except Exception as e:
            logger.error(f"Cihaz rolü atanırken genel hata oluştu: {e}", exc_info=True)
            error = f"Rol atama işlemi sırasında bir hata oluştu: {str(e)}"
            log_action(
                user=request.user,
                action_type="Hata (Rol Ataması)",
                message=f"Yönetici {request.user.username}, cihazına rol atarken bir hata oluştu: {str(e)}",
            )
            return redirect(f"{request.path}?q={search_query}&error={error}")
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
