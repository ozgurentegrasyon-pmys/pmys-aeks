import logging
import re

from django.contrib import messages
from django.db import DatabaseError, connection, transaction
from django.db.models import Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from pmys_integration.models import RadUserGroup
from pmys_integration.radius import ROLE_GROUPS, clear_device_role, set_device_role

from authentication.models.base import User
from authentication.utils import log_action

logger = logging.getLogger(__name__)


def device_list_view(request):
    query = request.GET.get("q")
    if query:
        devices = User.objects.filter(
            Q(hostname__icontains=query)
            | Q(ip_address__icontains=query)
            | Q(mac_address__icontains=query)
            | Q(device_unique_id__icontains=query)
        ).order_by("hostname")
    else:
        devices = User.objects.all().order_by("hostname")
    saved = request.GET.get("saved")
    if saved in ("created", "updated"):
        messages.success(
            request, "Cihaz eklendi." if saved == "created" else "Cihaz güncellendi."
        )
        if request.GET.get("shared_ip") == "1":
            messages.warning(request, "Aynı IP adresi başka bir cihazda da kayıtlı.")
    return render(
        request, "authentication/device_list.html", {"devices": devices, "query": query}
    )


def device_create_view(request):
    return device_form(request)


def device_edit_view(request, device_id):
    return device_form(request, device_id)


def device_form(request, device_id=None):
    editing = device_id is not None
    device = get_object_or_404(User, pk=device_id) if editing else None
    if request.method != "POST":
        context = {
            "device": device,
            "values": device,
            "display_mac_address": device.mac_address.replace(":", "-")
            if editing
            else "",
        }
        return render(request, "authentication/device_form.html", context)

    data = request.POST
    json_response = (
        request.get_preferred_type(["text/html", "application/json"])
        == "application/json"
    )

    def invalid(message, status=422):
        if json_response:
            return JsonResponse({"error": message}, status=status)
        messages.error(request, message)
        context = {
            "device": device if editing else None,
            "values": data,
            "display_mac_address": data.get("mac_address", "").replace(":", "-"),
        }
        return render(request, "authentication/device_form.html", context)

    hostname = data.get("hostname", "").strip()
    ip_address = data.get("ip_address", "").strip()
    mac = data.get("mac_address", "").strip()
    role_value = data.get("role", "")
    if not (hostname and ip_address and mac and role_value):
        return invalid("Cihaz adı, IP adresi, MAC adresi ve rol zorunludur.")
    if role_value not in {str(role) for role in ROLE_GROUPS}:
        return invalid("Geçerli bir cihaz rolü seçin.")
    if not re.fullmatch(
        r"(?:[0-9A-Fa-f]{12}|[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2})",
        mac,
    ):
        return invalid("MAC adresini 00-11-22-33-44-55 biçiminde girin.")
    digits = mac.replace("-", "").replace(":", "").lower()
    mac_address = ":".join(digits[i : i + 2] for i in range(0, len(digits), 2))
    role = int(role_value)
    try:
        with transaction.atomic():
            if editing:
                device = get_object_or_404(
                    User.objects.select_for_update(), pk=device_id
                )
            existing = (
                User.objects.exclude(pk=device_id) if editing else User.objects.all()
            )
            if existing.filter(
                Q(mac_address__iexact=mac_address)
                | Q(mac_address__iexact=mac_address.replace(":", "-"))
            ).exists():
                return invalid("Bu MAC adresi başka bir cihazda kayıtlı.")
            shared_ip = (
                (not editing or ip_address != device.ip_address)
                and ip_address != "Bilinmiyor"
                and existing.filter(ip_address=ip_address).exists()
            )
            old_mac = device.mac_address if editing else None
            old_hostname = device.hostname if editing else None
            if old_mac and old_mac.lower().replace("-", ":") == mac_address:
                mac_address = old_mac
            fields = {
                "hostname": hostname,
                "ip_address": ip_address,
                "mac_address": mac_address,
                "role": role,
            }
            for field in (
                "tpm_ek_key",
                "bios_uuid",
                "baseboard_serial",
                "disk_serial",
                "cpu_model",
                "device_unique_id",
            ):
                if field in data:
                    fields[field] = data[field] or None
            if editing:
                for name, value in fields.items():
                    setattr(device, name, value)
                device.save(update_fields=fields)
                if old_mac and old_mac != mac_address:
                    clear_device_role(old_mac)
            else:
                device = User.objects.create(**fields)
            set_device_role(mac_address, role)
            RadUserGroup.objects.filter(
                username__iexact=old_mac or mac_address
            ).delete()
            group = ROLE_GROUPS[role]
            log_action(
                user=request.user,
                action_type="Cihaz Düzenlendi" if editing else "Cihaz Oluşturuldu",
                message=(
                    f"'{old_hostname}' cihazı düzenlendi. Yeni grup: {group}."
                    if editing
                    else f"'{hostname}' ({mac_address}) cihazı eklendi. Grup: {group}."
                ),
                related_object=device,
            )
    except Http404:
        raise
    except Exception:
        logger.exception("Cihaz kaydedilemedi")
        try:
            log_action(
                user=request.user,
                action_type="Hata (Cihaz Düzenleme)"
                if editing
                else "Hata (Cihaz Oluşturma)",
                message=f"'{hostname}' cihazı kaydedilemedi.",
            )
        except DatabaseError:
            logger.exception("Cihaz işlem kaydı yazılamadı")
        return invalid("Cihaz kaydedilemedi. Lütfen yeniden deneyin.", status=500)

    if json_response:
        saved = "updated" if editing else "created"
        location = reverse("device_list") + f"?saved={saved}"
        if shared_ip:
            location += "&shared_ip=1"
        return JsonResponse({"redirect": location})
    if shared_ip:
        messages.warning(
            request, f"IP adresi ({ip_address}) başka bir cihazda da kayıtlı."
        )
    action = "güncellendi" if editing else "eklendi"
    messages.success(request, f'Cihaz "{hostname}" {action}. Erişim grubu: {group}.')
    return redirect("device_list")


def device_delete_view(request, device_id):
    device = get_object_or_404(User, id=device_id)
    if request.method == "POST":
        try:
            device_info = f"'{device.hostname}' ({device.mac_address})"
            radius_username_to_delete = device.mac_address
            device.delete()
            clear_device_role(radius_username_to_delete)
            with connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM radusergroup WHERE username = %s",
                    [radius_username_to_delete],
                )
            messages.success(request, f"Cihaz {device_info} başarıyla silindi.")
            log_action(
                user=request.user,
                action_type="Cihaz Silindi",
                message=f"Yönetici tarafından {device_info} cihazı sistemden kalıcı olarak silindi.",
            )
        except Exception as e:
            messages.error(request, f"Cihaz silinirken bir hata oluştu: {e}")
            logger.error(f"[ERROR] Device deletion failed: {e}")
            log_action(
                user=request.user,
                action_type="Hata (Cihaz Silme)",
                message=f"Yönetici '{request.user.username}', '{device.hostname}' cihazını silerken bir hata oluştu: {str(e)}",
            )
        return redirect("device_list")
    messages.error(request, "Silme işlemi POST isteği ile yapılmalıdır.")
    return redirect("device_list")
