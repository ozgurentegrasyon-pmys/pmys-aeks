import ipaddress
import logging
import re

from django.contrib import messages
from django.db import DatabaseError, connection, transaction
from django.db.models import CharField, Func, Q, TextField, Value
from django.db.models.functions import Cast, Concat, Lower
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from pmys_integration.models import RadUserGroup
from pmys_integration.radius import ROLE_GROUPS, clear_device_role, set_device_role

from authentication.models.base import User
from authentication.utils import log_action

from .freeradius_utils import remove_ca_certificate_from_freeradius

logger = logging.getLogger(__name__)


def filter_devices(queryset, query):
    devices = queryset.order_by("hostname", "pk")
    if not query:
        return devices
    source = "ÇçĞğİIıÖöŞşÜüÂâÎîÛû"
    target = "ccggiiioossuuaaiiuu"
    translation = str.maketrans(source, target)

    def fold(value):
        return str(value or "").translate(translation).lower()

    values = Concat(
        "hostname",
        Value(" "),
        "ip_address",
        Value(" "),
        "mac_address",
        Value(" "),
        "device_unique_id",
        Value(" "),
        Cast("pmys_device_id", CharField()),
        output_field=TextField(),
    )
    if connection.vendor == "sqlite":
        connection.ensure_connection()
        connection.connection.create_function("aeks_fold", 1, fold)
        folded = Func(values, function="aeks_fold", output_field=TextField())
    else:
        folded = Lower(
            Func(
                values, Value(source), Value(target), function="TRANSLATE", output_field=TextField()
            )
        )
    devices = devices.alias(search_text=folded)
    for term in fold(query).split():
        match = Q(search_text__contains=term)
        if re.fullmatch(r"[0-9a-f:-]+", term):
            compact = term.replace("-", "").replace(":", "")
            if len(compact) == 12:
                term = ":".join(compact[i : i + 2] for i in range(0, 12, 2))
            match |= Q(mac_address__icontains=term.replace("-", ":")) | Q(
                mac_address__icontains=term.replace(":", "-")
            )
        if term.isascii() and term.isdecimal() and len(term) < 19:
            match |= Q(pk=int(term))
        devices = devices.filter(match)
    return devices


def device_locked(device):
    return (
        device.status in {"quarantined", "revoked_cert", "threat_detected", "integrity_compromised"}
        or device.certificate_revocation_status != "valid"
    )


def clear_group(mac):
    colon = mac.replace("-", ":")
    RadUserGroup.objects.filter(
        Q(username__iexact=colon) | Q(username__iexact=colon.replace(":", "-"))
    ).delete()


def device_list_view(request):
    query = request.GET.get("q", "").strip()
    devices = filter_devices(User.objects.all(), query)
    saved = request.GET.get("saved")
    if saved in ("created", "updated"):
        messages.success(request, "Cihaz eklendi." if saved == "created" else "Cihaz güncellendi.")
        if request.GET.get("shared_ip") == "1":
            messages.warning(request, "Aynı IP adresi başka bir cihazda da kayıtlı.")
    elif saved == "deleted":
        messages.success(request, "Cihaz silindi.")
    return render(request, "authentication/device_list.html", {"devices": devices, "query": query})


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
            "display_mac_address": device.mac_address.replace(":", "-") if editing else "",
        }
        return render(request, "authentication/device_form.html", context)

    data = request.POST
    json_response = (
        request.get_preferred_type(["text/html", "application/json"]) == "application/json"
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
    if ip_address != "Bilinmiyor" or not editing or device.ip_address != ip_address:
        try:
            ip_address = str(ipaddress.ip_address(ip_address))
        except ValueError:
            return invalid("Geçerli bir IP adresi girin.")
        if len(ip_address) > 50 or "%" in ip_address:
            return invalid("Geçerli bir IP adresi girin.")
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
                device = get_object_or_404(User.objects.select_for_update(), pk=device_id)
                if "expected_role" in data and data["expected_role"] != str(device.role):
                    return invalid("Cihazın rolü değişti. Formu yeniden açın.", 409)
                if device_locked(device) and role != 5:
                    return invalid(
                        "Cihazın güvenlik kısıtlaması kaldırılmadan bu rol atanamaz.", 409
                    )
            existing = User.objects.exclude(pk=device_id) if editing else User.objects.all()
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
            if old_mac and old_mac != mac_address:
                clear_group(old_mac)
            clear_group(mac_address)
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
                action_type="Hata (Cihaz Düzenleme)" if editing else "Hata (Cihaz Oluşturma)",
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
        messages.warning(request, f"IP adresi ({ip_address}) başka bir cihazda da kayıtlı.")
    action = "güncellendi" if editing else "eklendi"
    messages.success(request, f'Cihaz "{hostname}" {action}. Erişim grubu: {group}.')
    return redirect("device_list")


def device_delete_view(request, device_id):
    wants_json = request.get_preferred_type(["text/html", "application/json"]) == "application/json"

    def failed(message, status):
        if wants_json:
            return JsonResponse({"error": message}, status=status)
        messages.error(request, message)
        return redirect("device_list")

    if request.method != "POST":
        return failed("Silme işlemi için POST isteği gerekiyor.", 405)
    try:
        with transaction.atomic():
            device = User.objects.select_for_update().filter(pk=device_id).first()
            if not device:
                return failed("Cihaz artık kayıtlı değil.", 404)
            name, mac = device.hostname, device.mac_address
            certificate_id = device.device_unique_id if device.ca_certificate_pem else None
            clear_device_role(mac)
            clear_group(mac)
            device.delete()
            log_action(
                user=request.user,
                action_type="Cihaz Silindi",
                message=f"{name} ({mac}) silindi.",
            )
            if certificate_id:
                removed, _ = remove_ca_certificate_from_freeradius(certificate_id)
                if not removed:
                    transaction.set_rollback(True)
                    return failed("RADIUS sertifikası kaldırılamadı. Cihaz silinmedi.", 503)
    except Exception:
        logger.exception("Cihaz silinemedi")
        return failed("Cihaz silinemedi. Yeniden deneyin.", 500)
    if wants_json:
        return JsonResponse({"redirect": reverse("device_list") + "?saved=deleted"})
    messages.success(request, "Cihaz silindi.")
    return redirect("device_list")
