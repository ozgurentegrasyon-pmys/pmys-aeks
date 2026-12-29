import hashlib
import ipaddress
import json
import logging

from django.contrib import messages
from django.db import DatabaseError, transaction
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from pmys_integration.models import RadGroupReply, RadUserGroup
from pmys_integration.radius import ROLE_GROUPS, clear_device_role, set_device_role

from authentication.device_address import lock_mac, matching_mac, normalized_mac
from authentication.models.base import User
from authentication.utils import log_action

from .event_search import search_records
from .freeradius_utils import remove_ca_certificate_from_freeradius

logger = logging.getLogger(__name__)


def record_revision(record):
    fields = {
        field.attname: getattr(record, field.attname)
        for field in record._meta.concrete_fields
        if field.name not in {"system_time", "last_seen", "guvenlik_durumu_puani"}
    }
    return hashlib.sha256(json.dumps(fields, sort_keys=True, default=str).encode()).hexdigest()


def stale_record(data, record):
    return "expected_revision" in data and data["expected_revision"] != record_revision(record)


def role_choices():
    labels = {
        "MGMT": "Yönetim",
        "PERSONEL": "Personel",
        "MISAFIR": "Misafir",
        "IOT": "IoT cihazı",
        "KARAN": "Karantina",
    }
    vlans = dict(
        RadGroupReply.objects.filter(
            groupname__in=ROLE_GROUPS.values(), attribute="Tunnel-Private-Group-Id"
        )
        .order_by("pk")
        .values_list("groupname", "value")
    )
    roles = []
    for value, group in ROLE_GROUPS.items():
        name = labels.get(group, group)
        vlan = f"VLAN {vlans[group]}" if vlans.get(group) else ""
        roles.append(
            {
                "value": value,
                "name": name,
                "label": f"{name} ({vlan})" if vlan else name,
                "desc": " · ".join(filter(None, [f"RADIUS grubu: {group}", vlan])),
            }
        )
    return roles


def device_rows(devices, roles=None):
    labels = {role["value"]: role["label"] for role in (roles or role_choices())}
    for device in devices:
        device.form_revision = record_revision(device)
        device.role_label = labels.get(device.role, "Tanımsız rol")
    return devices


def filter_devices(queryset, query):
    return search_records(
        queryset.order_by("hostname", "pk"),
        query,
        "hostname",
        "ip_address",
        "mac_address",
        "device_unique_id",
        "pmys_device_id",
        device_ids=True,
    )


def device_locked(device):
    return (
        device.status in {"quarantined", "revoked_cert", "threat_detected", "integrity_compromised"}
        or device.certificate_revocation_status != "valid"
    )


def clear_group(mac):
    RadUserGroup.objects.filter(matching_mac(mac, "username")).delete()


def clear_unassigned_address(mac):
    if not User.objects.filter(matching_mac(mac)).exists():
        clear_device_role(mac)
        clear_group(mac)


def device_list_view(request):
    query = request.GET.get("q", "").strip()
    devices = device_rows(filter_devices(User.objects.all(), query))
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
        display_mac = (normalized_mac(device.mac_address) or device.mac_address) if editing else ""
        context = {
            "device": device,
            "values": device,
            "roles": role_choices(),
            "revision": record_revision(device) if editing else "",
            "display_mac_address": display_mac.replace(":", "-"),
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
            "roles": role_choices(),
            "revision": data.get("expected_revision", ""),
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
    mac_address = normalized_mac(mac)
    if not mac_address:
        return invalid("MAC adresini 00-11-22-33-44-55 biçiminde girin.")
    role = int(role_value)
    try:
        with transaction.atomic():
            original = device.mac_address if editing else None
            lock_mac(original, mac_address)
            if editing:
                device = get_object_or_404(User.objects.select_for_update(), pk=device_id)
                if device.mac_address != original or stale_record(data, device):
                    return invalid("Cihaz bilgileri değişti. Formu yeniden açın.", 409)
                if "expected_role" in data and data["expected_role"] != str(device.role):
                    return invalid("Cihazın rolü değişti. Formu yeniden açın.", 409)
                if device_locked(device) and role != 5:
                    return invalid(
                        "Cihazın güvenlik kısıtlaması kaldırılmadan bu rol atanamaz.", 409
                    )
            existing = User.objects.exclude(pk=device_id) if editing else User.objects.all()
            if existing.filter(matching_mac(mac_address)).exists():
                return invalid("Bu MAC adresi başka bir cihazda kayıtlı.")
            shared_ip = (
                (not editing or ip_address != device.ip_address)
                and ip_address != "Bilinmiyor"
                and existing.filter(ip_address=ip_address).exists()
            )
            old_mac = device.mac_address if editing else None
            old_hostname = device.hostname if editing else None
            if old_mac and normalized_mac(old_mac) == mac_address:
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
                    value = data[field].strip()
                    limit = User._meta.get_field(field).max_length
                    if limit and len(value) > limit:
                        return invalid("Donanım bilgisi izin verilen uzunluğu aşıyor.")
                    fields[field] = value or None
            unique_id = fields.get("device_unique_id")
            if unique_id and existing.filter(device_unique_id=unique_id).exists():
                return invalid("Bu donanım kimliği başka bir cihaza ait.", 409)
            if editing:
                for name, value in fields.items():
                    setattr(device, name, value)
                device.save(update_fields=fields)
                if old_mac and old_mac != mac_address:
                    clear_unassigned_address(old_mac)
            else:
                device = User.objects.create(**fields)
            set_device_role(mac_address, role)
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
            original = (
                User.objects.filter(pk=device_id).values_list("mac_address", flat=True).first()
            )
            lock_mac(original)
            device = User.objects.select_for_update().filter(pk=device_id).first()
            if not device:
                return failed("Cihaz artık kayıtlı değil.", 404)
            if device.mac_address != original or stale_record(request.POST, device):
                return failed("Cihaz bilgileri değişti. Silmeden önce listeyi yenileyin.", 409)
            name, mac = device.hostname, device.mac_address
            certificate_id = device.device_unique_id if device.ca_certificate_pem else None
            device.delete()
            clear_unassigned_address(mac)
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
