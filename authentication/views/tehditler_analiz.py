import re

from django.db import transaction
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET
from rest_framework.decorators import api_view
from rest_framework.response import Response

from authentication.models import ButunlukTablo, Pending, Threat, User
from authentication.utils import log_action
from pmys_integration.radius import set_device_role
from authentication.device_address import matching_mac, normalized_mac
from .devices import clear_group
from .event_search import search_threats


@require_GET
def tehdit_analiz_view(request):
    query = request.GET.get("q", "").strip()
    status = request.GET.get("status", "all")
    if status not in ("open", "resolved", "archived"):
        status = "all"
    threats = Threat.objects.select_related("user").filter(is_archived=status == "archived")
    if status in ("open", "resolved"):
        threats = threats.filter(is_resolved=status == "resolved")
    threats = search_threats(threats, query).order_by("-detected_at", "-pk")
    return render(
        request,
        "authentication/tehditler_analiz.html",
        {
            "threats": threats,
            "query": query,
            "selected_status": status,
        },
    )


def failure(message, status=409):
    return Response({"status": "error", "message": message}, status=status)


def restore_access(device, remaining, baseline):
    if remaining.exists():
        device.threat_reason = remaining.first().threat_reason
        device.save(update_fields=["threat_reason"])
        return False
    if (
        device.status == "revoked_cert"
        or device.certificate_revocation_status != "valid"
        or (baseline and baseline.integrity_status == "compromised")
        or (device.role == 5 and device.old_role not in (1, 2, 3, 4, 5))
    ):
        return False
    if device.status not in ("quarantined", "integrity_compromised", "threat_detected"):
        return device.status == "active"
    if device.role == 5 and device.old_role != 5:
        device.role = device.old_role
        set_device_role(device.mac_address, device.role)
        clear_group(device.mac_address)
    device.status = "active"
    device.old_role = None
    device.threat_reason = None
    device.save(update_fields=["role", "status", "old_role", "threat_reason"])
    return device.role != 5


@transaction.atomic
def close_event(request, threat_id, integrity_only=False):
    records = Threat.objects.filter(pk=threat_id)
    if integrity_only:
        records = records.filter(threat_type="integrity")
    device_id = records.values_list("user_id", flat=True).first()
    device = User.objects.select_for_update().filter(pk=device_id).first() if device_id else None
    record = records.select_for_update().filter(user_id=device_id).first()
    if not record:
        return failure("Tehdit kaydı bulunamadı.", 404)
    if record.is_resolved:
        return Response({"status": "success", "message": "Kayıt daha önce kapatılmış."})
    integrity = record.threat_type == "integrity"
    message = "Tehdit kaydı kapatıldı."
    if device:
        mac = normalized_mac(device.mac_address)
        if not mac or User.objects.exclude(pk=device.pk).filter(matching_mac(mac)).exists():
            return failure("Cihazın MAC adresi geçersiz veya başka bir cihazda kayıtlı.")
        if Pending.objects.filter(
            matching_mac(device.mac_address),
            is_device_known_in_db=True,
            status__in=Pending.REVIEW_STATUSES,
        ).exists():
            return failure("Önce Onay bekleyenler ekranındaki cihaz kaydını inceleyin.")
        baseline = ButunlukTablo.objects.select_for_update().filter(user=device).first()
        remaining = Threat.objects.filter(user=device, is_resolved=False).exclude(pk=record.pk)
        if integrity and not remaining.filter(threat_type="integrity").exists():
            digest = (device.integrity_hash or "").strip().lower()
            if digest and not re.fullmatch(r"[0-9a-f]{64}", digest):
                return failure("Bütünlük özeti geçersiz. Ajanın yeni bildirimini bekleyin.")
            if baseline and baseline.integrity_status == "compromised" and not digest:
                return failure("Güncel bütünlük bilgisi yok. Ajanın yeni bildirimini bekleyin.")
            if digest:
                baseline, _ = ButunlukTablo.objects.update_or_create(
                    user=device,
                    defaults={
                        "integrity_hash": digest,
                        "mac_address": device.mac_address,
                        "hostname": device.hostname,
                        "ip_address": device.ip_address,
                        "integrity_status": "ok",
                    },
                )
        if not restore_access(device, remaining, baseline):
            message = "Tehdit kaydı kapatıldı. Cihazın erişim kısıtlaması sürüyor."
    record.is_resolved = True
    record.resolved_at = timezone.now()
    record.save(update_fields=["is_resolved", "resolved_at"])
    log_action(
        user=request.user,
        action_type="Bütünlük İhlali Çözüldü" if integrity else "Tehdit Çözüldü",
        message=f"{record.mac_address} · {message} {record.threat_reason}",
        related_object=record,
    )
    return Response({"status": "success", "message": message})


@api_view(["POST"])
def resolve_threat(request, threat_id):
    return close_event(request, threat_id)


@api_view(["POST"])
@transaction.atomic
def archive_threat(request, threat_id):
    record = Threat.objects.select_for_update().filter(pk=threat_id).first()
    if not record:
        return failure("Tehdit kaydı bulunamadı.", 404)
    if not record.is_resolved:
        return failure("Önce tehdit kaydını çözüldü olarak işaretleyin.")
    if not record.is_archived:
        record.is_archived = True
        record.save(update_fields=["is_archived"])
        log_action(
            user=request.user,
            action_type="Tehdit Arşivlendi",
            message=f"{record.mac_address} · {record.threat_reason}",
            related_object=record,
        )
    return Response({"status": "success", "message": "Tehdit kaydı arşivlendi."})
