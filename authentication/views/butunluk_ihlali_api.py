import re

from django.db import transaction
from rest_framework.decorators import api_view
from rest_framework.response import Response

from authentication.models import ButunlukTablo, Threat, User
from authentication.utils import log_action
from authentication.device_address import matching_mac, normalized_mac
from .agent_management_api import quarantine
from .tehditler_analiz import close_event, failure


@api_view(["POST"])
@transaction.atomic
def butunluk_ihlali_analiz(request):
    data = request.data if isinstance(request.data, dict) else {}
    mac = normalized_mac(data.get("mac_address"))
    digest = data.get("integrity_hash")
    details = data.get("details", "")
    if (
        not mac
        or not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", digest.strip())
        or not isinstance(details, str)
    ):
        return Response({"error": "Geçerli bir MAC adresi ve bütünlük özeti girin."}, status=400)
    digest = digest.strip().lower()
    devices = list(User.objects.select_for_update().filter(matching_mac(mac)).order_by("pk")[:2])
    if len(devices) > 1:
        return failure("Bu MAC adresi birden fazla cihaza ait. Cihaz kayıtlarını kontrol edin.")
    if not devices:
        unknown = Threat.objects.filter(
            matching_mac(mac), user=None, threat_type="integrity", is_resolved=False
        )
        if not unknown.exists():
            Threat.objects.create(
                mac_address=mac,
                threat_type="integrity",
                threat_level="critical",
                threat_reason=f"Kayıtlı olmayan cihazdan bütünlük bildirimi alındı. {details}".strip(),
            )
        return Response({"status": "unknown_device", "message": "Cihaz kayıtlı değil."}, status=404)
    device = devices[0]
    baseline = ButunlukTablo.objects.select_for_update().filter(user=device).first()
    reference = (baseline.integrity_hash if baseline else None) or device.integrity_hash
    if reference:
        reference = reference.strip().lower()
    device.integrity_hash = digest
    device.save(update_fields=["integrity_hash"])
    if baseline is None:
        baseline = ButunlukTablo(user=device)
    baseline.mac_address = device.mac_address
    baseline.hostname = device.hostname
    baseline.ip_address = device.ip_address
    baseline.integrity_hash = reference or digest
    pending = Threat.objects.filter(user=device, threat_type="integrity", is_resolved=False)
    if reference and reference != digest:
        if not pending.exists():
            Threat.objects.create(
                user=device,
                mac_address=device.mac_address,
                threat_type="integrity",
                threat_level="critical",
                threat_reason=f"Cihazın bütünlük özeti değişti. {details}".strip(),
            )
            log_action(
                action_type="Bütünlük İhlali",
                message=f"{device.hostname} için bütünlük ihlali tespit edildi. Ağ erişimi kısıtlandı.",
                related_object=device,
            )
        baseline.integrity_status = "compromised"
        quarantine(device)
        device.save(update_fields=["status", "role", "old_role"])
    if baseline.integrity_status == "compromised" and pending.exists():
        baseline.save()
        return Response(
            {
                "status": "threat_detected",
                "message": "Bütünlük ihlali yönetici incelemesi bekliyor.",
            },
            status=403,
        )
    baseline.integrity_status = "ok"
    baseline.save()
    if not reference:
        return Response(
            {"status": "first_record", "message": "Bütünlük kaydı oluşturuldu."}, status=201
        )
    return Response({"status": "ok", "message": "Bütünlük kontrolü başarılı."})


@api_view(["POST"])
def resolve_integrity_threat(request, threat_id):
    return close_event(request, threat_id, integrity_only=True)


@api_view(["POST"])
@transaction.atomic
def delete_integrity_threat(request, threat_id):
    record = (
        Threat.objects.select_for_update().filter(pk=threat_id, threat_type="integrity").first()
    )
    if not record:
        return failure("Bütünlük ihlali kaydı bulunamadı.", 404)
    if not record.is_resolved:
        return failure("Yalnızca kapatılmış bütünlük kayıtları silinebilir.")
    log_action(
        user=request.user,
        action_type="Bütünlük İhlali Silindi",
        message=f"{record.mac_address} adresine ait {record.pk} numaralı bütünlük ihlali kaydı silindi.",
    )
    record.delete()
    return Response({"status": "success", "message": "Bütünlük ihlali kaydı silindi."})
