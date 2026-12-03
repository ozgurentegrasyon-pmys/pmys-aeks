from django.utils import timezone

from authentication.models.butunluk_tablo import ButunlukTablo
from authentication.models.tehdit_tablo import Threat


def certificate_changed(user, serial, thumbprint):
    return bool(
        serial
        and thumbprint
        and (user.certificate_serial_number != serial or user.certificate_thumbprint != thumbprint)
    )


def approve_certificate_review(user, pending):
    changes = []
    if (
        user.certificate_serial_number
        and user.certificate_serial_number != pending.certificate_serial_number
    ):
        changes.append("Sertifika seri numarası değişti")
    if (
        user.certificate_thumbprint
        and user.certificate_thumbprint != pending.certificate_thumbprint
    ):
        changes.append("Sertifika parmak izi değişti")
    reasons = []
    if changes:
        reasons.append(f"Kayıtlı cihazın donanım bilgileri değişti: {', '.join(changes)}")
    baseline = ButunlukTablo.objects.filter(user=user).first()
    if baseline and baseline.integrity_hash and pending.integrity_hash:
        if baseline.integrity_hash != pending.integrity_hash:
            reasons.append(
                f"Bütünlük hash değeri değişti. Eski: {baseline.integrity_hash[:40]}..., "
                f"Yeni: {pending.integrity_hash[:40]}..."
            )
    Threat.objects.filter(
        user=user,
        is_resolved=False,
        threat_type="integrity",
        threat_reason__in=reasons,
    ).update(
        is_resolved=True,
        resolved_at=timezone.now(),
        notes="Yönetici yeni cihaz sertifikasını ve bekleyen bütünlük kaydını onayladı.",
    )
    remaining = Threat.objects.filter(user=user, is_resolved=False)
    if pending.integrity_hash:
        ButunlukTablo.objects.update_or_create(
            user=user,
            defaults={
                "integrity_hash": pending.integrity_hash,
                "mac_address": pending.mac_address,
                "hostname": pending.hostname,
                "ip_address": pending.ip_address,
                "integrity_status": "compromised"
                if remaining.filter(threat_type="integrity").exists()
                else "ok",
            },
        )
    blocked = (
        remaining.exists()
        or user.certificate_revocation_status != "valid"
        or user.status == "revoked_cert"
    )
    if baseline and baseline.integrity_status == "compromised" and not pending.integrity_hash:
        blocked = True
    restored_role = user.old_role if user.old_role in (1, 2, 3, 4) else user.role
    return {
        "status": "revoked_cert"
        if user.status == "revoked_cert"
        else "quarantined"
        if blocked
        else "active",
        "threat_reason": remaining.first().threat_reason
        if remaining.exists()
        else user.threat_reason
        if blocked
        else None,
        "certificate_revocation_status": user.certificate_revocation_status,
        "role": user.role if blocked else restored_role,
        "old_role": user.old_role if blocked else None,
    }
