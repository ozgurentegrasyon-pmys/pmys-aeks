import logging

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from django.db import IntegrityError, transaction
from django.http import Http404
from django.shortcuts import get_object_or_404
from django.utils import timezone
from pmys_integration.radius import set_device_role
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from authentication.models import Pending, User
from authentication.models.tehdit_tablo import Threat
from authentication.utils import log_action
from authentication.views.freeradius_utils import (
    add_ca_certificate_to_freeradius,
)

from .certificate_review import approve_certificate_review, certificate_changed
from authentication.device_address import lock_mac, matching_mac, normalized_mac
from .devices import clear_group, device_locked, stale_record

logger = logging.getLogger(__name__)


def _map_pending_status_to_user_status(pending_status, is_user_known_before):
    if pending_status == "threat":
        return "threat_detected"
    elif pending_status == "integrity_compromised":
        return "integrity_compromised"
    if pending_status == "anonymous" and not is_user_known_before:
        return "anonymous_registered"
    return "active"


def _create_or_update_user_from_pending(pending_entry):
    matches = list(
        User.objects.select_for_update()
        .filter(matching_mac(pending_entry.mac_address))
        .order_by("pk")[:2]
    )
    if len(matches) > 1:
        raise IntegrityError("MAC adresi birden fazla cihazla eşleşiyor.")
    user_in_db = matches[0] if matches else None
    if (
        user_in_db
        and user_in_db.pmys_device_id
        and pending_entry.pmys_device_id
        and user_in_db.pmys_device_id != pending_entry.pmys_device_id
    ):
        raise IntegrityError("Bekleyen kayıt farklı bir ajana ait.")
    is_user_known_before = user_in_db is not None
    user_status_to_set = _map_pending_status_to_user_status(
        pending_entry.status, is_user_known_before
    )
    user_threat_reason_to_set = (
        pending_entry.threat_reason
        if user_status_to_set in ["threat_detected", "integrity_compromised"]
        else None
    )
    initial_registered_at = pending_entry.system_time
    last_contact = initial_registered_at
    if user_in_db and user_in_db.last_seen:
        last_contact = max(last_contact, user_in_db.last_seen)
    review_defaults = {}
    if user_in_db:
        review_defaults["certificate_revocation_status"] = user_in_db.certificate_revocation_status
        if (
            user_in_db.status
            in ("quarantined", "revoked_cert", "integrity_compromised", "threat_detected")
            or user_in_db.certificate_revocation_status != "valid"
            or Threat.objects.filter(user=user_in_db, is_resolved=False).exists()
        ):
            review_defaults.update(
                status="revoked_cert" if user_in_db.status == "revoked_cert" else "quarantined",
                threat_reason=user_in_db.threat_reason,
            )
    if user_in_db and certificate_changed(
        user_in_db, pending_entry.certificate_serial_number, pending_entry.certificate_thumbprint
    ):
        review_defaults = approve_certificate_review(user_in_db, pending_entry)
    user, created = User.objects.update_or_create(
        mac_address=user_in_db.mac_address if user_in_db else pending_entry.mac_address,
        defaults={
            "pmys_device_id": pending_entry.pmys_device_id
            or (user_in_db.pmys_device_id if user_in_db else None),
            "ip_address": pending_entry.ip_address
            or (user_in_db.ip_address if user_in_db else "Bilinmiyor"),
            "hostname": pending_entry.hostname
            or (user_in_db.hostname if user_in_db else pending_entry.mac_address),
            "tpm_ek_key": pending_entry.tpm_ek_key,
            "bios_uuid": pending_entry.bios_uuid,
            "baseboard_serial": pending_entry.baseboard_serial,
            "disk_serial": pending_entry.disk_serial,
            "cpu_model": pending_entry.cpu_model,
            "device_unique_id": pending_entry.device_unique_id,
            "device_unique_id_509X": pending_entry.device_unique_id_509X,
            "device_unique_id_509X_gercerligi": pending_entry.is_unique_id_cert_509_valid,
            "certificate_serial_number": pending_entry.certificate_serial_number,
            "certificate_thumbprint": pending_entry.certificate_thumbprint,
            "certificate_revocation_status": "valid",
            "ca_certificate_pem": pending_entry.ca_certificate_pem,
            "last_seen": last_contact,
            "device_manufacturer": pending_entry.device_manufacturer,
            "device_model": pending_entry.device_model,
            "status": user_status_to_set,
            "threat_reason": user_threat_reason_to_set,
            "guvenlik_durumu_puani": pending_entry.get_security_score(),
            "integrity_hash": pending_entry.integrity_hash
            or (user_in_db.integrity_hash if user_in_db else None),
            **review_defaults,
        },
    )
    if created:
        user.registered_at = initial_registered_at
    if device_locked(user) and user.role != 5:
        user.old_role = user.old_role or user.role
        user.role = 5
    user.save()
    set_device_role(user.mac_address, user.role)
    clear_group(user.mac_address)
    return user, created


def _handle_freeradius_addition(user, pending_entry, request_notes):
    try:
        certificate = x509.load_pem_x509_certificate(pending_entry.device_unique_id_509X.encode())
        authority = x509.load_pem_x509_certificate(pending_entry.ca_certificate_pem.encode())
        certificate.verify_directly_issued_by(authority)
        if certificate.fingerprint(hashes.SHA256()).hex() != pending_entry.certificate_thumbprint:
            raise ValueError("Certificate fingerprint mismatch")
        if (
            not certificate.not_valid_before_utc
            <= timezone.now()
            <= certificate.not_valid_after_utc
        ):
            raise ValueError("Certificate expired")
    except Exception:
        return Response(
            {
                "message": "Cihaz sertifikası ve CA zinciri geçerli değil. Yeni cihaz kaydını bekleyin.",
                "status": "invalid_certificate",
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    if pending_entry.ca_certificate_pem:
        success, message = add_ca_certificate_to_freeradius(
            pending_entry.device_unique_id, pending_entry.ca_certificate_pem
        )
        if not success:
            logger.warning(
                f"FreeRADIUS güncellemesi başarısız: {message}. Cihaz ID: {pending_entry.id}"
            )
            return Response(
                {"message": message, "status": "radius_unavailable"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
    return None


def pending_for_review(pending_id):
    pending = Pending.objects.filter(pk=pending_id, status__in=Pending.REVIEW_STATUSES)
    mac = pending.values_list("mac_address", flat=True).first()
    lock_mac(mac)
    return get_object_or_404(pending.select_for_update(), mac_address=mac)


def decision_error(data, pending):
    if not isinstance(data, dict) or not isinstance(data.get("notes", ""), str):
        return Response({"error": "İşlem bilgilerini kontrol edin."}, status=400)
    if stale_record(data, pending):
        return Response(
            {"error": "Cihaz kaydı değişti. Karar vermeden önce güncel kaydı inceleyin."},
            status=409,
        )
    return None


def conflict_response():
    return Response(
        {"error": "Bu istek daha önce sonuçlandırıldı veya artık mevcut değil."}, status=404
    )


@api_view(["POST"])
def approve_pending_device(request, pending_id):
    try:
        with transaction.atomic():
            pending = pending_for_review(pending_id)
            problem = decision_error(request.data, pending)
            if problem is not None:
                return problem
            pending.mac_address = normalized_mac(pending.mac_address)
            if not pending.mac_address:
                return Response({"error": "Cihazın MAC adresi eksik veya geçersiz."}, status=400)
            if (
                Pending.objects.filter(
                    matching_mac(pending.mac_address), status__in=Pending.REVIEW_STATUSES
                )
                .exclude(pk=pending.pk)
                .exists()
            ):
                return Response(
                    {
                        "error": "Bu MAC adresi için birden fazla istek var. Diğer kayıtları inceleyin."
                    },
                    status=409,
                )
            notes = request.data.get("notes", "").strip()
            user, created = _create_or_update_user_from_pending(pending)
            pending.status = "approved"
            pending.approval_notes = notes
            pending.save(update_fields=["status", "approval_notes"])
            log_action(
                user=request.user,
                action_type="Cihaz Onaylandı",
                message=f"{user.hostname} ({user.mac_address}) cihazının kaydı onaylandı.",
                related_object=user,
            )
            pending.delete()
            failure = _handle_freeradius_addition(user, pending, notes)
            if failure is not None:
                transaction.set_rollback(True)
        if failure is not None:
            log_action(
                user=request.user,
                action_type="Onay Başarısız",
                message=f"{pending.hostname} cihazının kaydı onaylanamadı. {failure.data['message']}",
                related_object=Pending.objects.filter(pk=pending_id).first(),
            )
            return failure
        message = (
            f"{user.hostname} cihazı kaydedildi."
            if created
            else f"{user.hostname} cihazının kaydı güncellendi."
        )
        if device_locked(user):
            message += " Güvenlik kısıtlaması devam ediyor."
        return Response({"message": message, "status": "approved", "user_id": user.pk})
    except Http404:
        return conflict_response()
    except IntegrityError:
        return Response(
            {"error": "Cihaz kimliği veya sertifika başka bir kayıtla eşleşiyor."}, status=409
        )
    except Exception:
        logger.exception("Bekleyen cihaz onaylanamadı")
        return Response({"error": "Cihaz onaylanamadı. Kaydı kontrol edin."}, status=500)


@api_view(["POST"])
def reject_pending_device(request, pending_id):
    try:
        with transaction.atomic():
            pending = pending_for_review(pending_id)
            problem = decision_error(request.data, pending)
            if problem is not None:
                return problem
            notes = request.data.get("notes", "").strip()
            if (
                pending.status == "awaiting_admin_approval"
                and pending.is_device_known_in_db
                and pending.pmys_device_id
            ):
                User.objects.filter(
                    matching_mac(pending.mac_address),
                    pmys_device_id=pending.pmys_device_id,
                    last_seen__gte=pending.system_time,
                    device_unique_id__isnull=True,
                    certificate_serial_number__isnull=True,
                    certificate_thumbprint__isnull=True,
                    device_unique_id_509X__isnull=True,
                    ca_certificate_pem__isnull=True,
                ).update(pmys_device_id=None, last_seen=None)
            pending.status = "rejected"
            pending.approval_notes = notes
            pending.save(update_fields=["status", "approval_notes"])
            log_action(
                user=request.user,
                action_type="Cihaz Reddedildi",
                message=f"{pending.hostname} ({pending.mac_address}) cihazının kaydı reddedildi. {notes}".strip(),
                related_object=pending,
            )
            pending.delete()
        return Response({"message": "Cihaz kaydı reddedildi.", "status": "rejected"})
    except Http404:
        return conflict_response()
    except Exception:
        logger.exception("Bekleyen cihaz reddedilemedi")
        return Response({"error": "Cihaz kaydı reddedilemedi. Yeniden deneyin."}, status=500)
