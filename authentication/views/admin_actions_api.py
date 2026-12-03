from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from authentication.models import User, Pending
from authentication.models.tehdit_tablo import Threat
from django.utils import timezone
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.http import Http404
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from authentication.views.freeradius_utils import (
    add_ca_certificate_to_freeradius,
    remove_ca_certificate_from_freeradius,
)
import logging
from authentication.utils import log_action
from .certificate_review import certificate_changed, approve_certificate_review

logger = logging.getLogger(__name__)


def _map_pending_status_to_user_status(pending_status, is_user_known_before):
    if pending_status == "threat":
        return "threat_detected"
    elif pending_status == "integrity_compromised":
        return "integrity_compromised"
    if not is_user_known_before:
        return "anonymous_registered"
    return "active"


def _create_or_update_user_from_pending(pending_entry):
    user_in_db = (
        User.objects.select_for_update().filter(mac_address=pending_entry.mac_address).first()
    )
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
        mac_address=pending_entry.mac_address,
        defaults={
            "pmys_device_id": pending_entry.pmys_device_id
            or (user_in_db.pmys_device_id if user_in_db else None),
            "ip_address": pending_entry.ip_address,
            "hostname": pending_entry.hostname,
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
            "last_seen": timezone.now(),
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
    user.save()
    return (user, created)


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


@api_view(["POST"])
@transaction.atomic
def approve_pending_device(request, pending_id):
    user_instance = request.user
    try:
        pending_entry = get_object_or_404(Pending.objects.select_for_update(), id=pending_id)
        user_instance = request.user
        request_notes = request.data.get("notes", "Yönetici tarafından manuel onaylandı.")
        freeradius_response = _handle_freeradius_addition(None, pending_entry, request_notes)
        if freeradius_response and hasattr(freeradius_response, "data"):
            freeradius_message = freeradius_response.data.get("message", "Bilinmeyen Hata")
            log_action(
                user=user_instance,
                action_type="Onay Başarısız",
                message=f"Yönetici {user_instance.username}, cihaz '{pending_entry.hostname}' onayını tamamlayamadı. {freeradius_message}",
                related_object=pending_entry,
            )
            return freeradius_response
        user, created = _create_or_update_user_from_pending(pending_entry)
        user.guvenlik_durumu_puani = pending_entry.get_security_score()
        user.save()
        user_id_to_redirect = user.id
        pending_entry.status = "approved"
        pending_entry.approval_notes = request_notes
        pending_entry.save()
        pending_entry.delete()
        action = "güncellendi" if not created else "eklendi"
        log_action(
            user=user_instance,
            action_type="Cihaz Onaylandı",
            message=f"Yönetici {user_instance.username}, '{user.hostname}' ({user.mac_address}) cihazını başarılı bir şekilde onayladı. Cihaz kayıtlı cihazlara {action}.",
            related_object=user,
        )
        return Response(
            {
                "message": f"Cihaz '{user.hostname}' başarıyla manuel onaylandı ve kayıtlı cihazlara {action}.",
                "status": "approved",
                "user_id": user_id_to_redirect,
            },
            status=status.HTTP_200_OK,
        )
    except (Pending.DoesNotExist, Http404):
        logger.error(f"Bekleyen cihaz {pending_id} bulunamadı.")
        log_action(
            user=request.user,
            action_type="Hata (Cihaz Onayı)",
            message=f"Yönetici {user_instance.username}, bulunamayan bir bekleyen cihazı (ID: {pending_id}) onaylamaya çalıştı.",
        )
        return Response({"error": "Bekleyen cihaz bulunamadı."}, status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        logger.error(f"Bekleyen cihaz {pending_id} onaylanırken hata oluştu: {e}", exc_info=True)
        log_action(
            user=request.user,
            action_type="Hata (Cihaz Onayı)",
            message=f"Yönetici {user_instance.username}, bekleyen cihazı (ID: {pending_id}) onaylarken beklenmedik bir hata oluştu: {str(e)}",
        )
        return Response(
            {"error": f"Bir hata oluştu: {str(e)}"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
def reject_pending_device(request, pending_id):
    try:
        pending_entry = get_object_or_404(Pending, id=pending_id)
        user_instance = request.user
        notes = request.data.get("notes", "Yönetici tarafından reddedildi.")
        if pending_entry.ca_certificate_pem and pending_entry.device_unique_id:
            success, message = remove_ca_certificate_from_freeradius(pending_entry.device_unique_id)
            if not success:
                logger.warning(
                    f"FreeRADIUS sertifikası kaldırılamadı: {message}. Cihaz ID: {pending_entry.id}"
                )
        log_action(
            user=user_instance,
            action_type="Cihaz Reddedildi",
            message=f"Yönetici {user_instance.username}, '{pending_entry.hostname}' ({pending_entry.mac_address}) cihazını reddetti. Notlar: {notes}",
            related_object=pending_entry,
        )
        pending_entry.delete()
        return Response(
            {
                "message": f"Cihaz '{pending_entry.hostname}' başarıyla reddedildi.",
                "status": "rejected",
            },
            status=status.HTTP_200_OK,
        )
    except (Pending.DoesNotExist, Http404):
        logger.error(f"Reddedilmeye çalışılan bekleyen cihaz (ID: {pending_id}) bulunamadı.")
        log_action(
            user=request.user,
            action_type="Hata (Cihaz Reddi)",
            message=f"Yönetici {request.user.username}, bulunamayan bir bekleyen cihazı (ID: {pending_id}) reddetmeye çalıştı.",
        )
        return Response({"error": "Bekleyen cihaz bulunamadı."}, status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        logger.error(f"Bekleyen cihaz {pending_id} reddedilirken hata oluştu: {e}", exc_info=True)
        log_action(
            user=request.user,
            action_type="Hata (Cihaz Reddi)",
            message=f"Yönetici {request.user.username}, bekleyen cihazı (ID: {pending_id}) reddederken beklenmedik bir hata oluştu: {str(e)}",
        )
        return Response(
            {"error": f"Bir hata oluştu: {str(e)}"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
