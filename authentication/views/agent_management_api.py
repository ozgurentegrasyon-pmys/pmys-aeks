import logging
import re

from django.db import transaction
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from authentication.device_address import lock_mac, matching_mac, normalized_mac
from authentication.models.base import Pending, User
from authentication.models.butunluk_tablo import ButunlukTablo
from authentication.models.tehdit_tablo import Threat
from authentication.utils import log_action
from pmys_integration.radius import set_device_role

from .cert_utils import get_cert_info_from_pem, is_certificate_format_and_time_valid
from .certificate_review import certificate_changed
from .devices import clear_group, record_revision

logger = logging.getLogger(__name__)


DEVICE_FIELDS = (
    "tpm_ek_key",
    "bios_uuid",
    "baseboard_serial",
    "disk_serial",
    "cpu_model",
    "device_unique_id",
    "device_unique_id_509X",
    "client_certificate_pem",
    "ca_certificate_chain_pem",
    "device_manufacturer",
    "device_model",
    "integrity_hash",
)


def _extract_device_info(request_data):
    return {
        "hostname": request_data.get("hostname", "Bilinmiyor"),
        "ipv4": request_data.get("ip_address", "Bilinmiyor"),
        "mac_address": normalized_mac(request_data.get("mac_address")),
        **{key: request_data.get(key) for key in DEVICE_FIELDS},
    }


def _get_certificate_details(client_certificate_pem):
    if client_certificate_pem:
        return get_cert_info_from_pem(client_certificate_pem)
    return (None, None, None)


def _perform_certificate_validations(device_unique_id_509X):
    is_unique_id_cert_509_valid = False
    unique_id_cert_validation_message = "Cihaz benzersiz ID sertifikası (509X) mevcut değil."
    if device_unique_id_509X:
        is_unique_id_cert_509_valid, unique_id_cert_validation_message = (
            is_certificate_format_and_time_valid(device_unique_id_509X)
        )
    return {
        "is_unique_id_cert_509_valid": is_unique_id_cert_509_valid,
        "unique_id_cert_validation_message": unique_id_cert_validation_message,
    }


def _create_threat_record(user, device_info, threat_reason):
    recent_threat = Threat.objects.filter(
        matching_mac(device_info.get("mac_address")),
        user=user,
        threat_reason=threat_reason,
        is_resolved=False,
    ).first()
    if not recent_threat:
        Threat.objects.create(
            user=user,
            mac_address=device_info.get("mac_address"),
            threat_reason=threat_reason,
            threat_level="high",
            threat_type="integrity",
        )
        logger.info(
            f"Yeni tehdit kaydı oluşturuldu: {threat_reason} - MAC: {device_info.get('mac_address')}"
        )
    else:
        logger.info(
            f"Yinelenen tehdit kaydı engellendi: {threat_reason} - MAC: {device_info.get('mac_address')}"
        )


def quarantine(user):
    if user.role in (1, 2, 3, 4) and user.old_role not in (1, 2, 3, 4):
        user.old_role = user.role
    elif user.role == 5 and user.status == "active" and user.old_role is None:
        user.old_role = 5
    if user.status != "revoked_cert":
        user.status = "quarantined"
    user.role = 5
    set_device_role(user.mac_address, user.role)
    clear_group(user.mac_address)


def _identity_changes(user, device_info, cert_details, same_agent):
    changes = []
    same_identity = (
        same_agent
        and user.device_unique_id
        and user.device_unique_id == device_info.get("device_unique_id")
    )
    current_ip = device_info.get("ipv4")
    if not same_identity and user.ip_address and current_ip and user.ip_address != current_ip:
        changes.append(f"IP Adresi değişti. Eski: {user.ip_address}, Yeni: {current_ip}")
    hostname = device_info.get("hostname")
    if user.hostname and hostname and user.hostname != hostname:
        changes.append(f"Hostname değişti. Eski: {user.hostname}, Yeni: {hostname}")
    for source, field, description in (
        (device_info, "device_unique_id", "Device Unique ID değişti"),
        (device_info, "tpm_ek_key", "TPM içeriği değişti"),
        (cert_details, "certificate_serial_number", "Sertifika seri numarası değişti"),
        (cert_details, "certificate_thumbprint", "Sertifika parmak izi değişti"),
        (device_info, "bios_uuid", "BIOS UUID değişti"),
        (device_info, "baseboard_serial", "Anakart Seri No değişti"),
        (device_info, "disk_serial", "Disk Seri No değişti"),
    ):
        recorded = getattr(user, field)
        if recorded and recorded != source.get(field):
            changes.append(description)
    return changes


def _check_and_update_user(user_in_db, device_info, cert_details, current_time, same_agent):
    logger.info(f"\n--- Cihaz Users tablosunda MAC adresinden bulundu: {user_in_db.hostname} ---")
    integrity_hash_from_request = device_info.get("integrity_hash")
    butunluk_obj = ButunlukTablo.objects.filter(user=user_in_db).first()
    rotating_certificate = certificate_changed(
        user_in_db,
        cert_details.get("certificate_serial_number"),
        cert_details.get("certificate_thumbprint"),
    )
    if integrity_hash_from_request and not rotating_certificate:
        if not butunluk_obj or not butunluk_obj.integrity_hash:
            reference = user_in_db.integrity_hash or integrity_hash_from_request
            if not butunluk_obj:
                butunluk_obj = ButunlukTablo(
                    user=user_in_db,
                    mac_address=user_in_db.mac_address,
                    hostname=user_in_db.hostname,
                    ip_address=user_in_db.ip_address,
                )
            butunluk_obj.integrity_hash = reference.lower()
            butunluk_obj.save()
        if user_in_db.integrity_hash != integrity_hash_from_request:
            user_in_db.integrity_hash = integrity_hash_from_request
            user_in_db.save(update_fields=["integrity_hash"])
    if (
        butunluk_obj
        and butunluk_obj.integrity_hash
        and integrity_hash_from_request
        and ((butunluk_obj.integrity_hash or "").lower() != integrity_hash_from_request)
    ):
        threat_reason = f"Bütünlük hash değeri değişti. Eski: {butunluk_obj.integrity_hash[:40]}..., Yeni: {integrity_hash_from_request[:40]}..."
        recent_unresolved_threat = Threat.objects.filter(
            user=user_in_db, threat_reason=threat_reason, is_resolved=False
        ).first()
        if not recent_unresolved_threat:
            Threat.objects.create(
                user=user_in_db,
                mac_address=user_in_db.mac_address,
                threat_reason=threat_reason,
                threat_level="critical",
                threat_type="integrity",
            )
            log_action(
                user=None,
                action_type="Bütünlük İhlali",
                message=f"Kritik bütünlük ihlali tespit edildi. Cihaz '{user_in_db.hostname}' karantinaya alındı.",
                related_object=user_in_db,
            )
            logger.critical(
                f"Kritik bütünlük ihlali! Cihaz {user_in_db.hostname} karantinaya alındı."
            )
        else:
            logger.info(f"Yinelenen bütünlük ihlali tehdidi engellendi: {user_in_db.hostname}")
        user_in_db.integrity_hash = integrity_hash_from_request
        quarantine(user_in_db)
        user_in_db.save(update_fields=["old_role", "status", "role", "integrity_hash"])
        if butunluk_obj.integrity_status != "compromised":
            butunluk_obj.integrity_status = "compromised"
            butunluk_obj.save(update_fields=["integrity_status"])
    else:
        hardware_mismatches = _identity_changes(user_in_db, device_info, cert_details, same_agent)
        if hardware_mismatches:
            threat_reason = (
                f"Kayıtlı cihazın donanım bilgileri değişti: {', '.join(hardware_mismatches)}"
            )
            logger.warning(f"!!! GÜVENLİK TEHDİDİ ALGILANDI: {threat_reason}")
            _create_threat_record(user_in_db, device_info, threat_reason)
            quarantine(user_in_db)
            user_in_db.save(update_fields=["old_role", "status", "role"])
        else:
            user_in_db.last_seen = current_time
            user_in_db.ip_address = device_info.get("ipv4") or user_in_db.ip_address
            user_in_db.hostname = device_info.get("hostname") or user_in_db.hostname
            user_in_db.save(update_fields=["last_seen", "ip_address", "hostname"])
            logger.info(
                f"Cihaz '{user_in_db.hostname}' - MAC: {user_in_db.mac_address} - bilgileri güncellendi."
            )
    return user_in_db


def _update_or_create_pending_entry(
    device_info,
    cert_details,
    current_time,
    pending_status,
    threat_reason,
    validation_results,
    is_device_known_in_db,
    previous,
):
    agent_calculated_device_unique_id = device_info.get(
        "device_unique_id", cert_details.get("certificate_cn")
    )
    is_unique_id_present = bool(agent_calculated_device_unique_id)
    is_tpm_present = bool(device_info.get("tpm_ek_key"))
    if pending_status is None:
        return None
    pending_entry, created = Pending.objects.filter(
        matching_mac(device_info["mac_address"])
    ).update_or_create(
        defaults={
            "mac_address": device_info["mac_address"],
            "ip_address": device_info.get("ipv4"),
            "hostname": device_info.get("hostname"),
            "tpm_ek_key": device_info.get("tpm_ek_key"),
            "bios_uuid": device_info.get("bios_uuid"),
            "baseboard_serial": device_info.get("baseboard_serial"),
            "disk_serial": device_info.get("disk_serial"),
            "cpu_model": device_info.get("cpu_model"),
            "integrity_hash": device_info.get("integrity_hash"),
            "system_time": current_time,
            "status": pending_status,
            "threat_reason": threat_reason,
            "approval_notes": None,
            "device_unique_id": agent_calculated_device_unique_id,
            "device_unique_id_509X": device_info.get("device_unique_id_509X"),
            "certificate_serial_number": cert_details.get("certificate_serial_number"),
            "certificate_thumbprint": cert_details.get("certificate_thumbprint"),
            "ca_certificate_pem": device_info.get("ca_certificate_chain_pem"),
            "device_manufacturer": device_info.get("device_manufacturer"),
            "device_model": device_info.get("device_model"),
            "is_unique_id_present": is_unique_id_present,
            "is_unique_id_cert_509_valid": validation_results.get("is_unique_id_cert_509_valid"),
            "unique_id_cert_validation_message": validation_results.get(
                "unique_id_cert_validation_message"
            ),
            "is_device_known_in_db": is_device_known_in_db,
            "is_tpm_present": is_tpm_present,
        },
    )
    if created:
        logger.info(
            f"--- Yeni Pending kaydı oluşturuldu: {pending_entry.hostname} (Status: {pending_entry.status}) ---"
        )
        log_action(
            user=None,
            action_type="Yeni Cihaz Tespiti",
            message=f"Yeni bir cihaz {pending_entry.hostname} ({pending_entry.mac_address}) tespit edildi ve bekleyen cihazlar listesine eklendi. Durum: {pending_entry.status}",
            related_object=pending_entry,
        )
    elif previous is None or record_revision(previous) != record_revision(pending_entry):
        logger.info(
            f"--- Mevcut Pending kaydı güncellendi: {pending_entry.hostname} (Status: {pending_entry.status}) ---"
        )
        log_action(
            user=None,
            action_type="Bekleyen Cihaz Güncellemesi",
            message=f"Bekleyen cihaz {pending_entry.hostname} ({pending_entry.mac_address}) bilgileri güncellendi. Yeni Durum: {pending_entry.status}",
            related_object=pending_entry,
        )
    return pending_entry


def _determine_final_permission(user_in_db, final_pending_entry):
    final_permission_status = False
    message = ""
    http_status = status.HTTP_403_FORBIDDEN
    if final_pending_entry:
        if final_pending_entry.status == "approved":
            final_permission_status = True
            message = "Yönetici onayı alındı. Cihazınız sisteme başarılı bir şekilde eklendi ve erişim izni verildi."
            http_status = status.HTTP_200_OK
        elif final_pending_entry.status == "denied":
            message = "Yönetici tarafından reddedildi. Erişim izni verilmedi."
            http_status = status.HTTP_403_FORBIDDEN
        elif final_pending_entry.status in ["anonymous", "awaiting_admin_approval"]:
            message = "Yeni cihaz kaydınız alındı ve yönetici onayı bekleniyor."
            http_status = status.HTTP_202_ACCEPTED
        elif final_pending_entry.status in ["integrity_compromised", "threat"]:
            message = f"Erişim reddedildi. Neden: {final_pending_entry.get_status_display()} - {final_pending_entry.threat_reason or final_pending_entry.approval_notes or 'Detay belirtilmemiş.'}"
            http_status = status.HTTP_403_FORBIDDEN
    elif user_in_db:
        if (
            user_in_db.status == "active"
            and user_in_db.role in (1, 2, 3, 4)
            and user_in_db.certificate_revocation_status == "valid"
        ):
            final_permission_status = True
            message = "Cihaz kayıtlı, güvenli ve sertifikası geçerli. Erişim izni verildi."
            http_status = status.HTTP_200_OK
        elif user_in_db.status == "quarantined" or user_in_db.role == 5:
            message = (
                "Cihazınız karantinaya alınmıştır. Lütfen sistem yöneticisiyle iletişime geçin."
            )
            http_status = status.HTTP_403_FORBIDDEN
        else:
            message = "Cihazınızın erişim durumu aktif değil. Erişim reddedildi."
            http_status = status.HTTP_403_FORBIDDEN
    else:
        message = "Cihaz durumu belirlenemedi veya yetkilendirme gerekli. Erişim reddedildi."
        http_status = status.HTTP_403_FORBIDDEN
    return (final_permission_status, message, http_status)


def _promote_approved_device(user, pending, current_time):
    device, _ = User.objects.update_or_create(
        mac_address=user.mac_address if user else pending.mac_address,
        defaults={
            "pmys_device_id": pending.pmys_device_id,
            "hostname": pending.hostname,
            "ip_address": pending.ip_address,
            "device_unique_id": pending.device_unique_id,
            "bios_uuid": pending.bios_uuid,
            "tpm_ek_key": pending.tpm_ek_key,
            "status": "active",
            "certificate_serial_number": pending.certificate_serial_number,
            "certificate_thumbprint": pending.certificate_thumbprint,
            "ca_certificate_pem": pending.ca_certificate_pem,
            "last_seen": current_time,
            "device_manufacturer": pending.device_manufacturer,
            "device_model": pending.device_model,
            "baseboard_serial": pending.baseboard_serial,
            "disk_serial": pending.disk_serial,
            "cpu_model": pending.cpu_model,
            "integrity_hash": pending.integrity_hash,
        },
    )
    pending.delete()
    logger.info(f"Yönetici tarafından onaylanan cihaz Users tablosuna aktarıldı: {device.hostname}")
    return device


def _registration_response(user, pending):
    record = pending or user
    allowed, message, http_status = _determine_final_permission(user, pending)
    return Response(
        {
            "message": message,
            "izin": allowed,
            "status": record.status if record else "unknown",
            "security_score": record.get_security_score() if record else 0.0,
            "is_device_known_in_db": pending.is_device_known_in_db if pending else bool(user),
        },
        status=http_status,
    )


@transaction.atomic
def process_registration(request_data, *, agent_id=None):
    try:
        if not isinstance(request_data, dict):
            return Response({"error": "Geçersiz cihaz kaydı."}, status=400)
        device_info = _extract_device_info(request_data)
        digest = device_info.get("integrity_hash")
        if digest not in (None, ""):
            if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                return Response({"error": "Bütünlük özeti geçersiz."}, status=400)
            device_info["integrity_hash"] = digest.lower()
        mac_address = device_info.get("mac_address")
        if not mac_address:
            logger.error("[Hata]: Gelen istekte MAC adresi bulunamadı veya geçersiz.")
            return Response(
                {"error": "MAC adresi zorunludur ve geçerli bir formatta olmalıdır."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        certificate_serial_number, certificate_thumbprint, certificate_cn = (
            _get_certificate_details(device_info.get("client_certificate_pem"))
        )
        cert_details = {
            "certificate_serial_number": certificate_serial_number,
            "certificate_thumbprint": certificate_thumbprint,
            "certificate_cn": certificate_cn,
        }
        validation_results = _perform_certificate_validations(
            device_info.get("device_unique_id_509X")
        )
        current_time = timezone.now()
        lock_mac(mac_address)
        lookup = matching_mac(mac_address)
        pending_rows = list(Pending.objects.select_for_update().filter(lookup).order_by("pk")[:2])
        users = list(User.objects.select_for_update().filter(lookup).order_by("pk")[:2])
        if len(pending_rows) > 1 or len(users) > 1:
            return Response({"error": "MAC adresi birden fazla kayıtla eşleşiyor."}, status=409)
        pending_entry_in_db = pending_rows[0] if pending_rows else None
        user_in_db = users[0] if users else None
        final_pending_entry = None
        if pending_entry_in_db and pending_entry_in_db.status in ("denied", "rejected"):
            return Response(
                {"izin": False, "status": "denied", "message": "Cihazın erişimi reddedildi."},
                status=403,
            )
        if pending_entry_in_db and pending_entry_in_db.status == "approved":
            user_in_db = _promote_approved_device(user_in_db, pending_entry_in_db, current_time)
        elif user_in_db and (
            user_in_db.device_unique_id is not None
            or (user_in_db.last_seen is not None and not pending_entry_in_db)
        ):
            logger.info(
                f"Cihaz '{user_in_db.hostname}' zaten kayıtlı ve daha önce bağlanmış. Bilgileri kontrol ediliyor..."
            )
            same_agent = bool(agent_id and user_in_db.pmys_device_id == agent_id)
            user_in_db = _check_and_update_user(
                user_in_db, device_info, cert_details, current_time, same_agent
            )
            if certificate_changed(user_in_db, certificate_serial_number, certificate_thumbprint):
                if user_in_db.role != 5 or user_in_db.status not in ("quarantined", "revoked_cert"):
                    quarantine(user_in_db)
                    user_in_db.save(update_fields=["old_role", "status", "role"])
                final_pending_entry = _update_or_create_pending_entry(
                    device_info,
                    cert_details,
                    current_time,
                    "awaiting_admin_approval",
                    "Kayıtlı cihazın sertifikası değişti. Yeni sertifika ve bütünlük kaydı yönetici onayı bekliyor; erişim kapalıdır.",
                    validation_results,
                    is_device_known_in_db=True,
                    previous=pending_entry_in_db,
                )
                if final_pending_entry.pmys_device_id != user_in_db.pmys_device_id:
                    final_pending_entry.pmys_device_id = user_in_db.pmys_device_id
                    final_pending_entry.save(update_fields=["pmys_device_id"])
        else:
            pending_status = "awaiting_admin_approval"
            threat_reason = "Yeni cihaz kaydı alındı, yönetici onayı bekleniyor."
            final_pending_entry = _update_or_create_pending_entry(
                device_info,
                cert_details,
                current_time,
                pending_status,
                threat_reason,
                validation_results,
                is_device_known_in_db=user_in_db is not None,
                previous=pending_entry_in_db,
            )
            logger.info(
                f"Agent registration - {mac_address}: pending status updated to '{pending_status}'. Admin approval required."
            )
        return _registration_response(user_in_db, final_pending_entry)
    except Exception:
        transaction.set_rollback(True)
        logger.exception("Cihaz kaydı tamamlanamadı.")
        return Response({"error": "Cihaz kaydı tamamlanamadı."}, status=500)


@api_view(["POST"])
@permission_classes([])
def register_agent(request):
    return process_registration(request.data)
