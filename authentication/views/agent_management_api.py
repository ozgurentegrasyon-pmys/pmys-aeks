from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework import status
from authentication.models.base import User, Pending
from authentication.models.tehdit_tablo import Threat
from django.utils import timezone
from django.db import transaction
from .cert_utils import get_cert_info_from_pem, is_certificate_format_and_time_valid
import logging
from authentication.utils import log_action
from authentication.models.butunluk_tablo import ButunlukTablo
from .certificate_review import certificate_changed
import sys

logger = logging.getLogger(__name__)


def _extract_device_info(request_data):
    mac_address = request_data.get("mac_address", "").lower()
    if not mac_address:
        mac_address = None
    return {
        "hostname": request_data.get("hostname", "Bilinmiyor"),
        "ipv4": request_data.get("ip_address", "Bilinmiyor"),
        "mac_address": mac_address,
        "tpm_ek_key": request_data.get("tpm_ek_key", None),
        "bios_uuid": request_data.get("bios_uuid", None),
        "baseboard_serial": request_data.get("baseboard_serial", None),
        "disk_serial": request_data.get("disk_serial", None),
        "cpu_model": request_data.get("cpu_model", None),
        "device_unique_id": request_data.get("device_unique_id", None),
        "device_unique_id_509X": request_data.get("device_unique_id_509X", None),
        "client_certificate_pem": request_data.get("client_certificate_pem", None),
        "ca_certificate_chain_pem": request_data.get("ca_certificate_chain_pem", None),
        "device_manufacturer": request_data.get("device_manufacturer", None),
        "device_model": request_data.get("device_model", None),
        "integrity_hash": request_data.get("integrity_hash", None),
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
        user=user,
        mac_address=device_info.get("mac_address"),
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


def _check_and_update_user(user_in_db, device_info, cert_details, current_time):
    threat_reason = None
    logger.info(f"\n--- Cihaz Users tablosunda MAC adresinden bulundu: {user_in_db.hostname} ---")
    hardware_mismatches = []
    integrity_hash_from_request = device_info.get("integrity_hash")
    butunluk_obj = ButunlukTablo.objects.filter(user=user_in_db).first()
    rotating_certificate = certificate_changed(
        user_in_db,
        cert_details.get("certificate_serial_number"),
        cert_details.get("certificate_thumbprint"),
    )
    if not butunluk_obj and integrity_hash_from_request and not rotating_certificate:
        ButunlukTablo.objects.create(
            user=user_in_db,
            integrity_hash=integrity_hash_from_request,
            mac_address=user_in_db.mac_address,
            hostname=user_in_db.hostname,
            ip_address=user_in_db.ip_address,
            integrity_status="ok",
        )
        logger.info(
            f"Kayıtlı cihaz için yeni bütünlük hash kaydı oluşturuldu: {user_in_db.mac_address}"
        )
        user_in_db.integrity_hash = integrity_hash_from_request
        user_in_db.save(update_fields=["integrity_hash"])
        butunluk_obj = ButunlukTablo.objects.get(user=user_in_db)
    if (
        butunluk_obj
        and integrity_hash_from_request
        and (butunluk_obj.integrity_hash != integrity_hash_from_request)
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
        if user_in_db.role != 5 and user_in_db.old_role is None:
            user_in_db.old_role = user_in_db.role
        user_in_db.status = "quarantined"
        user_in_db.role = 5
        user_in_db.save()
        butunluk_obj.integrity_status = "compromised"
        butunluk_obj.save(update_fields=["integrity_status"])
        try:
            import psycopg2
            from django.conf import settings
            from pmys_integration.radius import ROLE_GROUPS

            ROLE_TO_GROUP_MAP = ROLE_GROUPS
            conn = psycopg2.connect(
                dbname=settings.DATABASES["default"]["NAME"],
                user=settings.DATABASES["default"]["USER"],
                password=settings.DATABASES["default"]["PASSWORD"],
                host=settings.DATABASES["default"]["HOST"],
                port=settings.DATABASES["default"]["PORT"],
            )
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM radusergroup WHERE username = %s;", (user_in_db.mac_address,)
            )
            quarantine_group_name = ROLE_TO_GROUP_MAP.get(5)
            if quarantine_group_name:
                cursor.execute(
                    "INSERT INTO radusergroup (username, groupname) VALUES (%s, %s);",
                    (user_in_db.mac_address, quarantine_group_name),
                )
            conn.commit()
            cursor.close()
            conn.close()
            logger.info(
                f"FreeRADIUS grubu '{user_in_db.mac_address}' için '{quarantine_group_name}' olarak güncellendi."
            )
        except Exception as e:
            logger.error(
                f"FreeRADIUS veritabanı güncellenirken KRİTİK HATA oluştu: {e}", exc_info=True
            )
    else:
        current_ip = device_info.get("ipv4")
        if user_in_db.ip_address and current_ip and (user_in_db.ip_address != current_ip):
            hardware_mismatches.append(
                f"IP Adresi değişti. Eski: {user_in_db.ip_address}, Yeni: {current_ip}"
            )
        current_hostname = device_info.get("hostname")
        if user_in_db.hostname and current_hostname and (user_in_db.hostname != current_hostname):
            hardware_mismatches.append(
                f"Hostname değişti. Eski: {user_in_db.hostname}, Yeni: {current_hostname}"
            )
        if user_in_db.device_unique_id and user_in_db.device_unique_id != device_info.get(
            "device_unique_id"
        ):
            hardware_mismatches.append("Device Unique ID değişti")
        if user_in_db.tpm_ek_key and user_in_db.tpm_ek_key != device_info.get("tpm_ek_key"):
            hardware_mismatches.append("TPM içeriği değişti")
        if (
            user_in_db.certificate_serial_number
            and user_in_db.certificate_serial_number
            != cert_details.get("certificate_serial_number")
        ):
            hardware_mismatches.append("Sertifika seri numarası değişti")
        if (
            user_in_db.certificate_thumbprint
            and user_in_db.certificate_thumbprint != cert_details.get("certificate_thumbprint")
        ):
            hardware_mismatches.append("Sertifika parmak izi değişti")
        if user_in_db.bios_uuid and user_in_db.bios_uuid != device_info.get("bios_uuid"):
            hardware_mismatches.append("BIOS UUID değişti")
        if user_in_db.baseboard_serial and user_in_db.baseboard_serial != device_info.get(
            "baseboard_serial"
        ):
            hardware_mismatches.append("Anakart Seri No değişti")
        if user_in_db.disk_serial and user_in_db.disk_serial != device_info.get("disk_serial"):
            hardware_mismatches.append("Disk Seri No değişti")
        if hardware_mismatches:
            threat_reason = (
                f"Kayıtlı cihazın donanım bilgileri değişti: {', '.join(hardware_mismatches)}"
            )
            logger.warning(f"!!! GÜVENLİK TEHDİDİ ALGILANDI: {threat_reason}")
            _create_threat_record(user_in_db, device_info, threat_reason)
            user_in_db.status = "quarantined"
            user_in_db.save()
        else:
            user_in_db.last_seen = current_time
            user_in_db.ip_address = device_info.get("ipv4", user_in_db.ip_address)
            user_in_db.hostname = device_info.get("hostname", user_in_db.hostname)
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
):
    agent_calculated_device_unique_id = device_info.get(
        "device_unique_id", cert_details.get("certificate_cn")
    )
    is_unique_id_present = bool(agent_calculated_device_unique_id)
    is_tpm_present = bool(device_info.get("tpm_ek_key"))
    if pending_status is None:
        return None
    pending_entry, created = Pending.objects.update_or_create(
        mac_address=device_info.get("mac_address"),
        defaults={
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
    else:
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


def _determine_final_permission(user_in_db, final_pending_entry, mac_address):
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
        if user_in_db.status == "active":
            final_permission_status = True
            message = "Cihaz kayıtlı, güvenli ve sertifikası geçerli. Erişim izni verildi."
            http_status = status.HTTP_200_OK
        elif user_in_db.status == "quarantined":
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


@transaction.atomic
def process_registration(request_data):
    try:
        device_info = _extract_device_info(request_data)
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
        pending_entry_in_db = (
            Pending.objects.select_for_update().filter(mac_address=mac_address).first()
        )
        user_in_db = User.objects.select_for_update().filter(mac_address=mac_address).first()
        final_pending_entry = None
        if pending_entry_in_db and pending_entry_in_db.status == "approved":
            user_in_db, created = User.objects.update_or_create(
                mac_address=pending_entry_in_db.mac_address,
                defaults={
                    "pmys_device_id": pending_entry_in_db.pmys_device_id,
                    "hostname": pending_entry_in_db.hostname,
                    "ip_address": pending_entry_in_db.ip_address,
                    "device_unique_id": pending_entry_in_db.device_unique_id,
                    "bios_uuid": pending_entry_in_db.bios_uuid,
                    "tpm_ek_key": pending_entry_in_db.tpm_ek_key,
                    "status": "active",
                    "certificate_serial_number": pending_entry_in_db.certificate_serial_number,
                    "certificate_thumbprint": pending_entry_in_db.certificate_thumbprint,
                    "ca_certificate_pem": pending_entry_in_db.ca_certificate_pem,
                    "last_seen": current_time,
                    "device_manufacturer": pending_entry_in_db.device_manufacturer,
                    "device_model": pending_entry_in_db.device_model,
                    "baseboard_serial": pending_entry_in_db.baseboard_serial,
                    "disk_serial": pending_entry_in_db.disk_serial,
                    "cpu_model": pending_entry_in_db.cpu_model,
                    "integrity_hash": pending_entry_in_db.integrity_hash,
                },
            )
            pending_entry_in_db.delete()
            logger.info(
                f"Yönetici tarafından onaylanan cihaz Users tablosuna aktarıldı: {user_in_db.hostname}"
            )
            user_in_db = User.objects.filter(mac_address=mac_address).first()
            final_pending_entry = None
        elif user_in_db and (
            user_in_db.last_seen is not None or user_in_db.device_unique_id is not None
        ):
            logger.info(
                f"Cihaz '{user_in_db.hostname}' zaten kayıtlı ve daha önce bağlanmış. Bilgileri kontrol ediliyor..."
            )
            was_revoked = user_in_db.status == "revoked_cert"
            user_in_db = _check_and_update_user(user_in_db, device_info, cert_details, current_time)
            if was_revoked:
                user_in_db.status = "revoked_cert"
                user_in_db.save(update_fields=["status"])
            if certificate_changed(user_in_db, certificate_serial_number, certificate_thumbprint):
                if user_in_db.status != "revoked_cert":
                    user_in_db.status = "quarantined"
                    user_in_db.save(update_fields=["status"])
                final_pending_entry = _update_or_create_pending_entry(
                    device_info,
                    cert_details,
                    current_time,
                    "awaiting_admin_approval",
                    "Kayıtlı cihazın sertifikası değişti. Yeni sertifika ve bütünlük kaydı yönetici onayı bekliyor; erişim kapalıdır.",
                    validation_results,
                    is_device_known_in_db=True,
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
            )
            logger.info(
                f"Agent registration - {mac_address}: pending status updated to '{pending_status}'. Admin approval required."
            )
        response_status = "unknown"
        response_security_score = 0.0
        is_device_known_in_db_for_response = False
        if final_pending_entry:
            response_status = final_pending_entry.status
            response_security_score = final_pending_entry.get_security_score()
            is_device_known_in_db_for_response = final_pending_entry.is_device_known_in_db
        elif user_in_db:
            response_status = user_in_db.status
            response_security_score = user_in_db.get_security_score()
            is_device_known_in_db_for_response = True
        final_permission_status, message, http_status = _determine_final_permission(
            user_in_db, final_pending_entry, mac_address
        )
        response_data = {
            "message": message,
            "izin": final_permission_status,
            "status": response_status,
            "security_score": response_security_score,
            "is_device_known_in_db": is_device_known_in_db_for_response,
        }
        return Response(response_data, status=http_status)
    except Exception as e:
        exc_type, exc_obj, exc_tb = sys.exc_info()
        fname = exc_tb.tb_frame.f_code.co_filename
        logger.error(
            f"[Hata]: register_agent - İstek işlenirken beklenmedik bir hata oluştu: {e} | Dosya: {fname} | Satır: {exc_tb.tb_lineno}"
        )
        return Response(
            {"error": f"Sunucu hatası: İstek işlenirken beklenmedik bir hata oluştu: {str(e)}"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([])
def register_agent(request):
    return process_registration(request.data)
