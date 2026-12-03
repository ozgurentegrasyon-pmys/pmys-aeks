from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework import status
from django.shortcuts import get_object_or_404
from django.utils import timezone
from authentication.models.tehdit_tablo import Threat
from authentication.models.butunluk_tablo import ButunlukTablo
from authentication.models.base import User
import logging
from authentication.utils import log_action
import psycopg2
from django.conf import settings

logger = logging.getLogger(__name__)
ROLE_TO_GROUP_MAP = {
    1: "adminuser",
    2: "employeeuser",
    3: "guestuser",
    4: "iotuser",
    5: "quarantineuser",
    6: "contractoruser",
}


@api_view(["POST"])
@permission_classes([])
def butunluk_ihlali_analiz(request):
    mac_address = request.data.get("mac_address", "").lower()
    integrity_hash_new = request.data.get("integrity_hash", None)
    details = request.data.get("details", "Detay belirtilmemiş.")
    if not mac_address or not integrity_hash_new:
        return Response(
            {"error": "MAC adresi ve yeni hash değeri zorunludur."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    butunluk_kaydi = ButunlukTablo.objects.filter(mac_address=mac_address).first()
    if butunluk_kaydi:
        user_in_db = butunluk_kaydi.user
        integrity_hash_db = butunluk_kaydi.integrity_hash
        if integrity_hash_db != integrity_hash_new:
            threat_reason = f"Bütünlük ihlali tespit edildi. Eski hash: {integrity_hash_db[:20]}..., Yeni hash: {integrity_hash_new[:20]}.... Ayrıntılar: {details}"
            recent_unresolved_threat = Threat.objects.filter(
                user=user_in_db, threat_reason=threat_reason, is_resolved=False
            ).first()
            if not recent_unresolved_threat:
                Threat.objects.create(
                    user=user_in_db,
                    mac_address=mac_address,
                    threat_reason=threat_reason,
                    threat_level="critical",
                    threat_type="integrity",
                )
                log_action(
                    user=None,
                    action_type="Bütünlük İhlali",
                    message=f"Bütünlük ihlali tespit edildi. Cihaz '{user_in_db.hostname}' karantinaya alındı.",
                    related_object=user_in_db,
                )
                logger.critical(
                    f"Kritik bütünlük ihlali! Cihaz {user_in_db.hostname} karantinaya alındı."
                )
            else:
                logger.info(f"Yinelenen bütünlük ihlali tehdidi engellendi: {user_in_db.hostname}")
            butunluk_kaydi.integrity_status = "compromised"
            butunluk_kaydi.save()
            user_in_db.old_role = user_in_db.role
            user_in_db.status = "quarantined"
            user_in_db.role = 5
            user_in_db.save()
            try:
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
            return Response(
                {
                    "status": "threat_detected",
                    "message": "Bütünlük ihlali tespit edildi. Cihazınız karantinaya alındı. Lütfen sistem yöneticisiyle iletişime geçin.",
                },
                status=status.HTTP_403_FORBIDDEN,
            )
        else:
            butunluk_kaydi.integrity_status = "ok"
            butunluk_kaydi.save()
            return Response(
                {"status": "ok", "message": "Bütünlük kontrolü başarılı."},
                status=status.HTTP_200_OK,
            )
    user_in_db = User.objects.filter(mac_address=mac_address).first()
    if not user_in_db:
        threat_reason = f"Bilinmeyen cihazdan bütünlük ihlali bildirimi geldi. MAC: {mac_address}. Detaylar: {details}"
        recent_unknown_threat = Threat.objects.filter(
            mac_address=mac_address, threat_reason=threat_reason, is_resolved=False
        ).first()
        if not recent_unknown_threat:
            Threat.objects.create(
                user=None,
                mac_address=mac_address,
                threat_reason=threat_reason,
                threat_level="critical",
                threat_type="integrity",
            )
            logger.warning(threat_reason)
        else:
            logger.info(f"Yinelenen bilinmeyen cihaz tehdidi engellendi: {mac_address}")
        return Response(
            {"status": "unknown_device", "message": "Bilinmeyen cihaz. Kayıtlı değil."},
            status=status.HTTP_404_NOT_FOUND,
        )
    else:
        butunluk_kaydi = ButunlukTablo.objects.create(
            user=user_in_db,
            integrity_hash=integrity_hash_new,
            mac_address=user_in_db.mac_address,
            hostname=user_in_db.hostname,
            ip_address=user_in_db.ip_address,
            integrity_status="ok",
        )
        logger.info(f"Cihaz '{user_in_db.hostname}' için yeni bütünlük kaydı oluşturuldu.")
        return Response(
            {"status": "first_record", "message": "Yeni bütünlük kaydı başarıyla oluşturuldu."},
            status=status.HTTP_201_CREATED,
        )


@api_view(["POST"])
@permission_classes([])
def resolve_integrity_threat(request, threat_id):
    try:
        threat_record = get_object_or_404(Threat, id=threat_id, threat_type="integrity")
        user = threat_record.user
        if not user:
            return Response(
                {
                    "status": "error",
                    "message": "İlgili kullanıcı kaydı bulunamadı. Tehdit kaydı çözülemez.",
                },
                status=status.HTTP_404_NOT_FOUND,
            )
        try:
            butunluk_kaydi = ButunlukTablo.objects.get(user=user)
            new_hash_from_user = user.integrity_hash
            if new_hash_from_user:
                butunluk_kaydi.integrity_hash = new_hash_from_user
            butunluk_kaydi.integrity_status = "ok"
            butunluk_kaydi.save()
            logger.info(
                f"ButunlukTablo güncellendi: Cihaz '{user.hostname}' için yeni hash değeri ve durum 'ok' olarak kaydedildi."
            )
        except ButunlukTablo.DoesNotExist:
            return Response(
                {
                    "status": "error",
                    "message": "Kullanıcıya ait bütünlük kaydı bulunamadı. Lütfen kontrol edin.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        threat_record.is_resolved = True
        threat_record.resolved_at = timezone.now()
        threat_record.save()
        if user.old_role is not None:
            user.role = user.old_role
            user.old_role = None
        else:
            user.role = 3
        user.status = "active"
        user.save()
        try:
            conn = psycopg2.connect(
                dbname=settings.DATABASES["default"]["NAME"],
                user=settings.DATABASES["default"]["USER"],
                password=settings.DATABASES["default"]["PASSWORD"],
                host=settings.DATABASES["default"]["HOST"],
                port=settings.DATABASES["default"]["PORT"],
            )
            cursor = conn.cursor()
            cursor.execute("DELETE FROM radusergroup WHERE username = %s;", (user.mac_address,))
            original_group_name = ROLE_TO_GROUP_MAP.get(user.role)
            if original_group_name:
                cursor.execute(
                    "INSERT INTO radusergroup (username, groupname) VALUES (%s, %s);",
                    (user.mac_address, original_group_name),
                )
            conn.commit()
            cursor.close()
            conn.close()
            logger.info(
                f"FreeRADIUS grubu '{user.mac_address}' için '{original_group_name}' olarak başarıyla güncellendi."
            )
        except Exception as e:
            logger.error(
                f"FreeRADIUS veritabanı güncellenirken KRİTİK HATA oluştu: {e}", exc_info=True
            )
        log_action(
            user=request.user,
            action_type="Bütünlük İhlali Çözüldü",
            message=f"Yönetici tarafından bütünlük ihlali çözüldü. Cihaz '{user.hostname}' aktif duruma getirildi ve bütünlük durumu kaydedildi.",
            related_object=user,
        )
        logger.info(f"Bütünlük ihlali çözüldü. Cihaz '{user.hostname}' karantinadan çıkarıldı.")
        return Response(
            {"status": "success", "message": "Tehdit çözüldü, cihaz karantinadan çıkarıldı."},
            status=status.HTTP_200_OK,
        )
    except Threat.DoesNotExist:
        return Response(
            {"status": "error", "message": "Belirtilen bütünlük ihlali kaydı bulunamadı."},
            status=status.HTTP_404_NOT_FOUND,
        )
    except Exception as e:
        logger.error(f"Bütünlük ihlali çözme işlemi sırasında bir hata oluştu: {e}")
        return Response(
            {"status": "error", "message": f"Bir hata oluştu: {str(e)}"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([])
def delete_integrity_threat(request, threat_id):
    try:
        threat_record = get_object_or_404(Threat, id=threat_id, threat_type="integrity")
        threat_record.delete()
        logger.info(f"Bütünlük ihlali kaydı (ID: {threat_id}) başarıyla silindi.")
        log_action(
            user=request.user,
            action_type="Bütünlük İhlali Silindi",
            message=f"Yönetici tarafından bütünlük ihlali kaydı (ID: {threat_id}) silindi.",
        )
        return Response(
            {"status": "success", "message": "Bütünlük ihlali kaydı başarıyla silindi."},
            status=status.HTTP_200_OK,
        )
    except Threat.DoesNotExist:
        return Response(
            {"status": "error", "message": "Belirtilen bütünlük ihlali kaydı bulunamadı."},
            status=status.HTTP_404_NOT_FOUND,
        )
    except Exception as e:
        logger.error(f"Bütünlük ihlali silme işlemi sırasında bir hata oluştu: {e}")
        return Response(
            {"status": "error", "message": "Bir hata oluştu."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
