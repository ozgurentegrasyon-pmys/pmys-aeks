from django.shortcuts import render, get_object_or_404
from django.db.models import Q
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework import status
from authentication.models.tehdit_tablo import Threat
from authentication.models.butunluk_tablo import ButunlukTablo
from authentication.utils import log_action
import logging

logger = logging.getLogger(__name__)


def tehdit_analiz_view(request):
    query = request.GET.get("q", "")
    threats = Threat.objects.filter(is_archived=False).order_by("-detected_at")
    if query:
        threats = threats.filter(
            Q(mac_address__icontains=query)
            | Q(threat_reason__icontains=query)
            | Q(user__hostname__icontains=query)
            | Q(user__ip_address__icontains=query)
        )
    context = {"threats": threats, "query": query}
    return render(request, "authentication/tehditler_analiz.html", context)


@api_view(["POST"])
@permission_classes([])
def resolve_threat(request, threat_id):
    try:
        threat_record = get_object_or_404(Threat, id=threat_id)
        if threat_record.threat_type == "integrity":
            user = threat_record.user
            if not user:
                logger.warning(
                    f"Bütünlük ihlali kaydı (ID: {threat_id}) çözülmeye çalışıldı ancak ilişkili kullanıcı bulunamadı."
                )
                return Response(
                    {"status": "error", "message": "İlgili kullanıcı kaydı bulunamadı."},
                    status=status.HTTP_404_NOT_FOUND,
                )
            new_integrity_hash = user.integrity_hash
            if not new_integrity_hash:
                return Response(
                    {
                        "status": "error",
                        "message": "Kullanıcı kaydında güncel hash değeri bulunamadı.",
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )
            threat_record.is_resolved = True
            threat_record.resolved_at = timezone.now()
            threat_record.save()
            user.status = "active"
            user.save(update_fields=["status"])
            try:
                butunluk_kaydi = ButunlukTablo.objects.get(user=user)
                butunluk_kaydi.integrity_hash = new_integrity_hash
                butunluk_kaydi.integrity_status = "ok"
                butunluk_kaydi.save(update_fields=["integrity_hash", "integrity_status"])
            except ButunlukTablo.DoesNotExist:
                ButunlukTablo.objects.create(
                    user=user,
                    integrity_hash=new_integrity_hash,
                    mac_address=user.mac_address,
                    hostname=user.hostname,
                    ip_address=user.ip_address,
                    integrity_status="ok",
                )
            logger.info(
                f"Bütünlük ihlali çözüldü. Cihaz '{user.hostname}' karantinadan çıkarıldı. Yeni hash kaydedildi."
            )
            log_action(
                user=request.user,
                action_type="Bütünlük İhlali Çözüldü",
                message=f"Yönetici tarafından bütünlük ihlali çözüldü. Cihaz '{user.hostname}' aktif duruma getirildi ve yeni hash değeri kaydedildi.",
                related_object=user,
            )
            return Response(
                {
                    "status": "success",
                    "message": "Bütünlük tehdidi çözüldü, cihaz karantinadan çıkarıldı ve yeni hash kaydedildi.",
                },
                status=status.HTTP_200_OK,
            )
        else:
            threat_record.is_resolved = True
            threat_record.resolved_at = timezone.now()
            threat_record.save()
            if threat_record.user and threat_record.user.status == "quarantined":
                user = threat_record.user
                user.status = "active"
                user.save()
                logger.info(
                    f"Genel tehdit çözüldü: '{threat_record.threat_reason}'. Cihaz '{user.hostname}' karantinadan çıkarıldı."
                )
            log_action(
                user=request.user,
                action_type="Tehdit Çözüldü",
                message=f"Yönetici tarafından tehdit çözüldü. Tehdit: {threat_record.threat_reason}",
                related_object=threat_record,
            )
            return Response(
                {"status": "success", "message": "Tehdit çözüldü ve cihaz karantinadan çıkarıldı."},
                status=status.HTTP_200_OK,
            )
    except Threat.DoesNotExist:
        return Response(
            {"status": "error", "message": "Belirtilen tehdit kaydı bulunamadı."},
            status=status.HTTP_404_NOT_FOUND,
        )
    except Exception as e:
        logger.error(f"Tehdit çözme işlemi sırasında bir hata oluştu: {e}")
        return Response(
            {"status": "error", "message": "Bir hata oluştu."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([])
def archive_threat(request, threat_id):
    try:
        threat_record = get_object_or_404(Threat, id=threat_id)
        threat_record.is_archived = True
        threat_record.save()
        logger.info(f"Tehdit kaydı (ID: {threat_id}) başarıyla arşivlendi.")
        log_action(
            user=request.user,
            action_type="Tehdit Arşivlendi",
            message=f"Yönetici tarafından tehdit kaydı arşivlendi: {threat_record.threat_reason}",
            related_object=threat_record,
        )
        return Response(
            {"status": "success", "message": "Tehdit kaydı başarıyla arşivlendi."},
            status=status.HTTP_200_OK,
        )
    except Threat.DoesNotExist:
        return Response(
            {"status": "error", "message": "Belirtilen tehdit kaydı bulunamadı."},
            status=status.HTTP_404_NOT_FOUND,
        )
    except Exception as e:
        logger.error(f"Tehdit arşivleme işlemi sırasında bir hata oluştu: {e}")
        return Response(
            {"status": "error", "message": "Bir hata oluştu."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
