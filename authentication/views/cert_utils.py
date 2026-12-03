from datetime import timezone as datetime_timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from django.utils import timezone
import logging

logger = logging.getLogger(__name__)


def get_cert_info_from_pem(cert_pem):
    if not cert_pem:
        logger.warning("[WARN] get_cert_info_from_pem() çağrıldı ama sertifika verisi boş.")
        return (None, None, None)
    logger.info(" [DEBUG] get_cert_info_from_pem() çağrıldı.")
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
        serial_number = cert.serial_number
        thumbprint = cert.fingerprint(hashes.SHA256()).hex()
        cn = None
        try:
            cn = cert.subject.get_attributes_for_oid(x509.OID_COMMON_NAME)[0].value
        except IndexError:
            logger.warning("[WARN] Sertifikada CN (Common Name) bulunamadı.")
        logger.info(f" [DEBUG] Sertifika bilgileri çıkarıldı: Serial={serial_number}, CN={cn}")
        return (str(serial_number), thumbprint, cn)
    except Exception as e:
        logger.error(f" [ERROR] Sertifika bilgileri alınırken hata oluştu: {e}", exc_info=True)
        return (None, None, None)


def is_certificate_format_and_time_valid(cert_pem):
    if not cert_pem:
        return (False, "Sertifika verisi mevcut değil.")
    logger.info(" [DEBUG] is_certificate_format_and_time_valid() çağrıldı.")
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
        now_utc = timezone.now().replace(microsecond=0)
        if (
            cert.not_valid_before_utc.replace(tzinfo=datetime_timezone.utc) > now_utc
            or cert.not_valid_after_utc.replace(tzinfo=datetime_timezone.utc) < now_utc
        ):
            logger.warning(" [WARN] Sertifika geçerlilik süresi dışında.")
            return (False, "Sertifika geçerlilik süresi dışında.")
        logger.info(" [DEBUG] Sertifika formatı geçerli ve tarihleri uygun.")
        return (True, "Sertifika formatı geçerli ve tarihleri uygun.")
    except Exception as e:
        logger.error(f" [ERROR] Sertifika doğrulamada hata: {e}", exc_info=True)
        return (False, f"Sertifika doğrulamada hata: {e}")
