import os
import re
import tempfile
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from django.conf import settings
from django.utils.timezone import now


def certificate_directory():
    return Path(
        os.environ.get(
            "FREE_RADIUS_CERTS_DIR",
            getattr(settings, "FREE_RADIUS_CERTS_DIR", "/radius-certs"),
        )
    )


def certificate_path(device_unique_id):
    if not isinstance(device_unique_id, str) or not re.fullmatch(
        r"[a-zA-Z0-9_-]{1,128}", device_unique_id
    ):
        raise ValueError("Geçersiz cihaz kimliği.")
    directory = certificate_directory()
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"{device_unique_id}_ca.pem"


def atomic_write(path, content):
    descriptor, filename = tempfile.mkstemp(prefix=".certificate-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
        os.chmod(filename, 0o644)
        os.replace(filename, path)
    finally:
        Path(filename).unlink(missing_ok=True)


def reload_radius():
    token = os.environ.get("PMYS_INTERNAL_TOKEN", "")
    if not token:
        raise ValueError("RADIUS yönetim anahtarı yapılandırılmamış.")
    response = requests.post(
        os.environ.get("PMYS_RADIUS_URL", "http://radius:8081").rstrip("/") + "/reload",
        headers={"X-PMYS-Internal": token},
        timeout=(3, 35),
    )
    response.raise_for_status()
    if response.json().get("running") is not True:
        raise ValueError("RADIUS servisi hazır değil.")


def validated_ca(value):
    if not isinstance(value, str) or len(value) > 65536:
        raise ValueError("Geçersiz CA sertifikası.")
    pem = value.strip()
    if not re.fullmatch(
        r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", pem
    ):
        raise ValueError("Tek bir PEM sertifikası gerekli.")
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    if not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Sertifika bir CA sertifikası değil.")
    if not certificate.not_valid_before_utc <= now() < certificate.not_valid_after_utc:
        raise ValueError("CA sertifikasının geçerlilik süresi uygun değil.")
    return certificate


def add_ca_certificate_to_freeradius(device_unique_id, ca_certificate_pem):
    path = None
    previous = None
    changed = False
    try:
        path = certificate_path(device_unique_id)
        certificate = validated_ca(ca_certificate_pem)
        previous = path.read_bytes() if path.exists() else None
        atomic_write(path, certificate.public_bytes(serialization.Encoding.PEM))
        changed = True
        reload_radius()
        return True, "CA sertifikası RADIUS servisine uygulandı."
    except Exception:
        if path is not None and changed:
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write(path, previous)
        return (
            False,
            "RADIUS sertifika güncellemesi başarısız. Cihaz onayı kaydedilmedi.",
        )


def remove_ca_certificate_from_freeradius(device_unique_id):
    path = None
    previous = None
    try:
        path = certificate_path(device_unique_id)
        if not path.exists():
            return True, "CA sertifikası zaten mevcut değil."
        previous = path.read_bytes()
        path.unlink()
        reload_radius()
        return True, "CA sertifikası RADIUS servisinden kaldırıldı."
    except Exception:
        if path is not None and previous is not None:
            atomic_write(path, previous)
        return False, "RADIUS sertifikası kaldırılamadı."
