import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.test import TestCase

from authentication.models.base import Pending, User
from authentication.models.butunluk_tablo import ButunlukTablo
from authentication.models.tehdit_tablo import Threat
from authentication.views.agent_management_api import process_registration
from authentication.views.freeradius_utils import (
    add_ca_certificate_to_freeradius,
    remove_ca_certificate_from_freeradius,
)


class RadiusIntegrationTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Radius test CA")])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=5))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256())
        )
        cls.certificate = certificate.public_bytes(serialization.Encoding.PEM).decode()
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device1")]))
            .issuer_name(name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=5))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        cls.leaf = leaf.public_bytes(serialization.Encoding.PEM).decode()
        cls.fingerprint = leaf.fingerprint(hashes.SHA256()).hex()
        cls.serial = str(leaf.serial_number)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.environment = patch.dict(
            os.environ,
            {
                "FREE_RADIUS_CERTS_DIR": self.directory.name,
                "PMYS_RADIUS_URL": "http://radius:8081",
                "PMYS_INTERNAL_TOKEN": "radius-internal-test",
                "PMYS_MODULE_ID": "aeks",
            },
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    @patch("authentication.views.freeradius_utils.requests.post")
    def test_certificate_is_applied_through_authenticated_service(self, post):
        post.return_value.json.return_value = {"running": True}
        success, _ = add_ca_certificate_to_freeradius("device1", self.certificate)
        self.assertTrue(success)
        self.assertTrue((Path(self.directory.name) / "device1_ca.pem").exists())
        self.assertEqual(post.call_args.args, ("http://radius:8081/reload",))
        self.assertEqual(
            post.call_args.kwargs["headers"]["X-PMYS-Internal"], "radius-internal-test"
        )

    @patch(
        "authentication.views.freeradius_utils.requests.post",
        side_effect=requests.Timeout,
    )
    def test_failed_reload_restores_previous_certificate(self, post):
        target = Path(self.directory.name) / "device1_ca.pem"
        target.write_bytes(b"previous")
        success, _ = add_ca_certificate_to_freeradius("device1", self.certificate)
        self.assertFalse(success)
        self.assertEqual(target.read_bytes(), b"previous")
        success, _ = remove_ca_certificate_from_freeradius("device1")
        self.assertFalse(success)
        self.assertEqual(target.read_bytes(), b"previous")

    @patch("authentication.views.freeradius_utils.requests.post")
    def test_invalid_certificate_and_path_preserve_existing_files(self, post):
        target = Path(self.directory.name) / "device1_ca.pem"
        target.write_bytes(b"previous")
        self.assertFalse(add_ca_certificate_to_freeradius("device1", "invalid")[0])
        self.assertFalse(add_ca_certificate_to_freeradius("../escape", self.certificate)[0])
        self.assertEqual(target.read_bytes(), b"previous")
        post.assert_not_called()

    @patch(
        "authentication.views.admin_actions_api.add_ca_certificate_to_freeradius",
        return_value=(False, "service unavailable"),
    )
    def test_failed_approval_keeps_pending_without_creating_registered_device(self, publish):
        pending = Pending.objects.create(
            hostname="test",
            mac_address="aa:bb:cc:dd:ee:ff",
            device_unique_id="device1",
            ca_certificate_pem=self.certificate,
            device_unique_id_509X=self.leaf,
            certificate_thumbprint=self.fingerprint,
        )
        response = self.client.post(
            f"/api/approve-device/{pending.pk}/",
            {},
            content_type="application/json",
            HTTP_X_PMYS_INTERNAL="radius-internal-test",
            HTTP_X_PMYS_USER="test-admin",
        )
        self.assertEqual(response.status_code, 503)
        self.assertTrue(Pending.objects.filter(pk=pending.pk).exists())
        self.assertFalse(User.objects.filter(mac_address=pending.mac_address).exists())

    @patch("authentication.views.admin_actions_api.add_ca_certificate_to_freeradius")
    def test_approval_rejects_unverified_identity_certificate(self, publish):
        pending = Pending.objects.create(
            hostname="invalid",
            mac_address="aa:bb:cc:dd:ee:01",
            device_unique_id="device1",
            ca_certificate_pem=self.certificate,
            device_unique_id_509X=self.leaf,
            certificate_thumbprint="0" * 64,
        )
        response = self.client.post(
            f"/api/approve-device/{pending.pk}/",
            {},
            content_type="application/json",
            HTTP_X_PMYS_INTERNAL="radius-internal-test",
            HTTP_X_PMYS_USER="test-admin",
        )
        self.assertEqual(response.status_code, 400)
        self.assertTrue(Pending.objects.filter(pk=pending.pk).exists())
        publish.assert_not_called()

    def registered_device(self):
        return User.objects.create(
            hostname="test",
            ip_address="192.0.2.2",
            mac_address="aa:bb:cc:dd:ee:ff",
            device_unique_id="device1",
            device_unique_id_509X="previous-leaf",
            certificate_serial_number="1",
            certificate_thumbprint="0" * 64,
            ca_certificate_pem="previous-ca",
            integrity_hash="a" * 64,
            role=2,
        )

    def registration_payload(self, integrity_hash=None):
        return {
            "hostname": "test",
            "ip_address": "192.0.2.2",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "device_unique_id": "device1",
            "client_certificate_pem": self.leaf,
            "device_unique_id_509X": self.leaf,
            "ca_certificate_chain_pem": self.certificate,
            "integrity_hash": integrity_hash,
        }

    def approve_rotation(self):
        return self.client.post(
            f"/api/approve-device/{Pending.objects.get().pk}/",
            {},
            content_type="application/json",
            HTTP_X_PMYS_INTERNAL="radius-internal-test",
            HTTP_X_PMYS_USER="test-admin",
        )

    def test_changed_certificate_awaits_review_and_repeated_heartbeat_is_deduplicated(self):
        user = self.registered_device()
        response = process_registration(self.registration_payload())
        self.assertEqual(response.status_code, 202)
        self.assertFalse(response.data["izin"])
        pending = Pending.objects.get()
        self.assertTrue(pending.is_device_known_in_db)
        self.assertEqual(pending.certificate_thumbprint, self.fingerprint)
        self.assertEqual(pending.certificate_serial_number, self.serial)
        self.assertEqual(pending.device_unique_id_509X, self.leaf)
        self.assertEqual(pending.ca_certificate_pem, self.certificate)
        Threat.objects.update(detected_at=datetime.now(timezone.utc) - timedelta(minutes=5))
        process_registration(self.registration_payload())
        self.assertEqual(Pending.objects.count(), 1)
        self.assertEqual(Pending.objects.get().pk, pending.pk)
        self.assertEqual(Threat.objects.count(), 1)
        user.refresh_from_db()
        self.assertEqual(user.status, "quarantined")
        self.assertEqual(user.certificate_thumbprint, "0" * 64)
        self.assertEqual(user.certificate_serial_number, "1")
        self.assertEqual(user.device_unique_id_509X, "previous-leaf")
        self.assertEqual(user.ca_certificate_pem, "previous-ca")

    @patch("psycopg2.connect")
    @patch(
        "authentication.views.admin_actions_api.add_ca_certificate_to_freeradius",
        return_value=(True, "ready"),
    )
    def test_rotation_approval_updates_pin_and_exact_baseline_without_recurring_quarantine(
        self, publish, connect
    ):
        user = self.registered_device()
        baseline = ButunlukTablo.objects.create(user=user, integrity_hash="a" * 64)
        payload = self.registration_payload("b" * 64)
        process_registration(payload)
        process_registration(payload)
        user.refresh_from_db()
        self.assertEqual(user.old_role, 2)
        self.assertEqual(user.role, 5)
        baseline.refresh_from_db()
        self.assertEqual(baseline.integrity_hash, "a" * 64)
        response = self.approve_rotation()
        self.assertEqual(response.status_code, 200, response.data)
        self.assertFalse(Pending.objects.exists())
        user.refresh_from_db()
        baseline.refresh_from_db()
        self.assertEqual(user.certificate_thumbprint, self.fingerprint)
        self.assertEqual(user.certificate_serial_number, self.serial)
        self.assertEqual(user.ca_certificate_pem, self.certificate)
        self.assertEqual(user.integrity_hash, "b" * 64)
        self.assertEqual(baseline.integrity_hash, "b" * 64)
        self.assertEqual(baseline.integrity_status, "ok")
        self.assertFalse(Threat.objects.filter(is_resolved=False).exists())
        self.assertEqual(user.status, "active")
        self.assertEqual(user.role, 2)
        self.assertIsNone(user.old_role)
        response = process_registration(payload)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data["izin"])
        self.assertFalse(Pending.objects.exists())

    @patch(
        "authentication.views.admin_actions_api.add_ca_certificate_to_freeradius",
        return_value=(True, "ready"),
    )
    def test_rotation_approval_preserves_unrelated_threats_and_quarantine(self, publish):
        user = self.registered_device()
        malware = Threat.objects.create(
            user=user,
            mac_address=user.mac_address,
            threat_type="malware",
            threat_reason="Independent malware finding",
        )
        integrity = Threat.objects.create(
            user=user,
            mac_address=user.mac_address,
            threat_type="integrity",
            threat_reason="Independent integrity finding",
        )
        process_registration(self.registration_payload("b" * 64))
        response = self.approve_rotation()
        self.assertEqual(response.status_code, 200, response.data)
        user.refresh_from_db()
        self.assertEqual(user.certificate_thumbprint, self.fingerprint)
        self.assertEqual(user.status, "quarantined")
        self.assertEqual(Threat.objects.filter(is_resolved=False).count(), 2)
        malware.refresh_from_db()
        integrity.refresh_from_db()
        self.assertFalse(malware.is_resolved)
        self.assertFalse(integrity.is_resolved)
        self.assertEqual(ButunlukTablo.objects.get(user=user).integrity_status, "compromised")

    @patch(
        "authentication.views.admin_actions_api.add_ca_certificate_to_freeradius",
        return_value=(True, "ready"),
    )
    def test_rotation_approval_preserves_certificate_revocation(self, publish):
        user = self.registered_device()
        user.status = "revoked_cert"
        user.certificate_revocation_status = "revoked"
        user.save()
        process_registration(self.registration_payload())
        response = self.approve_rotation()
        self.assertEqual(response.status_code, 200, response.data)
        user.refresh_from_db()
        self.assertEqual(user.certificate_thumbprint, self.fingerprint)
        self.assertEqual(user.status, "revoked_cert")
        self.assertEqual(user.certificate_revocation_status, "revoked")
        self.assertFalse(process_registration(self.registration_payload()).data["izin"])

    @patch(
        "authentication.views.admin_actions_api.add_ca_certificate_to_freeradius",
        return_value=(False, "unavailable"),
    )
    def test_failed_rotation_approval_keeps_previous_pin_and_pending(self, publish):
        user = self.registered_device()
        process_registration(self.registration_payload())
        response = self.approve_rotation()
        self.assertEqual(response.status_code, 503)
        self.assertTrue(Pending.objects.exists())
        user.refresh_from_db()
        self.assertEqual(user.certificate_thumbprint, "0" * 64)
        self.assertEqual(user.ca_certificate_pem, "previous-ca")
        self.assertEqual(user.status, "quarantined")

    @patch(
        "authentication.views.admin_actions_api.add_ca_certificate_to_freeradius",
        return_value=(True, "ready"),
    )
    def test_approval_of_unchanged_certificate_does_not_reset_revocation(self, publish):
        user = self.registered_device()
        user.certificate_serial_number = self.serial
        user.certificate_thumbprint = self.fingerprint
        user.status = "revoked_cert"
        user.certificate_revocation_status = "revoked"
        user.save()
        Pending.objects.create(
            hostname=user.hostname,
            ip_address=user.ip_address,
            mac_address=user.mac_address,
            device_unique_id=user.device_unique_id,
            device_unique_id_509X=self.leaf,
            ca_certificate_pem=self.certificate,
            certificate_serial_number=self.serial,
            certificate_thumbprint=self.fingerprint,
            is_device_known_in_db=True,
        )
        response = self.approve_rotation()
        self.assertEqual(response.status_code, 200, response.data)
        user.refresh_from_db()
        self.assertEqual(user.certificate_revocation_status, "revoked")
        self.assertEqual(user.status, "revoked_cert")
