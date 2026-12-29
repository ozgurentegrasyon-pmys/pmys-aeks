import os
from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.utils.timezone import now

from authentication.models.admin_info import AdminUserInfo


class SettingsContractTests(TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(os.environ, {"PMYS_INTERNAL_TOKEN": "qa", "PMYS_MODULE_ID": "aeks"})
        )
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": "qa",
            "HTTP_X_PMYS_USER": "operator",
            "HTTP_X_PMYS_ADMINISTRATOR": "1",
        }
        self.name = "/api/admin/profile/update-username/"
        self.network = "/api/admin/settings/network/"
        self.certificate = "/api/radius/server-ca/"

    def test_editing_requires_confirmed_admin_permission(self):
        for role in (None, "0", "unknown"):
            headers = dict(self.headers)
            if role is None:
                headers.pop("HTTP_X_PMYS_ADMINISTRATOR")
            else:
                headers["HTTP_X_PMYS_ADMINISTRATOR"] = role
            self.assertFalse(self.client.get("/api/admin/profile/", **headers).json()["can_manage"])
            for url, payload in (
                (self.name, {"new_username": "Deneme"}),
                (self.network, {"revision": 0, "coa_port": 3799}),
                ("/api/admin/profile/remove-password/", {}),
            ):
                with self.subTest(role=role, url=url):
                    result = self.client.post(
                        url, payload, content_type="application/json", **headers
                    )
                    self.assertEqual(result.status_code, 403)
        self.assertFalse(AdminUserInfo.objects.exists())

    def test_stale_name_is_not_overwritten(self):
        admin = AdminUserInfo.objects.create(pk=1, username="Sevgi")
        data = {"expected_username": "Bora", "new_username": "Deniz"}
        result = self.client.post(self.name, data, content_type="application/json", **self.headers)
        self.assertEqual(result.status_code, 409)
        admin.refresh_from_db()
        self.assertEqual(admin.username, "Sevgi")
        data["expected_username"] = "Sevgi"
        result = self.client.post(self.name, data, content_type="application/json", **self.headers)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["username"], "Deniz")

    @patch("authentication.views.radius_api.requests.get")
    def test_invalid_radius_response_is_not_downloaded(self, request):
        for value in (
            None,
            "",
            "yanlış",
            "-----BEGIN CERTIFICATE-----\nVEVTVA==\n-----END CERTIFICATE-----\n",
        ):
            request.return_value.json.return_value = {"certificate": value}
            with self.subTest(value=value):
                result = self.client.get(self.certificate, **self.headers)
                self.assertEqual(result.status_code, 503)
                self.assertNotIn("Content-Disposition", result)

    @patch("authentication.views.radius_api.requests.get")
    def test_download_requires_one_current_ca_certificate(self, request):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])

        def pem(ca=True, start=-1, end=1):
            return (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now() + timedelta(days=start))
                .not_valid_after(now() + timedelta(days=end))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .sign(key, hashes.SHA256())
                .public_bytes(serialization.Encoding.PEM)
                .decode()
            )

        valid = pem()
        for value in (
            pem(False),
            pem(start=-2, end=-1),
            pem(start=1, end=2),
            valid + valid,
            valid + "extra",
        ):
            request.return_value.json.return_value = {"certificate": value}
            self.assertEqual(self.client.get(self.certificate, **self.headers).status_code, 503)
        request.return_value.json.return_value = {"certificate": valid}
        result = self.client.get(self.certificate, **self.headers)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.content, valid.encode())
        self.assertIn("no-store", result["Cache-Control"])
