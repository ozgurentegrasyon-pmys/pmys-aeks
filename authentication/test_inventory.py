import json
from unittest.mock import patch

from django.core.management import call_command
from django.test import RequestFactory, SimpleTestCase, TestCase

from authentication.inventory import inventory_network, selected_networks
from authentication.models.network_scan_device import NetworkScanDevice, TargetNetwork
from authentication.views.ag_tarama_sis import ag_tarama_sistem_view_2, manage_target_networks


class InventoryScopeTests(SimpleTestCase):
    def test_rejects_public_reserved_overbroad_and_unstructured_input(self):
        for value in (
            "0.0.0.0/0",
            "127.0.0.0/24",
            "169.254.2.0/24",
            "::1/128",
            "198.51.100.0/24",
            "10.5.0.0/16",
            "10.0.0.2/24",
            "--help",
            None,
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inventory_network(value)

    def test_selection_must_be_active_and_within_one_request_budget(self):
        active = {"192.168.1.0/24", "10.11.0.1/32"}
        self.assertEqual(str(selected_networks(["10.11.0.1/32"], active)[0]), "10.11.0.1/32")
        for selection in ([], list(active), ["10.11.1.1/32"]):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                selected_networks(selection, active)

    def test_write_controls_require_trusted_administrator_header(self):
        for view in (manage_target_networks, ag_tarama_sistem_view_2):
            for flag in (None, "0"):
                with (
                    self.subTest(view=view.__name__, flag=flag),
                    patch("subprocess.Popen") as popen,
                ):
                    args = {} if flag is None else {"HTTP_X_PMYS_ADMINISTRATOR": flag}
                    req = RequestFactory().post(
                        "/", data={}, content_type="application/json", **args
                    )
                    self.assertEqual(view(req).status_code, 403)
                    popen.assert_not_called()


class InventoryDataTests(TestCase):
    def test_private_selection_updates_only_the_selected_addresses(self):
        TargetNetwork.objects.create(network_cidr="10.3.2.0/30")
        NetworkScanDevice.objects.create(ip_address="10.3.2.2", status="Aktif")
        NetworkScanDevice.objects.create(ip_address="10.9.8.7", status="Aktif")
        module = "authentication.management.commands.run_network_scan_command"
        with patch(module + ".reachable", side_effect=lambda ip: ip == "10.3.2.1") as probe:
            with patch(module + ".arp_addresses", return_value={"10.3.2.1": "02:00:00:00:00:01"}):
                call_command("run_network_scan_command", "--networks", "10.3.2.0/30")
        self.assertEqual({p.args[0] for p in probe.call_args_list}, {"10.3.2.1", "10.3.2.2"})
        self.assertEqual(NetworkScanDevice.objects.get(ip_address="10.3.2.2").status, "Pasif")
        self.assertEqual(NetworkScanDevice.objects.get(ip_address="10.9.8.7").status, "Aktif")
        online = NetworkScanDevice.objects.get(ip_address="10.3.2.1")
        self.assertEqual((online.status, online.mac_address), ("Aktif", "02:00:00:00:00:01"))

    def test_legacy_invalid_network_is_visible_but_cannot_be_selected(self):
        TargetNetwork.objects.create(network_cidr="legacy-value")
        response = manage_target_networks(RequestFactory().get("/"))
        row = json.loads(response.content)["networks"][0]
        self.assertFalse(row["is_active"])
        self.assertNotIn("legacy-value", row["network_cidr"])
