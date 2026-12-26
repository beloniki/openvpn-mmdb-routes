import importlib.util
import ipaddress
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).parents[1] / "direct-routes.py"
SPEC = importlib.util.spec_from_file_location("routes", MODULE_PATH)
routes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(routes)
network = ipaddress.ip_network


class RouteTests(unittest.TestCase):
    def test_mixed_gateways_preserve_specificity(self):
        pairs = {
            (network("10.0.0.0/8"), "net_gateway"),
            (network("10.1.0.0/16"), "vpn_gateway"),
            (network("10.1.2.0/24"), "net_gateway"),
        }
        self.assertEqual(routes.optimize(pairs), pairs)

    def test_conflicting_gateways_are_rejected(self):
        pairs = [
            (network("10.0.0.0/8"), "net_gateway"),
            (network("10.0.0.0/8"), "vpn_gateway"),
        ]
        with self.assertRaises(ValueError):
            routes.optimize(pairs)

    def test_adjacent_networks_are_merged(self):
        pairs = [
            (network("10.0.0.0/25"), "vpn_gateway"),
            (network("10.0.0.128/25"), "vpn_gateway"),
        ]
        expected = {(network("10.0.0.0/24"), "vpn_gateway")}
        self.assertEqual(routes.optimize(pairs), expected)

    def test_hostname_becomes_host_route(self):
        with patch.object(routes, "resolve_ipv4", return_value=["192.0.2.1"]):
            result = list(routes.network_values(["example.com"]))
        self.assertEqual(result, [network("192.0.2.1/32")])

    def test_dry_run_does_not_publish_files(self):
        config = """\
settings:
  redirect_gateway: true
policies:
  - clients: [alice]
    redirect_gateway: false
    default_policy: vpn_gateway
routes:
  - selectors:
      - type: network
        values: [10.0.0.0/8]
  - clients: [alice]
    selectors:
      - type: network
        values: [10.1.0.0/16]
      - type: network
        enabled: false
        values: [bad.invalid]
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules_dir = root / "rules"
            server_dir = root / "server"
            rules_dir.mkdir()
            server_dir.mkdir()
            (rules_dir / "routes.yaml").write_text(config)

            with (
                patch.multiple(
                    routes,
                    RULES_DIR=rules_dir,
                    OPENVPN_DIR=server_dir,
                    OUT_DIR=server_dir / "direct-routes",
                    INDEX_FILE=server_dir / "direct-routes.conf",
                ),
                patch.object(sys, "argv", ["direct-routes", "--dry-run"]),
            ):
                self.assertEqual(routes.main(), 0)

            self.assertEqual(list(server_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
