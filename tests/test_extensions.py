import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from extensions import directives, expand_config, group_resolver, resolve


class ExtensionTests(unittest.TestCase):
    def test_ccd_options_become_directives(self):
        config = {
            "options": {
                "push": ["dhcp-option DNS 10.0.0.1"],
                "disable": True,
            }
        }
        expected = ['push "dhcp-option DNS 10.0.0.1"', "disable"]
        self.assertEqual(directives(config), expected)

    def test_included_config_content_changes_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "client.conf"
            path.write_text("disable\n")
            before = expand_config([f"config {path}"])
            path.write_text("iroute 10.0.0.0 255.0.0.0\n")
            after = expand_config([f"config {path}"])
            self.assertNotEqual(before, after)

    def test_group_resolver_is_inherited(self):
        rule = {"clients": ["@office"]}
        groups = {
            "office": {
                "clients": ["client-office-01"],
                "resolver": "1.1.1.1",
            }
        }
        self.assertEqual(
            group_resolver(rule, groups, "client-office-01"),
            "1.1.1.1",
        )

    def test_system_dns_returns_ipv4_addresses(self):
        resolve.cache_clear()
        response = [(0, 0, 0, "", ("192.0.2.1", 0))]
        with patch("socket.getaddrinfo", return_value=response):
            self.assertEqual(resolve("example.com"), ["192.0.2.1"])
        resolve.cache_clear()


if __name__ == "__main__":
    unittest.main()
