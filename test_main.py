import io
import ipaddress
import json
import unittest
from unittest.mock import patch

import main


class InventoryTests(unittest.TestCase):
    def test_parse_linux_and_windows_neighbors(self):
        output = """192.168.1.2 dev eth0 lladdr AA:BB:CC:DD:EE:FF REACHABLE
  192.168.1.3           11-22-33-44-55-66     dynamic
? (192.168.1.4) at aa:00:bb:11:cc:22 on en0
"""
        self.assertEqual(main.parse_neighbors(output), {
            "192.168.1.2": "aa:bb:cc:dd:ee:ff",
            "192.168.1.3": "11:22:33:44:55:66",
            "192.168.1.4": "aa:00:bb:11:cc:22",
        })

    @patch("main.local_ipv4", return_value="192.168.1.1")
    @patch("main.read_neighbors", return_value={"192.168.1.2": "aa:bb:cc:dd:ee:ff"})
    @patch("main.populate_neighbor_cache", return_value={"192.168.1.3"})
    def test_scan_combines_active_cache_and_local(self, *_):
        hosts = main.scan(ipaddress.ip_network("192.168.1.0/29"), resolve=False)
        self.assertEqual([host.ip for host in hosts], ["192.168.1.1", "192.168.1.2", "192.168.1.3"])
        self.assertEqual(hosts[1].mac, "aa:bb:cc:dd:ee:ff")

    def test_json_output(self):
        stream = io.StringIO()
        main.write_inventory([main.Host("10.0.0.1", "aa:bb:cc:dd:ee:ff", "router")], "json", stream)
        self.assertEqual(json.loads(stream.getvalue())[0]["hostname"], "router")

    def test_rejects_large_network(self):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            result = main.main(["10.0.0.0/8", "--passive"])
        self.assertEqual(result, 2)
        self.assertIn("--allow-large", stderr.getvalue())

    def test_named_network_option_is_normalized(self):
        args = main.build_parser().parse_args(["--network", "10.20.30.42/24"])
        self.assertEqual(str(main.configured_network(args)), "10.20.30.0/24")

    @patch.dict("os.environ", {"NETWORK_INVENTORY_CIDR": "172.16.8.0/28"})
    def test_network_can_be_configured_by_environment(self):
        args = main.build_parser().parse_args([])
        self.assertEqual(str(main.configured_network(args)), "172.16.8.0/28")

    def test_rejects_two_network_arguments(self):
        args = main.build_parser().parse_args(["192.168.1.0/24", "--network", "10.0.0.0/24"])
        with self.assertRaisesRegex(ValueError, "either with --network or positionally"):
            main.configured_network(args)


if __name__ == "__main__":
    unittest.main()
