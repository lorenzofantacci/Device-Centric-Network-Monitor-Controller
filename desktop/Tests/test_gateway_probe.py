"""Fixtures for desktop gateway diagnostics. No sockets or privileged commands."""

import runpy
import unittest
from pathlib import Path

PROBE = runpy.run_path(
    str(
        Path(__file__).resolve().parents[1] / "Sources/DCNMC/Resources/gateway-probe.py"
    )
)
LEASES = [
    {
        "address": "10.23.0.122",
        "mac": "00:11:22:33:44:01",
        "name": "COVR-2200",
        "expires": 50,
    },
    {
        "address": "10.23.0.173",
        "mac": "00:11:22:33:44:01",
        "name": "COVR-2200",
        "expires": 250,
    },
    {
        "address": "10.23.0.182",
        "mac": "00:11:22:33:44:99",
        "name": "COVR-2200",
        "expires": 250,
    },
]
MAC = LEASES[0]["mac"]


class GatewayProbeTests(unittest.TestCase):
    def test_move_follows_mac_not_matching_hostname_or_old_ip(self):
        ap = PROBE["select_access_point"](
            "10.23.0.122", MAC, LEASES, [], "10.23.0.0/24", "10.23.0.1", 100
        )
        self.assertEqual(
            (ap["ip"], ap["expectedMAC"], ap["source"]),
            ("10.23.0.173", MAC, "DHCP lease"),
        )

    def test_neighbour_can_reveal_a_new_static_address_but_wrong_mac_blocks_old_address(
        self,
    ):
        neighbours = [
            {"dst": "10.23.0.181", "lladdr": MAC, "state": ["REACHABLE"]},
            {"dst": "10.23.0.122", "lladdr": LEASES[2]["mac"], "state": ["REACHABLE"]},
        ]
        ap = PROBE["select_access_point"](
            "10.23.0.122", MAC, LEASES[:1], neighbours, "10.23.0.0/24", "10.23.0.1", 100
        )
        self.assertEqual(ap["ip"], "10.23.0.181")
        stale_assignment = [LEASES[0] | {"expires": 200}]
        ap = PROBE["select_access_point"](
            "10.23.0.122",
            MAC,
            stale_assignment,
            neighbours[:1],
            "10.23.0.0/24",
            "10.23.0.1",
            100,
        )
        self.assertEqual(ap["ip"], "10.23.0.181")
        old = PROBE["select_access_point"](
            "10.23.0.122",
            MAC,
            LEASES[:1],
            neighbours[1:],
            "10.23.0.0/24",
            "10.23.0.1",
            100,
        )
        self.assertTrue(old["identityConflict"])

    def test_expired_lease_and_current_ipv4_activity_remain_separate(self):
        self.assertEqual(
            PROBE["parse_leases"]("200 00:11:22:33:44:01 10.23.0.122 COVR-2200 *")[0][
                "address"
            ],
            "10.23.0.122",
        )
        lease = LEASES[1] | {"address": "10.23.0.160"}
        device = {
            "id": 9,
            "ip": "10.23.0.160",
            "mac": MAC,
            "upload": 55,
            "download": 90,
        }
        matched = PROBE["client_evidence"]("10.23.0.160", [lease], [device], 100)
        self.assertTrue(matched["bidirectional"])
        self.assertFalse(
            PROBE["client_evidence"](
                "10.23.0.160", [lease], [device | {"download": 0}], 100
            )["bidirectional"]
        )
        self.assertIsNone(
            PROBE["client_evidence"]("10.23.0.160", [lease], [device], 251)["deviceID"]
        )
        self.assertIsNone(
            PROBE["client_evidence"](
                "10.23.0.160", [lease], [device | {"mac": "00:11:22:33:44:99"}], 100
            )["deviceID"]
        )


if __name__ == "__main__":
    unittest.main()
