import tempfile
import unittest
from dataclasses import replace
from ipaddress import IPv6Address, IPv6Network
from pathlib import Path

from scapy.layers.inet import TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NS,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
)
from scapy.layers.l2 import Ether

from gateway_monitor.config import ConfigurationError, _ipv6_scope
from gateway_monitor.identity import IdentityStore
from gateway_monitor.packet import normalize_packet
from gateway_monitor.policy import NftablesController, PolicyValidationError
from gateway_monitor.tracker import TrafficTracker
from tests.test_tracker import monitor_config, packet

MAC = "02:00:00:00:00:11"
GATEWAY = "02:00:00:00:00:01"
CLIENT = "fd12:1::11"
PEER = "fd12:2::1"


def frame(network, transport, *, inbound=False):
    src, dst = (GATEWAY, MAC) if inbound else (MAC, GATEWAY)
    packet = Ether(bytes(Ether(src=src, dst=dst) / network / transport))
    packet.time = 100
    return packet


class IPv6Tests(unittest.TestCase):
    def test_neighbor_source_must_match_the_ethernet_mac(self):
        config = replace(
            monitor_config(),
            ipv6_network=IPv6Network("fd12:1::/64"),
            ipv6_gateway_ips=frozenset({IPv6Address("fd12:1::1")}),
        )
        tracker = TrafficTracker(config)
        self.addCleanup(tracker.close)
        for source, advertised_mac in (
            ("fd12:1::12", "02:00:00:00:00:22"),
            ("::", MAC),
            (CLIENT, MAC),
        ):
            observation = normalize_packet(
                frame(
                    IPv6(src=source, dst="ff02::1:ff00:1", hlim=255),
                    ICMPv6ND_NS(tgt="fd12:1::1")
                    / ICMPv6NDOptSrcLLAddr(lladdr=advertised_mac),
                ),
                include_ipv6=True,
            )
            self.assertIsNone(tracker.process(observation))
        (device,) = tracker.live_summary(100)["devices"]
        self.assertEqual(device["ipv6_addresses"], (CLIENT,))
        self.assertEqual(device["ipv6_upload_packets"], 0)

    def test_opt_in_extensions_fragments_and_ip_length(self):
        packet = frame(IPv6(src=CLIENT, dst=PEER) / IPv6ExtHdrDestOpt(), UDP())
        self.assertIsNone(normalize_packet(packet))
        observation = normalize_packet(packet, include_ipv6=True)
        self.assertEqual((observation.ip_version, observation.protocol), (6, "UDP"))
        self.assertEqual(observation.ip_bytes, len(bytes(packet[IPv6])))
        fragment = frame(IPv6(src=CLIENT, dst=PEER) / IPv6ExtHdrFragment(m=1), TCP())
        self.assertEqual(
            normalize_packet(fragment, include_ipv6=True).protocol, "OTHER"
        )

    def test_dual_stack_uses_one_device_and_retains_bounded_address_evidence(self):
        config = replace(
            monitor_config(),
            ipv6_network=IPv6Network("fd12:1::/64"),
            ipv6_gateway_ips=frozenset({IPv6Address("fd12:1::1")}),
        )
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.db"
            store = IdentityStore(
                db,
                internal_network=config.internal_network,
                gateway_ips=config.gateway_ips,
            )
            tracker = TrafficTracker(config, store, coalesce_identity_updates=True)
            tracker.process(
                replace(packet(99, "10.0.10.11", "198.51.100.1"), src_mac=MAC)
            )
            for inbound in (False, True):
                src, dst = (PEER, CLIENT) if inbound else (CLIENT, PEER)
                sport, dport = (8080, 44400) if inbound else (44400, 8080)
                tracker.process(
                    normalize_packet(
                        frame(
                            IPv6(src=src, dst=dst),
                            TCP(sport=sport, dport=dport),
                            inbound=inbound,
                        ),
                        include_ipv6=True,
                    )
                )
            self.assertIsNone(
                tracker.process(
                    normalize_packet(
                        frame(IPv6(src=CLIENT, dst="ff02::1"), UDP()),
                        include_ipv6=True,
                    )
                )
            )
            self.assertIsNone(
                tracker.process(
                    replace(
                        normalize_packet(
                            frame(IPv6(src=CLIENT, dst=PEER), UDP()), include_ipv6=True
                        ),
                        src_mac=None,
                    )
                )
            )
            (device,) = tracker.live_summary(100)["devices"]
            self.assertEqual(device["ip"], "10.0.10.11")
            self.assertEqual(device["ipv6_addresses"], (CLIENT,))
            self.assertEqual(device["ipv6_upload_bytes"], 60)
            self.assertEqual(device["ipv6_download_bytes"], 60)
            device_view = tracker.device_snapshot(device["id"], now=100)
            (ipv6_flow,) = [
                f for f in device_view.active_flows if f.device_ip == CLIENT
            ]
            self.assertEqual(
                (ipv6_flow.upload_packets, ipv6_flow.download_packets), (1, 1)
            )
            self.assertEqual(
                ipv6_flow.classification.finalization_reason, "ipv6_unsupported"
            )
            for suffix in range(32, 52):
                store.observe_ipv6_packet(MAC, f"fd12:1::{suffix:x}", suffix + 100)
            tracker.close()
            store.close()
            reopened = IdentityStore(
                db,
                internal_network=config.internal_network,
                gateway_ips=config.gateway_ips,
                # The fixture uses synthetic event timestamps while this
                # assertion reads with the wall clock, so the (default)
                # packet-current inactivity horizon must be disabled for the
                # same reason the synthetic DHCP lease times are.
                packet_current_address_seconds=0,
            )
            try:
                self.assertEqual(reopened.current_ips(device["id"]), ("10.0.10.11",))
                self.assertEqual(len(reopened.device(device["id"]).ipv6_addresses), 16)
            finally:
                reopened.close()

    def test_ipv6_config_requires_matching_routed_gateway_and_nft_validates_mac(self):
        with self.assertRaises(ConfigurationError):
            _ipv6_scope({"ipv6_network": "fe80::/64", "ipv6_gateway_ips": ["fe80::1"]})
        with self.assertRaises(ConfigurationError):
            _ipv6_scope({"ipv6_network": "fd12:1::/64", "ipv6_gateway_ips": [123]})
        controller = NftablesController(binary="nft", lan_interface="lan0")
        base = dict(
            owned_table_handle=None, blocked_devices=[], blocked_destinations=[]
        )
        self.assertNotIn("blocked_ipv6_macs", controller.render_ruleset(**base))
        self.assertIn(
            'meta nfproto ipv6 iifname "lan0" ether saddr @blocked_ipv6_macs',
            controller.render_ruleset(**base, ipv6_macs=[MAC]),
        )
        with self.assertRaises(PolicyValidationError):
            controller.render_ruleset(**base, ipv6_macs=["ff:ff:ff:ff:ff:ff"])
