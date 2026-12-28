import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gateway_monitor.shaping import (
    DeviceRate,
    ShapingController,
    ShapingError,
    ShapingPlan,
)


class ShapingTests(unittest.TestCase):
    def test_preserve_root_requires_structured_class_readback_before_mutating(self):
        plan = ShapingPlan(
            "lan0",
            "dcnifb0",
            100,
            (DeviceRate("02:00:00:00:00:11", 3, 4),),
            download_ifb="dcnifb1",
        )
        controller = ShapingController(plan)
        classes = ("-j", "-s", "-d", "class", "show", "dev", "lan0")
        with (
            patch.object(controller, "_links", return_value={"lan0": {"ifindex": 8}}),
            patch.object(controller, "_qdiscs", return_value=[{"kind": "fq_codel"}]),
            patch.object(controller, "_tc", return_value="") as tc,
            patch.object(controller, "_ip") as ip,
        ):
            with self.assertRaisesRegex(ShapingError, "structured tc class"):
                controller.apply()
        tc.assert_called_once_with(*classes)
        ip.assert_not_called()

    def test_refuses_existing_root_queue_before_mutating(self):
        plan = ShapingPlan(
            "lan0", "dcnifb0", 100, (DeviceRate("02:00:00:00:00:11", 3, 4),)
        )
        controller = ShapingController(plan)
        with (
            patch.object(controller, "_links", return_value={"lan0": {"ifindex": 8}}),
            patch.object(controller, "_qdiscs", return_value=[{"kind": "fq_codel"}]),
            patch.object(controller, "_ip") as ip,
            patch.object(controller, "_tc") as tc,
        ):
            with self.assertRaisesRegex(ShapingError, "already has traffic control"):
                controller.apply()
        ip.assert_not_called()
        tc.assert_not_called()

    def test_plan_validates_duplicate_macs_and_reserves_unshaped_capacity(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "shaping.toml"
            head = 'lan = "lan0"\nifb = "dcnifb0"\nceiling_mbps = 10\n'
            rate = (
                '[[device]]\nmac = "02:00:00:00:00:11"\n'
                "upload_mbps = 3\ndownload_mbps = 6\n"
            )
            file.write_text(head + rate)
            self.assertEqual(ShapingPlan.load(file).devices[0].download_mbps, 6)
            file.write_text(head + rate + rate)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                ShapingPlan.load(file)
            file.write_text(head + rate + rate.replace(":11", ":12"))
            with self.assertRaisesRegex(ValueError, "unshaped"):
                ShapingPlan.load(file)
