import re
import tomllib
import unittest
from hashlib import sha256
from pathlib import Path

from gateway_monitor import __version__
from gateway_monitor.config import load_config

ROOT = Path(__file__).resolve().parents[1]


class ArtifactTests(unittest.TestCase):
    def test_release_version_and_license_metadata_are_consistent(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
            "project"
        ]
        self.assertEqual(project["version"], "1.2.0.dev0")
        self.assertEqual(__version__, project["version"])
        self.assertEqual(project["license"], "MIT")
        self.assertEqual(
            project["license-files"],
            ["LICENSE", "THIRD_PARTY_NOTICES.md", "third_party/*.txt"],
        )
        self.assertTrue((ROOT / "LICENSE").is_file())

    def test_reference_fixture_hash_is_stable(self) -> None:
        fixture = ROOT / "tests" / "fixtures" / "reference.pcap"
        self.assertEqual(
            sha256(fixture.read_bytes()).hexdigest(),
            "3c9d87fb242880f3db8b204f8240728aeed24def77827473c3de29ae96d41678",
        )

    def test_deployment_config_is_valid_and_loopback_only(self) -> None:
        config = load_config(ROOT / "deploy" / "config.toml")
        self.assertEqual(config.web.host, "127.0.0.1")
        self.assertTrue(config.nftables.enabled)

    def test_deployment_never_flushes_global_ruleset(self) -> None:
        gateway = (ROOT / "deploy" / "gateway.nft").read_text(encoding="utf-8")
        self.assertNotRegex(gateway, r"(?m)^\s*flush\s+ruleset")
        self.assertIn("dcnmc_gateway_filter", gateway)
        self.assertIn("dcnmc_gateway_nat", gateway)

    def test_service_declares_required_capabilities_and_hardening(self) -> None:
        service = (ROOT / "deploy" / "dcnmc.service").read_text(encoding="utf-8")
        self.assertIn("CAP_NET_RAW CAP_NET_ADMIN", service)
        self.assertIn("NoNewPrivileges=yes", service)
        self.assertIn("DynamicUser=yes", service)
        self.assertIn("ProtectSystem=strict", service)

    def test_validation_accounts_for_tshark_apparmor_ownership(self) -> None:
        validation = (ROOT / "docs" / "validation.md").read_text(encoding="utf-8")
        self.assertIn("CAPTURE_USER=$(id -un)", validation)
        self.assertIn("CAPTURE_GROUP=$(id -gn)", validation)
        self.assertIn('sudo chown -- "$CAPTURE_USER:$CAPTURE_GROUP"', validation)

    def test_local_markdown_links_exist(self) -> None:
        markdown_files = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
        pattern = re.compile(r"\[[^]]+\]\(([^)]+)\)")
        missing: list[str] = []
        for document in markdown_files:
            for target in pattern.findall(document.read_text(encoding="utf-8")):
                if target.startswith(("http://", "https://", "#")):
                    continue
                relative = target.split("#", 1)[0]
                if relative and not (document.parent / relative).resolve().exists():
                    missing.append(f"{document.relative_to(ROOT)} -> {target}")
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
