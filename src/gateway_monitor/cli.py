"""Command-line entry points for live service, replay, and safe local inspection."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from werkzeug.serving import make_server

from .capture import LivePacketSource, PcapFileSource
from .classification import DisabledClassifier, NdpiClassifier
from .config import AppConfig, ConfigurationError, load_config
from .history import HistoryStore
from .identity import IdentityStore
from .policy import NftablesController, PolicyError, PolicyManager, PolicyStore
from .service import MonitorService
from .tracker import TrafficTracker
from .web import create_app

LOG = logging.getLogger("dcnmc")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dcnmc", description="Device-centric Linux gateway monitor/controller"
    )
    parser.add_argument(
        "--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO"
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    check = subcommands.add_parser(
        "check-config", help="validate TOML without side effects"
    )
    check.add_argument("--config", required=True, type=Path)

    replay = subcommands.add_parser(
        "replay", help="process a PCAP deterministically and print a JSON snapshot"
    )
    replay.add_argument("--config", required=True, type=Path)
    replay.add_argument("--pcap", required=True, type=Path)
    replay.add_argument("--pretty", action="store_true")

    serve_replay = subcommands.add_parser(
        "serve-replay", help="load a PCAP and inspect it in a monitoring-only local UI"
    )
    serve_replay.add_argument("--config", required=True, type=Path)
    serve_replay.add_argument("--pcap", required=True, type=Path)

    run = subcommands.add_parser(
        "run", help="capture the configured LAN and run the loopback web service"
    )
    run.add_argument("--config", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, arguments.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        config = load_config(arguments.config)
        if arguments.command == "check-config":
            print(
                f"valid: LAN {config.monitor.lan_interface}, "
                f"network {config.monitor.internal_network}, "
                f"web {config.web.host}:{config.web.port}, "
                f"nftables enforcement "
                f"{'enabled' if config.nftables.enabled else 'disabled'}, "
                f"dnsmasq leases {'enabled' if config.dhcp.enabled else 'disabled'}"
            )
            return 0
        if arguments.command == "replay":
            return _replay(config, arguments.pcap, pretty=arguments.pretty)
        if arguments.command == "serve-replay":
            return _serve_replay(config, arguments.pcap)
        if arguments.command == "run":
            return _run_live(config)
    except (ConfigurationError, PolicyError, OSError, RuntimeError, ValueError) as exc:
        LOG.error("%s", exc)
        return 1
    raise AssertionError(f"unhandled command {arguments.command}")


def _load_replay(
    config: AppConfig, pcap: Path
) -> tuple[TrafficTracker, MonitorService]:
    tracker = TrafficTracker(config.monitor, classifier=_classifier(config))
    service = MonitorService(
        PcapFileSource(pcap),
        tracker,
        run_expiry=False,
        event_time_expiry=True,
    )
    service.start()
    if not service.wait(timeout=60):
        service.stop()
        tracker.close()
        raise RuntimeError("PCAP replay did not complete within 60 seconds")
    status = service.status()
    if status.fatal_error:
        tracker.close()
        raise OSError(status.fatal_error)
    return tracker, service


def _replay(config: AppConfig, pcap: Path, *, pretty: bool) -> int:
    tracker, service = _load_replay(config, pcap)
    snapshot_time = _tracker_now(tracker)
    output = {
        "validation_kind": "fixture/PCAP replay",
        "pcap": str(pcap),
        "capture": service.status().as_dict(),
        "packets_ignored": tracker.packets_ignored,
        **tracker.diagnostics(),
        "network": tracker.network_snapshot(now=snapshot_time).as_dict(),
    }
    print(json.dumps(output, indent=2 if pretty else None, sort_keys=True))
    tracker.close()
    return 0 if output["classification"]["healthy"] else 1


def _serve_replay(config: AppConfig, pcap: Path) -> int:
    tracker, service = _load_replay(config, pcap)
    store = PolicyStore(":memory:")
    policies = PolicyManager(
        store=store,
        internal_network=config.monitor.internal_network,
        gateway_ips=config.monitor.gateway_ips,
        controller=None,
    )
    app = create_app(
        tracker,
        policies,
        status_provider=lambda: service.status().as_dict(),
        now_provider=lambda: _tracker_now(tracker),
    )
    try:
        return _serve(app, config)
    finally:
        tracker.close()
        store.close()


def _run_live(config: AppConfig) -> int:
    identities = IdentityStore(
        config.storage.database_path,
        internal_network=config.monitor.internal_network,
        gateway_ips=config.monitor.gateway_ips,
    )
    store = PolicyStore(config.storage.database_path)
    controller = (
        NftablesController(
            binary=config.nftables.binary,
            lan_interface=config.monitor.lan_interface,
        )
        if config.nftables.enabled
        else None
    )
    policies = PolicyManager(
        store=store,
        internal_network=config.monitor.internal_network,
        gateway_ips=config.monitor.gateway_ips,
        controller=controller,
        identity_store=identities,
    )
    service: MonitorService | None = None
    tracker: TrafficTracker | None = None
    history: HistoryStore | None = None
    try:
        policies.reconcile()

        def identity_changed() -> None:
            try:
                policies.reconcile_identity_change()
            except PolicyError as exc:
                LOG.error("logical-device policy reconciliation failed: %s", exc)

        history = (
            HistoryStore(config.storage.database_path, config.history)
            if config.history.enabled
            else None
        )
        if history:
            history.prune(time.time())
        tracker = TrafficTracker(
            config.monitor,
            identities,
            identity_changed=identity_changed,
            classifier=_classifier(config),
            history=history,
        )
        service = MonitorService(
            LivePacketSource(config.monitor.lan_interface),
            tracker,
            dhcp_lease_file=(config.dhcp.lease_file if config.dhcp.enabled else None),
            dhcp_poll_seconds=config.dhcp.poll_seconds,
        )
        service.start()
        app = create_app(
            tracker, policies, status_provider=lambda: service.status().as_dict()
        )
        return _serve(
            app,
            config,
            fatal_provider=lambda: _live_capture_failure(service),
        )
    finally:
        if service is not None:
            service.stop()
        if tracker is not None:
            tracker.close()
        if history is not None:
            history.close()
        store.close()
        identities.close()


def _tracker_now(tracker: TrafficTracker) -> float:
    timestamp = tracker.last_packet_timestamp
    return time.time() if timestamp is None else timestamp


def _live_capture_failure(service: MonitorService) -> str | None:
    status = service.status()
    if status.fatal_error:
        return status.fatal_error
    if status.capture_completed:
        return "live capture ended unexpectedly"
    return None


def _serve(  # type: ignore[no-untyped-def]
    app,
    config: AppConfig,
    *,
    fatal_provider: Callable[[], str | None] | None = None,
) -> int:
    server = make_server(config.web.host, config.web.port, app, threaded=True)
    server.timeout = 1.0
    LOG.info(
        "web interface listening on http://%s:%d", config.web.host, config.web.port
    )

    def terminate(_signum, _frame):  # type: ignore[no-untyped-def]
        raise KeyboardInterrupt

    previous_term = signal.signal(signal.SIGTERM, terminate)
    try:
        while True:
            if fatal_provider is not None:
                fatal_error = fatal_provider()
                if fatal_error is not None:
                    LOG.error("capture failed: %s", fatal_error)
                    return 1
            server.handle_request()
    except KeyboardInterrupt:
        LOG.info("shutdown requested")
    finally:
        signal.signal(signal.SIGTERM, previous_term)
        server.server_close()
    return 0


def _classifier(config: AppConfig):
    settings = config.classification
    return (
        NdpiClassifier(settings.library_path, settings.max_flows, settings.max_packets)
        if settings.enabled
        else DisabledClassifier()
    )


if __name__ == "__main__":
    sys.exit(main())
