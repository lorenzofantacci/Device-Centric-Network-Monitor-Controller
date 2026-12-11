"""Command-line entry points for live service, replay, and safe local inspection."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sqlite3
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

from .analytics import AnalyticsStore
from .capture import LinuxPacketSource, PcapFileSource
from .classification import DisabledClassifier, NdpiClassifier
from .config import AppConfig, ConfigurationError, load_config
from .history import HistoryStore
from .identity import IdentityStore
from .operator_policy import OperatorStore, resolve
from .operator_runtime import OperatorRuntime
from .policy import NftablesController, PolicyError, PolicyManager, PolicyStore
from .service import MonitorService
from .shaping import ShapingController, ShapingPlan
from .tracker import TrafficTracker
from .web import create_app, read_password_hash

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
    subcommands.add_parser("hash-password", help="create an operator password hash")
    backup = subcommands.add_parser("backup", help="take a consistent SQLite backup")
    backup.add_argument("--config", required=True, type=Path)
    backup.add_argument("--output", required=True, type=Path)
    shaping = subcommands.add_parser(
        "shaping", help="manage an explicitly owned Linux shaper"
    )
    shaping.add_argument("operation", choices=("apply", "status", "remove"))
    shaping.add_argument("--plan", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, arguments.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        if arguments.command == "shaping":
            controller = ShapingController(ShapingPlan.load(arguments.plan))
            if arguments.operation == "remove":
                controller.remove()
                return 0
            result = (
                controller.apply()
                if arguments.operation == "apply"
                else controller.status()
            )
            print(json.dumps(result, indent=2))
            return 0 if result["verified"] else 1
        if arguments.command == "hash-password":
            password = getpass.getpass("Operator password: ")
            if len(password) < 12 or len(password) > 256:
                raise ValueError("Use a password between 12 and 256 characters")
            if password != getpass.getpass("Repeat password: "):
                raise ValueError("Passwords did not match")
            print(generate_password_hash(password, method="scrypt:32768:8:1"))
            return 0
        config = load_config(arguments.config)
        if arguments.command == "check-config":
            read_password_hash(config.web.password_hash_file)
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
        if arguments.command == "backup":
            backup_database(config.storage.database_path, arguments.output)
            return 0
    except (
        ConfigurationError,
        PolicyError,
        OSError,
        RuntimeError,
        ValueError,
        sqlite3.Error,
    ) as exc:
        LOG.error("%s", exc)
        return 1
    raise AssertionError(f"unhandled command {arguments.command}")


def backup_database(source: Path, destination: Path) -> None:
    """Never overwrite an existing backup or create a missing source database."""
    from contextlib import closing

    with closing(
        sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    ) as db:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        try:
            with closing(sqlite3.connect(destination)) as copy:
                db.backup(copy)
                if copy.execute("PRAGMA quick_check").fetchone() != ("ok",):
                    raise sqlite3.DatabaseError("The backup failed SQLite quick_check")
        except (sqlite3.Error, OSError):
            destination.unlink()
            raise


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
    password_hash = read_password_hash(config.web.password_hash_file)
    tracker, service = _load_replay(config, pcap)
    store = PolicyStore(":memory:")

    def protected_identity_devices() -> frozenset[int]:
        protected: set[int] = set(store.blocked_logical_devices())
        protected.update(
            device_id for device_id, _ in store.blocked_logical_destinations()
        )
        return frozenset(protected)

    tracker.identity_store.protected_device_ids = protected_identity_devices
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
        password_hash=password_hash,
        web_host=config.web.host,
        replay=True,
    )
    try:
        return _serve(app, config)
    finally:
        tracker.close()
        store.close()


def _run_live(config: AppConfig) -> int:
    password_hash = read_password_hash(config.web.password_hash_file)
    identities = IdentityStore(
        config.storage.database_path,
        internal_network=config.monitor.internal_network,
        gateway_ips=config.monitor.gateway_ips,
        device_capacity=config.monitor.device_capacity,
        packet_current_address_seconds=config.monitor.packet_current_address_seconds,
    )
    store = PolicyStore(config.storage.database_path)

    def protected_identity_devices() -> frozenset[int]:
        # Desired logical policy anchors must never be pruned or have their
        # current addresses expire: a silent blocked device stays blocked on
        # its last known address.
        protected: set[int] = set(store.blocked_logical_devices())
        protected.update(
            device_id for device_id, _ in store.blocked_logical_destinations()
        )
        return frozenset(protected)

    identities.protected_device_ids = protected_identity_devices
    controller = (
        NftablesController(
            binary=config.nftables.binary,
            lan_interface=config.monitor.lan_interface,
            ipv6_forward_mark=config.nftables.ipv6_forward_mark,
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
        ipv6_mac_block=config.nftables.ipv6_mac_block,
        ipv6_network=config.monitor.ipv6_network,
    )
    service: MonitorService | None = None
    tracker: TrafficTracker | None = None
    history: HistoryStore | None = None
    analytics: AnalyticsStore | None = None
    operator_store: OperatorStore | None = None
    operator: OperatorRuntime | None = None
    try:
        if config.analytics.enabled:
            analytics = AnalyticsStore(config.storage.database_path, config.analytics)
            analytics.flush(time.time())
        operator_store = OperatorStore(config.storage.database_path)
        try:
            if operator_store.get("firewall_enabled", False):
                boot = resolve(operator_store.rules(), identities.groups(), time.time())
                policies.project_managed(boot.blocked, boot.destinations, reapply=True)
            else:
                policies.reconcile()
        except PolicyError as exc:
            # The owned transaction left any previous rules in place. Recheck
            # when capture opens, and expose unconfirmed enforcement meanwhile.
            LOG.warning("startup firewall state unconfirmed: %s", exc)

        def identity_changed() -> None:
            try:
                policies.reconcile_identity_change()
            except PolicyError as exc:
                LOG.error("logical-device policy reconciliation failed: %s", exc)

        history = (
            HistoryStore(
                config.storage.database_path, config.history, defer_writes=True
            )
            if config.history.enabled
            else None
        )
        if history:
            history.flush(time.time())
        tracker = TrafficTracker(
            config.monitor,
            identities,
            identity_changed=identity_changed,
            classifier=_classifier(config),
            history=history,
            analytics=analytics,
            coalesce_identity_updates=True,
        )
        source = LinuxPacketSource(
            config.monitor.lan_interface,
            include_ipv6=config.monitor.ipv6_network is not None,
        )
        service = MonitorService(
            source,
            tracker,
            dhcp_lease_file=(config.dhcp.lease_file if config.dhcp.enabled else None),
            dhcp_poll_seconds=config.dhcp.poll_seconds,
        )
        service.start()
        operator = OperatorRuntime(operator_store, identities, policies, source)
        operator.start()
        app = create_app(
            tracker,
            policies,
            status_provider=lambda: service.status().as_dict(),
            password_hash=password_hash,
            web_host=config.web.host,
            operator=operator,
        )
        return _serve(
            app,
            config,
            fatal_provider=lambda: _live_capture_failure(service),
        )
    finally:
        if operator is not None:
            operator.stop()
        if operator_store is not None:
            operator_store.close()
        if service is not None:
            service.stop()
        if tracker is not None:
            tracker.close()
        if history is not None:
            history.close()
        if analytics is not None:
            analytics.flush(time.time())
            analytics.close()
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
