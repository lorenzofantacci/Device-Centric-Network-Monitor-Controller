"""Small loopback-only, server-rendered device-centric interface."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from .policy import PolicyApplyError, PolicyError, PolicyManager
from .tracker import TrafficTracker

StatusProvider = Callable[[], Mapping[str, Any]]
NowProvider = Callable[[], float]


def create_app(
    tracker: TrafficTracker,
    policies: PolicyManager,
    *,
    status_provider: StatusProvider | None = None,
    now_provider: NowProvider | None = None,
    csrf_token: str | None = None,
) -> Flask:
    if policies.identity_store is None:
        # The controls operate on the same logical identities shown by this
        # tracker, including simple in-memory replay/test construction.
        policies.identity_store = tracker.identity_store
    app = Flask(__name__)
    app.secret_key = secrets.token_urlsafe(32)
    app.config["CSRF_TOKEN"] = csrf_token or secrets.token_urlsafe(32)
    provide_status = status_provider or (dict)
    provide_now = now_provider or time.time

    @app.context_processor
    def shared_context() -> dict[str, Any]:
        return {"csrf_token": app.config["CSRF_TOKEN"]}

    @app.template_filter("bytes")
    def format_bytes(value: float) -> str:
        amount = float(value)
        units = ("B", "KiB", "MiB", "GiB", "TiB")
        unit = units[0]
        for unit in units:
            if abs(amount) < 1024 or unit == units[-1]:
                break
            amount /= 1024
        return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"

    @app.template_filter("rate")
    def format_rate(value: float) -> str:
        return f"{format_bytes(value)}/s"

    @app.template_filter("timestamp")
    def format_timestamp(value: float) -> str:
        return datetime.fromtimestamp(value, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    @app.template_filter("duration")
    def format_duration(value: float) -> str:
        seconds = max(0, int(value))
        minutes, second = divmod(seconds, 60)
        hours, minute = divmod(minutes, 60)
        if hours:
            return f"{hours}h {minute}m {second}s"
        if minutes:
            return f"{minute}m {second}s"
        return f"{second}s"

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            network=tracker.network_snapshot(now=provide_now()),
            policy=policies.snapshot(),
            service=provide_status(),
        )

    @app.get("/devices/<device_identifier>")
    def device_detail(device_identifier: str):
        device = tracker.device_snapshot(device_identifier, now=provide_now())
        if device is None:
            abort(404)
        device_id = device.device_id
        policy = policies.snapshot()
        blocked_destinations = {
            destination
            for device_address, destination in policy.blocked_destinations
            if device_address == device.current_ip
        }
        blocked_destinations.update(
            destination
            for logical_id, destination in policy.blocked_logical_destinations
            if logical_id == device_id
        )
        applied_device_blocked = (
            None
            if policy.applied_blocked_devices is None
            else bool(
                device.current_ip
                and device.current_ip in policy.applied_blocked_devices
            )
        )
        applied_blocked_destinations = (
            None
            if policy.applied_blocked_destinations is None
            else {
                destination
                for device_address, destination in policy.applied_blocked_destinations
                if device_address == device.current_ip
            }
        )
        return render_template(
            "device.html",
            device=device,
            policy=policy,
            device_blocked=(
                device_id in policy.blocked_logical_devices
                or bool(
                    device.current_ip and device.current_ip in policy.blocked_devices
                )
            ),
            blocked_destinations=blocked_destinations,
            applied_device_blocked=applied_device_blocked,
            applied_blocked_destinations=applied_blocked_destinations,
            history=tracker.history.recent(device_id) if tracker.history else (),
            diagnostics=tracker.diagnostics(),
            services=_services(device.active_flows),
        )

    @app.get("/devices/<device_identifier>/flows/<int:flow_id>")
    def flow_detail(device_identifier: str, flow_id: int):
        flow = tracker.flow_snapshot(device_identifier, flow_id, now=provide_now())
        if flow is None:
            abort(404)
        return render_template("flow.html", flow=flow)

    @app.get("/devices/<int:device_id>/history/<int:history_id>")
    def history_detail(device_id: int, history_id: int):
        flow = tracker.history.get(device_id, history_id) if tracker.history else None
        if flow is None:
            abort(404)
        return render_template("flow.html", flow=flow)

    @app.post("/devices/<device_identifier>/restriction")
    def device_restriction(device_identifier: str):
        _require_csrf(app)
        device = tracker.device_snapshot(device_identifier, now=provide_now())
        if device is None:
            abort(404)
        device_id = device.device_id
        action = request.form.get("action")
        if action not in {"block", "unblock"}:
            abort(400, "invalid policy action")
        try:
            policies.set_logical_device_blocked(
                device_id,
                action == "block",
                remove_legacy_ip=device.current_ip,
            )
        except PolicyApplyError as exc:
            flash(str(exc), "warning")
        except PolicyError as exc:
            flash(str(exc), "error")
        else:
            flash(f"Logical device {device_id} {action} policy applied.", "success")
        return redirect(url_for("device_detail", device_identifier=device_id), code=303)

    @app.post("/devices/<device_identifier>/destination-restriction")
    def destination_restriction(device_identifier: str):
        _require_csrf(app)
        device = tracker.device_snapshot(device_identifier, now=provide_now())
        if device is None:
            abort(404)
        device_id = device.device_id
        action = request.form.get("action")
        destination = request.form.get("destination", "")
        if action not in {"block", "unblock"}:
            abort(400, "invalid policy action")
        try:
            policies.set_logical_destination_blocked(
                device_id,
                destination,
                action == "block",
                remove_legacy_ip=device.current_ip,
            )
        except PolicyApplyError as exc:
            flash(str(exc), "warning")
        except PolicyError as exc:
            flash(str(exc), "error")
        else:
            flash(
                f"Destination {destination} for logical device {device_id} "
                f"{action} policy applied.",
                "success",
            )
        return redirect(url_for("device_detail", device_identifier=device_id), code=303)

    @app.get("/healthz")
    def health():
        status = dict(provide_status())
        status.update(tracker.diagnostics())
        snapshot = tracker.network_snapshot(now=provide_now())
        policy = policies.snapshot()
        status.update(
            {
                "device_count": len(snapshot.devices),
                "active_flow_count": snapshot.active_flow_count,
                "enforcement_available": policy.enforcement_available,
                "enforcement_synchronized": policy.enforcement_synchronized,
                "enforcement_error": policy.enforcement_error,
                "kernel_policy_known": policy.applied_blocked_devices is not None,
            }
        )
        healthy = (
            status["classification"]["healthy"]
            and status["history"]["healthy"]
            and not status.get("fatal_error")
            and not status.get("dhcp_error")
            and (not policy.enforcement_available or policy.enforcement_synchronized)
        )
        status["ok"] = healthy
        return jsonify(status), 200 if healthy else 503

    return app


def _require_csrf(app: Flask) -> None:
    submitted = request.form.get("_csrf", "")
    expected = str(app.config["CSRF_TOKEN"])
    if not submitted or not secrets.compare_digest(submitted, expected):
        abort(400, "invalid CSRF token")


def _services(flows) -> list[dict]:
    """Disjoint aggregation of active flows, grouped by both native protocols."""
    groups = {}
    for flow in flows:
        value = flow.classification
        key = (
            value.engine,
            value.version,
            value.master_protocol,
            value.application_protocol,
        )
        if key not in groups:
            groups[key] = {
                "engine": value.engine,
                "version": value.version,
                "master": value.master_protocol,
                "application": value.application_protocol,
                "flows": 0,
                "ip_bytes": 0,
            }
        groups[key]["flows"] += 1
        groups[key]["ip_bytes"] += flow.upload_bytes + flow.download_bytes
    return sorted(groups.values(), key=lambda item: -item["ip_bytes"])
