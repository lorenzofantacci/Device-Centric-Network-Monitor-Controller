"""Small loopback-only, server-rendered device-centric interface."""

from __future__ import annotations

import csv
import re
import secrets
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from threading import Lock
from typing import Any

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from .analytics import WINDOWS
from .database import database_busy
from .fingerprint import fingerprint
from .operator_policy import Rule, rule_revision, utc_input
from .operator_runtime import OperatorRuntime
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
    password_hash: str | None = None,
    web_host: str = "127.0.0.1",
    replay: bool = False,
    operator: OperatorRuntime | None = None,
) -> Flask:
    if policies.identity_store is None:
        # The controls operate on the same logical identities shown by this
        # tracker, including simple in-memory replay/test construction.
        policies.identity_store = tracker.identity_store
    app = Flask(__name__)
    app.secret_key = secrets.token_urlsafe(32)
    app.config.update(
        CSRF_TOKEN=csrf_token,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=16384,
        TRUSTED_HOSTS=list({web_host, "127.0.0.1", "localhost"}),
    )
    provide_status = status_provider or (dict)
    provide_now = now_provider or time.time
    allowed_hosts = {web_host, "127.0.0.1", "localhost"}
    login_lock = Lock()
    attempts: list[float] = []

    @app.before_request
    def require_operator():
        # Keep the loopback boundary on both Flask 3.0 and 3.1.
        host, colon, port = request.host.lower().partition(":")
        if host not in allowed_hosts or (
            colon and not re.fullmatch(r"[0-9]{1,5}", port)
        ):
            abort(400, "Invalid management host")
        if (
            password_hash
            and not session.get("operator")
            and request.endpoint
            not in {
                "login",
                "health",
                "static",
            }
        ):
            if request.path.startswith("/api/") or request.method != "GET":
                abort(401)
            return redirect(url_for("login"))
        return None

    @app.after_request
    def management_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'"
        )
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not password_hash or session.get("operator"):
            return redirect(url_for("index"))
        if request.method == "POST":
            _require_csrf(app)
            password = request.form.get("password", "")
            now = time.monotonic()
            # Bound both concurrent scrypt allocations and password guesses.
            if not login_lock.acquire(blocking=False):
                abort(429)
            try:
                attempts[:] = [t for t in attempts if t > now - 60]
                if len(attempts) >= 5:
                    abort(429)
                attempts.append(now)
                success = 1 <= len(password) <= 256 and check_password_hash(
                    password_hash, password
                )
                if success:
                    attempts.clear()
            finally:
                login_lock.release()
            if success:
                session.clear()
                session["operator"] = True
                session.permanent = True
                return redirect(url_for("index"), code=303)
            return render_template("login.html", error="Invalid password."), 401
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        _require_csrf(app)
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.context_processor
    def shared_context() -> dict[str, Any]:
        return {
            "csrf_token": _csrf(app),
            "authenticated": bool(session.get("operator")),
            "login_required": password_hash is not None,
            "analytics_enabled": tracker.analytics is not None,
            "ipv6_observation": tracker.config.ipv6_network is not None,
            "operator_available": operator is not None,
            "replay": replay,
        }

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
            initial_service=provide_status(),
        )

    @app.get("/traffic")
    def traffic_page():
        return render_template(
            "traffic.html",
            network=tracker.network_snapshot(now=provide_now()),
            policy=policies.snapshot(),
            service=provide_status(),
        )

    @app.get("/api/live")
    def live():
        now = provide_now()
        network_view = request.args.get("view") == "network"
        result = tracker.live_summary(
            now, _device_parameter(), network_view=network_view
        )
        result.update(now=now, sampled_at=time.time(), replay=replay)
        policy = policies.snapshot() if network_view else None
        managed = operator.snapshot() if network_view and operator else None
        result["health"] = runtime_status(result, policy, managed)
        if policy is not None:
            managed = managed or {}
            shaped = (
                {row["mac"] for row in managed.get("rates", ())}
                if managed.get("shaping", {}).get("verified")
                and not managed.get("pending")
                else set()
            )
            for device in result["devices"]:
                device["restriction"] = _map_restriction(device, policy, shaped)
            if request.args.get("alerts") == "1" and tracker.analytics is not None:
                try:
                    result["open_alerts"] = dict(
                        Counter(
                            row["device_id"]
                            for row in tracker.analytics.events()
                            if row["disposition"] == "open"
                        )
                    )
                except sqlite3.Error:
                    result["open_alerts"] = None
        return jsonify(result)

    @app.get("/api/traffic")
    def traffic():
        if tracker.analytics is None:
            abort(404)
        window = request.args.get("window", "1h")
        if window not in WINDOWS:
            abort(400, "Invalid traffic window")
        return _data_response(
            tracker.analytics.series(provide_now(), window, _device_parameter()),
            "traffic",
            "series",
        )

    @app.get("/connections")
    def connections():
        term = request.args.get("q", "").strip()
        if len(term) > 128:
            abort(400, "Search is too long")
        device_id = _device_parameter()
        rows = tracker.history.search(term, device_id) if tracker.history else []
        if "format" in request.args:
            return _data_response({"connections": rows}, "connections", "connections")
        app_bytes: dict[str, int] = {}
        for row in rows:
            entry = row["classification"]
            name = (
                entry["application_protocol"]
                or entry["master_protocol"]
                or "Unclassified"
            )
            app_bytes[name] = (
                app_bytes.get(name, 0) + row["upload_bytes"] + row["download_bytes"]
            )
        return render_template(
            "connections.html",
            rows=rows,
            term=term,
            device_id=device_id,
            apps=sorted(app_bytes.items(), key=lambda pair: -pair[1])[:12],
            history_enabled=tracker.history is not None,
        )

    @app.get("/security")
    def security():
        device_id = _device_parameter()
        analytics = tracker.analytics
        return render_template(
            "security.html",
            events=analytics.events(device_id) if analytics else [],
            profiles=analytics.profiles(device_id) if analytics else [],
        )

    @app.post("/security/<int:event_id>")
    def security_update(event_id):
        _require_csrf(app)
        if tracker.analytics is None or replay or event_id >= 2**63:
            abort(404)
        try:
            if not tracker.analytics.disposition(event_id, request.form.get("action")):
                abort(404)
        except ValueError as exc:
            abort(400, str(exc))
        return redirect(url_for("security"), code=303)

    @app.get("/system")
    def system():
        return render_template(
            "system.html",
            status=runtime_status(),
            loss_history=operator.capture_loss_history[:8] if operator else (),
        )

    @app.get("/policies")
    def policy_status():
        desired = policies.snapshot()
        kernel = error = None
        if desired.enforcement_available:
            try:
                kernel = policies.inspect_kernel()
            except PolicyError as exc:
                error = str(exc)
        return render_template(
            "policies.html",
            desired=desired,
            kernel=kernel,
            error=error,
        )

    @app.route("/operator", methods=["GET", "POST"])
    def operator_policies():
        if operator is None or replay:
            abort(404)
        store = operator.store
        if request.method == "POST":
            _require_csrf(app)
            data = request.form
            try:
                action = data.get("action")
                if action == "group":
                    store.create_group(data.get("name", ""))
                elif action == "firewall":
                    if data.get("enabled") not in {"yes", "no"}:
                        raise ValueError(
                            "Choose whether to activate managed restrictions"
                        )
                    store.put("firewall_enabled", data["enabled"] == "yes", audit=True)
                elif action == "shaping":
                    ceiling = int(data.get("ceiling", "0"))
                    if not 2 <= ceiling <= 10000 or data.get("enabled") not in {
                        "yes",
                        "no",
                    }:
                        raise ValueError(
                            "Choose activation and a link ceiling from 2 to 10000"
                        )
                    layout = data.get("layout", "preserve")
                    if layout not in {"preserve", "dedicated"}:
                        raise ValueError("Choose a supported queue layout")
                    store.put(
                        "shaping",
                        {
                            "enabled": data["enabled"] == "yes",
                            "ceiling": ceiling,
                            "preserve_root": layout == "preserve",
                        },
                        audit=True,
                    )
                elif action == "remove":
                    store.remove(
                        _record_id(data.get("rule_id", "")), data.get("revision", "")
                    )
                elif action == "save":

                    def number(field):
                        value = data.get(field, "")
                        return int(value) if value else None

                    target = data.get("scope", "")
                    device = _record_id(target[2:]) if target.startswith("d:") else None
                    group = target[2:] if target.startswith("g:") else ""
                    rule = Rule(
                        0,
                        data.get("kind", ""),
                        device,
                        group,
                        utc_input(data.get("starts", "")),
                        utc_input(data.get("ends", "")),
                        int(data.get("priority", "50")),
                        number("upload"),
                        number("download"),
                        data.get("destination", "").strip(),
                        data.get("evidence", "").strip().lower().rstrip("."),
                    )
                    operator.save(rule, number("rule_id"), data.get("revision", ""))
                else:
                    abort(400, "Unknown operator action")
                operator.changed()
            except (KeyError, ValueError, PolicyError, OverflowError) as exc:
                abort(400, str(exc))
            except sqlite3.OperationalError as exc:
                if not database_busy(exc):
                    raise
                return (
                    "Policy change was not saved. "
                    "The database is busy. Reload and retry.",
                    503,
                    {"Retry-After": "1"},
                )
            return redirect(url_for("operator_policies"), code=303)

        rules = store.rules()
        edit = request.args.get("edit")
        editing = next((item for item in rules if str(item.rule_id) == edit), None)
        if edit and editing is None:
            abort(404)
        devices = tracker.identity_store.devices(now=provide_now())
        groups = sorted(
            set(store.get("groups", [])) | set(tracker.identity_store.groups().values())
        )
        return render_template(
            "operator.html",
            rules=rules,
            edit=editing,
            revision=rule_revision,
            groups=groups,
            devices=devices,
            now=provide_now(),
            status=operator.snapshot(),
            firewall_on=store.get("firewall_enabled", False),
            shaping=store.get("shaping", {"enabled": False, "ceiling": 1000}),
            audit=store.events(),
            ipv6=policies.ipv6_inbound,
            preselected=request.args.get("device"),
            utc_value=lambda value: (
                datetime.fromtimestamp(value, tz=UTC).strftime("%Y-%m-%dT%H:%M")
                if value is not None
                else ""
            ),
        )

    @app.post("/devices/<int:device_id>/profile")
    def profile(device_id):
        _require_csrf(app)
        if replay or device_id >= 2**63:
            abort(404)
        try:
            tracker.set_device_profile(
                device_id, request.form.get("alias", ""), request.form.get("group", "")
            )
            if operator is not None:
                operator.store.audit("Device profile changed", {"device": device_id})
                operator.changed()
        except KeyError:
            abort(404)
        except ValueError as exc:
            abort(400, str(exc))
        return redirect(url_for("device_detail", device_identifier=device_id), code=303)

    @app.get("/devices/<device_identifier>")
    def device_detail(device_identifier: str):
        device = tracker.device_snapshot(device_identifier, now=provide_now())
        if device is None:
            abort(404)
        device_id = device.device_id
        profile = tracker.identity_store.device(device_id, now=provide_now())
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
            "device_content.html"
            if request.args.get("panel") == "1"
            else "device.html",
            embedded=request.args.get("panel") == "1",
            device=device,
            alias=profile.alias or "",
            group=tracker.device_group(device_id),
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
            linked_identities=tracker.identity_store.linked_identities(device_id),
            identity_evidence=fingerprint(
                device.mac,
                device.observed_hostnames,
                device.destinations,
                device.protocol_packets,
            ),
        )

    @app.post("/devices/<int:device_id>/association")
    def device_association(device_id):
        _require_csrf(app)
        if replay or device_id >= 2**63:
            abort(404)
        try:
            other = _record_id(request.form.get("related", ""))
            action = request.form.get("action")
            if action == "link":
                tracker.identity_store.link_identities(
                    device_id, other, request.form.get("note", "")
                )
            elif action == "unlink":
                tracker.identity_store.unlink_identities(device_id, other)
            else:
                abort(400, "Unknown association action")
        except (ValueError, KeyError) as exc:
            abort(400, str(exc))
        if operator is not None:
            operator.store.audit(
                "Identity association",
                {
                    "action": action,
                    "devices": sorted((device_id, other)),
                },
            )
        return redirect(url_for("device_detail", device_identifier=device_id), code=303)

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
            if operator is not None:
                operator.store.audit(
                    "Manual device restriction",
                    {
                        "device": device_id,
                        "action": action,
                    },
                )
                operator.changed()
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
            if operator is not None:
                operator.store.audit(
                    "Manual destination restriction",
                    {
                        "device": device_id,
                        "action": action,
                        "destination": destination,
                    },
                )
                operator.changed()
        return redirect(url_for("device_detail", device_identifier=device_id), code=303)

    @app.get("/healthz")
    def health():
        status = runtime_status()
        if password_hash and not session.get("operator"):
            status = {"ok": status["ok"]}
        return jsonify(status), 200 if status["ok"] else 503

    def runtime_status(snapshot=None, policy=None, managed=None):
        status = dict(provide_status())
        if operator is not None and not status.get("last_capture_loss"):
            status["last_capture_loss"] = operator.last_capture_loss
        status.update(tracker.diagnostics())
        if snapshot is None:
            snapshot = tracker.live_summary(provide_now())
        policy = policy if policy is not None else policies.snapshot()
        status.update(
            {
                "device_count": len(snapshot["devices"]),
                "active_flow_count": snapshot["flows"],
                "enforcement_available": policy.enforcement_available,
                "enforcement_synchronized": policy.enforcement_synchronized,
                "enforcement_error": policy.enforcement_error,
                "kernel_policy_known": policy.applied_blocked_devices is not None,
            }
        )
        healthy = (
            status["classification"]["healthy"]
            and status["history"]["healthy"]
            and status["analytics"]["healthy"]
            and status.get("capture_state") != "unavailable"
            and not status.get("fatal_error")
            and not status.get("dhcp_error")
            and not status.get("expiry_error")
            and (not policy.enforcement_available or policy.enforcement_synchronized)
        )
        if operator is not None:
            observation = managed if managed is not None else operator.snapshot()
            status["operator_pending"] = bool(observation.get("pending"))
            for name, enabled in (
                ("firewall", operator.store.get("firewall_enabled", False)),
                ("shaping", operator.store.get("shaping", {}).get("enabled", False)),
            ):
                if enabled:
                    status[f"managed_{name}_verified"] = bool(
                        observation.get(name, {}).get("verified")
                        and not observation.get("pending")
                    )
                    healthy &= status[f"managed_{name}_verified"]
        status["ok"] = healthy
        return status

    return app


def _map_restriction(device, policy, shaped) -> str:
    ip, mac, identifier = device["ip"], device["mac"], device["id"]
    desired = (
        ip in policy.blocked_devices
        or identifier in policy.blocked_logical_devices
        or any(pair[0] == ip for pair in policy.blocked_destinations)
        or any(pair[0] == identifier for pair in policy.blocked_logical_destinations)
    )
    if not policy.enforcement_synchronized:
        return "pending" if desired else "shaped" if mac in shaped else "unknown"
    if ip in (policy.applied_blocked_devices or ()) or mac in policy.ipv6_blocked_macs:
        return "blocked"
    if any(pair[0] == ip for pair in (policy.applied_blocked_destinations or ())):
        return "destination"
    if any(pair[0] == mac for pair in policy.ipv6_destination_pairs):
        return "destination"
    return "shaped" if mac in shaped else "pending" if desired else "none"


def _require_csrf(app: Flask) -> None:
    submitted = request.form.get("_csrf", "")
    expected = _csrf(app)
    if (
        not submitted
        or not submitted.isascii()
        or not secrets.compare_digest(submitted, expected)
    ):
        abort(400, "invalid CSRF token")


def _csrf(app: Flask) -> str:
    if app.config["CSRF_TOKEN"]:
        return app.config["CSRF_TOKEN"]
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def read_password_hash(path: Path | None) -> str | None:
    if path is None:
        return None
    with path.open(encoding="ascii") as file:
        value = file.read(512).strip()
    if not re.fullmatch(r"scrypt:32768:8:1\$[A-Za-z0-9]{16}\$[a-f0-9]{128}", value):
        raise ValueError("Invalid operator password hash; use dcnmc hash-password")
    return value


def _record_id(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,18}", value) or int(value) == 0:
        raise ValueError("Invalid ID")
    return int(value)


def _device_parameter() -> int | None:
    value = request.args.get("device")
    if value is None or value == "":
        return None
    if not re.fullmatch(r"[0-9]{1,18}", value) or int(value) == 0:
        abort(400, "Invalid device ID")
    return int(value)


def _data_response(result: dict, filename: str, key: str):
    format_ = request.args.get("format", "json")
    if format_ == "json":
        return jsonify(result)
    if format_ != "csv":
        abort(400, "Invalid export format")
    output = StringIO(newline="")
    rows = result[key]
    if rows:
        writer = csv.writer(output)
        writer.writerow(rows[0].keys())
        for row in rows:
            writer.writerow(_csv_cell(row.get(column)) for column in rows[0])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}.csv"'},
    )


def _csv_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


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
