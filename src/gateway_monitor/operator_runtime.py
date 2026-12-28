"""Background reconciliation of operator intent and observed Linux enforcement."""

from __future__ import annotations

import copy
import logging
import sqlite3
import time
from dataclasses import asdict, replace
from threading import Event, Lock, Thread

from .capture import CAPTURE_LOSS_HISTORY_LIMIT, LivePacketSource
from .identity import IdentityStore
from .operator_policy import OperatorStore, Rule, resolve
from .policy import PolicyError, PolicyManager
from .shaping import DeviceRate, ShapingController, ShapingError, ShapingPlan

LOG = logging.getLogger("dcnmc.operator")


class OperatorRuntime:
    def __init__(
        self,
        store: OperatorStore,
        identities: IdentityStore,
        firewall: PolicyManager,
        source: LivePacketSource,
    ) -> None:
        self.store = store
        self.identities = identities
        self.firewall = firewall
        self.source = source
        self._stop = Event()
        self._wake = Event()
        self._lock = Lock()
        self._thread = Thread(target=self._run, name="dcnmc-operator", daemon=True)
        self._state: dict = {}
        self._epoch = 0
        self._reconciled_epoch = 0
        self._seen_generation = 0
        self._last_health: tuple | None = None
        self.capture_loss_history = store.get("capture_loss_history", [])
        self._saved_loss = None
        self._verified_at = 0.0
        self._shape_key: tuple | None = None
        self._shape_state: dict = {}
        self._firewall_observation: dict = {}
        self._last_firewall = None

    def start(self) -> None:
        self._thread.start()

    @property
    def last_capture_loss(self) -> dict | None:
        return self.capture_loss_history[0] if self.capture_loss_history else None

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread.ident is None:
            return
        self._thread.join(10)
        if self._thread.is_alive():
            raise RuntimeError("operator reconciliation did not stop")

    def changed(self) -> None:
        with self._lock:
            self._epoch += 1
            self._state["pending"] = True
        self._wake.set()

    def save(self, rule: Rule, replace_id: int | None, revision: str) -> None:
        shared_database = (
            str(self.store.path) != ":memory:"
            and self.store.path.resolve() == self.identities.path.resolve()
        )
        if not shared_database and rule.device is not None:
            self.identities.device(rule.device)
        if rule.destination:
            rule = replace(
                rule,
                destination=self.firewall.validate_managed_destination(
                    rule.destination
                ),
            )
        self.store.save(
            rule,
            replace_id=replace_id,
            expected=revision,
            require_existing_device=shared_database,
        )
        self.changed()

    def desired(self, now: float):
        rules = self.store.rules()
        macs, groups = self.identities.policy_targets()
        missing = [
            {"rule_id": rule.rule_id, "device_id": rule.device}
            for rule in rules
            if rule.device is not None and rule.device not in macs
        ]
        valid = tuple(
            rule for rule in rules if rule.device is None or rule.device in macs
        )
        return resolve(valid, groups, now), macs, missing

    def snapshot(self) -> dict:
        with self._lock:
            state = copy.deepcopy(self._state)
        if (
            state.get("capture_generation") != self.source.socket_generations
            or not self.source.capture_ready
        ):
            state["pending"] = True
            state["firewall"] = {
                "verified": False,
                "error": "LAN capture is unavailable or reopened",
            }
            state["shaping"] = {
                "verified": False,
                "error": "LAN capture is unavailable or reopened",
            }
        return state

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self.tick(time.time())
            except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
                LOG.warning("operator reconciliation: %s", exc)
                with self._lock:
                    self._state["pending"] = True
                    self._state["error"] = str(exc)
            self._wake.wait(2)

    def tick(self, now: float) -> None:
        with self._lock:
            epoch = self._epoch
        latest_loss = self.source.last_capture_loss
        if latest_loss is not None and latest_loss != self._saved_loss:
            by_end = {item["end"]: item for item in self.capture_loss_history}
            for interval in (*self.source.recent_capture_losses, latest_loss):
                by_end[interval.end] = asdict(interval)
            recent = sorted(by_end.values(), key=lambda item: item["end"], reverse=True)
            recent = recent[:CAPTURE_LOSS_HISTORY_LIMIT]
            self.store.put("capture_loss_history", recent)
            self.capture_loss_history = recent
            self._saved_loss = latest_loss
        state = self.source.state
        generation = self.source.socket_generations
        key = (state == "unavailable", generation)
        if key != self._last_health:
            self.store.audit(
                "Capture interface",
                {
                    "state": state,
                    "generation": generation,
                    "error": self.source.capture_error,
                },
            )
            self._last_health = key
        if not self.source.capture_ready:
            return

        wanted, macs, invalid_targets = self.desired(now)
        firewall_on = self.store.get("firewall_enabled", False)
        shape = self.store.get("shaping", {"enabled": False, "ceiling": 1000})
        reapply = generation != self._seen_generation
        audit_due = time.monotonic() - self._verified_at >= 10
        allow_retry = audit_due or reapply
        self._seen_generation = generation
        if audit_due:
            self._verified_at = time.monotonic()

        blocks = wanted.blocked if firewall_on else ()
        destinations = wanted.destinations if firewall_on else ()
        firewall_key = (firewall_on, blocks, destinations)
        try:
            # Let address-change reconciliation keep the projection current in
            # between scheduler ticks. Check the actual kernel independently.
            self.firewall.project_managed(
                blocks,
                destinations,
                reapply=reapply or epoch != self._reconciled_epoch,
            )
            self._reconciled_epoch = epoch
            if self.firewall.controller is not None and (
                audit_due or reapply or self._last_firewall != firewall_key
            ):
                observation = self.firewall.inspect_kernel()
                if not observation["verified"]:
                    self.firewall.project_managed(blocks, destinations, reapply=True)
                    observation = self.firewall.inspect_kernel()
                self._firewall_observation = observation
            elif self.firewall.controller is None:
                self._firewall_observation = {
                    "verified": False,
                    "error": "nftables disabled",
                }
            self._last_firewall = firewall_key
        except PolicyError as exc:
            self._firewall_observation = {"verified": False, "error": str(exc)}

        rates = self._rates(wanted.rates, macs) if shape["enabled"] else ()
        preserve_root = shape.get("preserve_root", True)
        shape_key = (shape["enabled"], shape["ceiling"], rates, preserve_root)
        if allow_retry or shape_key != self._shape_key:
            try:
                self._shape_state = self._reconcile_shaper(
                    shape["ceiling"], rates, preserve_root
                )
            except (ShapingError, OSError, ValueError, KeyError) as exc:
                self._shape_state = {"verified": False, "error": str(exc)}
            self._shape_key = shape_key

        updated = {
            "capture_generation": generation,
            "firewall": self._firewall_observation,
            "shaping": self._shape_state,
            "effective_blocks": blocks,
            "effective_destinations": destinations,
            "rates": [asdict(rate) for rate in rates],
            "invalid_targets": invalid_targets,
            "invalid_legacy_targets": self.firewall.missing_logical_targets(macs),
            "unshaped_devices": [
                device
                for device, up, down, _ in wanted.rates
                if (up or down) and shape["enabled"] and macs[device] is None
            ],
            "pending": False,
        }
        with self._lock:
            previous = self._state
            updated["pending"] = self._epoch != epoch
            self._state = updated
        for kind in ("firewall", "shaping"):
            before = previous.get(kind, {})
            after = updated[kind]
            if (before.get("verified"), before.get("error")) != (
                after.get("verified"),
                after.get("error"),
            ):
                self.store.audit(
                    "Enforcement observed",
                    {
                        "subsystem": kind,
                        "verified": after.get("verified"),
                        "error": after.get("error"),
                    },
                )

    def _rates(self, decisions, macs: dict[int, str | None]) -> tuple[DeviceRate, ...]:
        result = {}
        for device, up, down, priority in decisions:
            if up or down:
                mac = macs[device]
                if mac is not None:
                    result[mac] = DeviceRate(mac, up, down, priority)
        return tuple(result[mac] for mac in sorted(result))

    def _reconcile_shaper(
        self, ceiling: int, rates: tuple[DeviceRate, ...], preserve_root: bool
    ) -> dict:
        if len(rates) > 32:
            raise ShapingError("Too many matching devices for managed shaping")
        plan = (
            ShapingPlan(
                self.source.interface,
                "dcnmcifb0",
                ceiling,
                rates,
                download_ifb="dcnmcifb1" if preserve_root else None,
            )
            if rates
            else None
        )
        previous = self.store.get("shaper_receipt")
        if previous:
            previous["devices"] = tuple(
                DeviceRate(**row) for row in previous["devices"]
            )
        old = ShapingPlan(**previous) if previous else None
        if old is not None:
            previous_kernel = ShapingController(old)
            if old == plan:
                observation = previous_kernel.status()
                if observation["verified"]:
                    return observation
            previous_kernel.retire()
            self.store.put("shaper_receipt", None)
        if plan is None:
            return {"verified": True, "counters": {}, "state": "No active limits"}
        # Persist the ownership plan before applying. On restart the receipt is
        # checked against actual kernel ownership and can safely retire an IFB.
        self.store.put("shaper_receipt", asdict(plan))
        return ShapingController(plan).apply()
