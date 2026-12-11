"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

test("live status identifies unavailable, zero, and stale measurements", async () => {
  const controls = new Map();
  for (const name of ["live-window", "live-status", "rates", "measurement",
    "live-chart", "capture-quality", "apps", "targets"]) {
    controls.set(`[data-${name}]`, {
      value: "120", textContent: "", dataset: {},
      addEventListener() {}, replaceChildren() {}, append() {},
      getContext: () => new Proxy({}, { get: () => () => {} }),
    });
  }
  const control = name => controls.get(`[data-${name}]`);
  const queued = [];
  const live = { dataset: { device: "7" }, querySelector: name => controls.get(name) };
  const responses = [null, {
    sampled_at: 1000, upload: 0, download: 0, flows: 0, devices: [], applications: [],
    destinations: [], health: { ok: true, capture_state: "degraded",
      classification: {}, history: {}, analytics: {},
      last_capture_loss: { start: 999, end: 1000, dropped_packets: 10, offered_packets: 200 } },
  }, {
    sampled_at: 1001, upload: 0, download: 0, flows: 0, devices: [], applications: [],
    destinations: [], health: { ok: false, capture_state: "unavailable",
      classification: {}, history: {}, analytics: {} },
  }, null];
  vm.runInNewContext(fs.readFileSync("src/gateway_monitor/static/live.js", "utf8"), {
    document: { querySelector: () => live, createElement: () => ({}) },
    fetch: async () => {
      const payload = responses.shift();
      if (!payload) throw Error("offline");
      return { ok: true, json: async () => payload };
    },
    window: { setTimeout: callback => queued.push(callback), setInterval() {} },
    Date: { now: () => 1002000 }, URLSearchParams, AbortSignal,
    getComputedStyle: () => ({}),
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.match(control("rates").textContent, /unavailable/i);
  assert.match(control("measurement").textContent, /no successful/i);
  await queued.shift()();
  assert.match(control("rates").textContent, /0 B\/s/);
  assert.match(control("measurement").textContent, /2 s ago/);
  assert.match(control("capture-quality").textContent, /10 of 200/);
  await queued.shift()();
  assert.match(control("rates").textContent, /unavailable/i);
  assert.match(control("measurement").textContent, /2 s ago/);
  await queued.shift()();
  assert.match(control("rates").textContent, /unavailable/i);
  assert.match(control("measurement").textContent, /stale/i);
  assert.equal(control("live-chart").dataset.stale, "true");
});
