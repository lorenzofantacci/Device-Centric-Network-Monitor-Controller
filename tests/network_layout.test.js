"use strict";
const assert = require("node:assert/strict");
const {test} = require("node:test");
const {layout, trafficPoint, activity, initialDevice, mapSnapshot, drawerDismissal} = require("../src/gateway_monitor/static/network.js");

test("incremental layout preserves positions across changed rates and new devices", () => {
  const devices = [{id: 2}, {id: 4}, {id: 8}];
  const first = layout(devices, {});
  assert.ok(Object.values(first).every(({x,y}) => Math.hypot(x,y) >= 130));
  const later = layout([{id: 9}, {id: 4, upload: 500}, {id: 2}, {id: 8}], first);
  for (const {id} of devices) assert.deepEqual(later[id], first[id]);
  const large = layout(Array.from({length: 64}, (_, i) => ({id: i + 1})), {});
  const positions = Object.values(large);
  assert.equal(positions.length, 64);
  assert.equal(new Set(positions.map(({x,y}) => `${x}:${y}`)).size, 64);
  assert.ok(Math.max(...positions.map(({x,y}) => Math.hypot(x,y))) > 330);
});

test("unavailable measurements never drive animation or become zero samples", () => {
  assert.equal(trafficPoint({upload: 0, download: 0}, 100, false).up, 0);
  assert.equal(trafficPoint({upload: 100, download: 0}, 100, true), null);
  assert.equal(activity(0), 0);
  assert.ok(activity(1e6) > activity(10));
  assert.ok(activity(1e20) <= 1);
});

test("an active device takes the initial preview when measured rates are tied", () => {
  const rows = [
    {id:1, upload:0, download:0, state:"historical", last_seen:90},
    {id:2, upload:0, download:0, state:"active", last_seen:100},
  ];
  assert.equal(initialDevice(rows).id, 2);
});

test("the map can show retained identities on an initial unavailable capture", () => {
  const previous = {devices:[{id:2}], health:{capture_state:"healthy"}};
  const unavailable = {devices:[{id:1}], health:{capture_state:"unavailable"}};
  assert.equal(mapSnapshot(null, unavailable), unavailable);
  assert.equal(mapSnapshot(previous, unavailable), previous);
});

test("drawer stays modal until its exit finishes and repeated dismissal does not restart it", async () => {
  let finishExit;
  let animations = 0;
  let dismissals = 0;
  const dialog = {
    open: true,
    animate() {
      animations++;
      return {finished: new Promise(resolve => { finishExit = resolve; }), cancel() {}};
    },
    close() { dismissals++; this.open = false; },
  };
  const dismiss = drawerDismissal(dialog, {matches: false});
  const exiting = dismiss();
  await dismiss();
  assert.equal(dialog.open, true);
  assert.equal(animations, 1);
  finishExit();
  await exiting;
  assert.equal(dialog.open, false);
  assert.equal(dismissals, 1);
});

test("reduced motion dismisses the drawer synchronously", async () => {
  const dialog = {
    open: true,
    animate() { assert.fail("exit animation should be skipped"); },
    close() { this.open = false; },
  };
  const done = drawerDismissal(dialog, {matches: true})();
  assert.equal(dialog.open, false);
  await done;
});
