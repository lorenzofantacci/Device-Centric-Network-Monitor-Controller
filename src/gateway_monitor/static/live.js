"use strict";

const live = document.querySelector("[data-live]");
if (live) {
  const find = (selector) => live.querySelector(selector);
  const samples = [];
  const device = live.dataset.device;
  const date = new Intl.DateTimeFormat(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
  const time = new Intl.DateTimeFormat(undefined, {
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
  const measurementTime = new Intl.DateTimeFormat(undefined, {
    year: "numeric", month: "short", day: "numeric", hour: "2-digit",
    minute: "2-digit", second: "2-digit", timeZoneName: "short",
  });
  let snapshot;
  let stale = true;

  function measurementStatus() {
    const label = find("[data-measurement]");
    if (!snapshot) {
      label.textContent = "No successful live measurement.";
      return;
    }
    const when = snapshot.sampled_at * 1000;
    const age = Math.max(0, Math.floor((Date.now() - when) / 1000));
    label.textContent = `${stale ? "Stale · " : ""}Last measurement ${measurementTime.format(when)} · ${age} s ago`;
  }

  function captureQuality(health) {
    const panel = find("[data-capture-quality]");
    const warnings = [];
    if (health.capture_state === "degraded") warnings.push("Capture accuracy degraded. Traffic totals can undercount.");
    if (health.capture_state === "unavailable") warnings.push("Capture unavailable. Traffic statistics are incomplete.");
    const loss = health.last_capture_loss;
    if (loss) warnings.push(`Last recorded socket loss: ${loss.dropped_packets} of ${loss.offered_packets} frames at ${measurementTime.format(loss.end * 1000)}.`);
    panel.textContent = warnings.join(" ");
    panel.hidden = warnings.length === 0;
  }

  function bytes(n) {
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i++;
    }
    return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
  }

  function textList(element, items, empty) {
    element.replaceChildren();
    for (const text of items.length ? items : [empty]) {
      const row = document.createElement("li");
      row.textContent = text;
      element.append(row);
    }
  }

  function graph(canvas, points, start, end, label, bars = 0) {
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    const x0 = 84, y0 = 12, width = w - x0 - 12, height = h - y0 - 27;
    const max = Math.max(1, ...points.flatMap(p => [p.up, p.down])) * 1.05;
    const x = t => x0 + Math.max(0, Math.min(1, (t - start) / (end - start))) * width;
    const y = n => y0 + (1 - n / max) * height;
    ctx.clearRect(0, 0, w, h);
    ctx.font = "12px system-ui";
    const style = getComputedStyle(canvas);
    ctx.fillStyle = style.color;
    ctx.strokeStyle = style.borderTopColor;
    ctx.textAlign = "right";
    for (let p = 0; p <= 4; p++) {
      const value = max * p / 4;
      ctx.fillText(bytes(value) + label, x0 - 7, y(value) + 4);
      ctx.beginPath();
      ctx.moveTo(x0, y(value));
      ctx.lineTo(w - 12, y(value));
      ctx.stroke();
    }
    ctx.textAlign = "left";
    ctx.fillText(time.format(start * 1000), x0, h - 4);
    ctx.textAlign = "right";
    ctx.fillText(time.format(end * 1000), w - 12, h - 4);
    for (const [dir, color] of [["up", "#f1aa61"], ["down", "#64bfe7"]]) {
      ctx.strokeStyle = color;
      ctx.fillStyle = color;
      ctx.lineWidth = 2;
      if (bars) {
        const bw = Math.max(1, Math.min(25, bars / (end - start) * width / 2 - 2));
        const offset = dir === "up" ? -bw : 0;
        for (const point of points) {
          const py = y(point[dir]);
          ctx.fillRect(x(point.t) + offset, py, bw, y(0) - py);
        }
      } else {
        ctx.beginPath();
        let previous = null;
        for (const point of points) {
          if (previous === null || point.t - previous > 6) {
            ctx.moveTo(x(point.t), y(point[dir]));
          } else {
            ctx.lineTo(x(point.t), y(point[dir]));
          }
          previous = point.t;
        }
        ctx.stroke();
        for (const point of points) {
          if (points.length < 3) ctx.fillRect(x(point.t) - 1, y(point[dir]) - 1, 3, 3);
        }
      }
    }
  }

  function table() {
    const panel = find("[data-devices]");
    if (!snapshot || !panel) return;
    const search = find("[data-search]").value.trim().toLowerCase();
    const filter = find("[data-state]").value;
    const sort = find("[data-sort]").value;
    const rows = snapshot.devices.filter(row => {
      const text = [row.name, row.ip, row.mac, row.hostname, row.group].join(" ").toLowerCase();
      return (!filter || row.state === filter) && text.includes(search);
    }).sort((a, b) => {
      if (sort === "name") return a.name.localeCompare(b.name);
      if (sort === "seen") return b.last_seen - a.last_seen;
      if (sort === "total") return (b.upload_bytes + b.download_bytes) - (a.upload_bytes + a.download_bytes);
      return (b.upload + b.download) - (a.upload + a.download);
    });
    const body = find("[data-rows]");
    const fragment = document.createDocumentFragment();
    for (const row of rows) {
      const tr = document.createElement("tr");
      const cell = tr.insertCell();
      const link = document.createElement("a");
      link.href = `/devices/${row.id}`;
      link.textContent = row.name;
      const details = document.createElement("small");
      details.textContent = [row.ip, row.mac, row.mac_type === "local/private" ? "private MAC" : ""]
        .filter(Boolean).join(" · ");
      cell.append(link, details);
      for (const field of [row.group || "—", row.state, bytes(row.upload) + "/s",
        bytes(row.download) + "/s", row.flows, date.format(row.last_seen * 1000)]) {
        tr.insertCell().textContent = field;
      }
      fragment.append(tr);
    }
    if (!rows.length) {
      const cell = fragment.appendChild(document.createElement("tr")).insertCell();
      cell.colSpan = 7;
      cell.textContent = snapshot.devices.length ? "No matching devices." : "No devices observed.";
    }
    body.replaceChildren(fragment);
    panel.hidden = false;
    document.querySelector("[data-static-devices]").hidden = true;
  }

  async function get(path, options = {}) {
    if (device) options.device = device;
    const response = await fetch(`${path}?${new URLSearchParams(options)}`, {
      cache: "no-store", signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw Error(`HTTP ${response.status}`);
    return response.json();
  }

  function renderLive() {
    if (!snapshot) return;
    const end = snapshot.sampled_at;
    const start = end - Number(find("[data-live-window]").value);
    graph(find("[data-live-chart]"), samples.filter(p => p.t >= start), start, end, "/s");
  }

  async function poll() {
    try {
      const current = await get("/api/live");
      const h = current.health;
      stale = h.capture_state === "unavailable";
      if (!stale) snapshot = current;
      live.dataset.stale = String(stale);
      find("[data-live-chart]").dataset.stale = String(stale);
      measurementStatus();
      captureQuality(h);
      find("[data-live-status]").textContent =
        (current.replay ? "Replay snapshot" : h.ok ? "Live" : "Health warning") +
        ` · Capture: ${h.capture_state || (h.fatal_error ? "error" : h.running ? "running" : "idle")}` +
        ` · Classifier: ${!h.classification.enabled ? "off" : h.classification.healthy ? "healthy" : "error"}` +
        ` · Storage: ${!h.history.healthy || !h.analytics.healthy ? "error" : h.history.enabled || h.analytics.enabled ? "healthy" : "off"}` +
        ` · Enforcement: ${!h.enforcement_available ? "off" : h.enforcement_synchronized ? "confirmed" : "unconfirmed"}`;
      find("[data-rates]").textContent = stale ? "Current rates unavailable." :
        `${bytes(snapshot.upload)}/s up · ${bytes(snapshot.download)}/s down · ${snapshot.flows} active flows`;
      if (stale) return;
      if (find("[data-last-seen]") && snapshot.devices.length) {
        find("[data-last-seen]").textContent = date.format(snapshot.devices[0].last_seen * 1000);
      }
      if (!snapshot.replay || samples.length === 0) {
        samples.push({t: snapshot.sampled_at, up: snapshot.upload, down: snapshot.download});
        if (samples.length > 302) samples.shift();
      }
      renderLive();
      table();
      textList(find("[data-apps]"), snapshot.applications.map(
        ([proto, name, size]) => `${name} (${proto}) · ${bytes(size)}`), "No open flows.");
      textList(find("[data-targets]"), snapshot.destinations.map(
        ([ip, size]) => `${ip} · ${bytes(size)}`), "No observed destinations.");
    } catch (error) {
      stale = true;
      live.dataset.stale = "true";
      find("[data-live-chart]").dataset.stale = "true";
      find("[data-rates]").textContent = "Current rates unavailable.";
      measurementStatus();
      find("[data-live-status]").textContent = `Live updates unavailable (${error.message}).`;
    } finally {
      window.setTimeout(poll, 2000);
    }
  }

  async function history() {
    const windowName = find("[data-history-window]").value;
    const status = find("[data-history-status]");
    try {
      const series = await get("/api/traffic", {window: windowName});
      if (windowName !== find("[data-history-window]").value) return;
      const buckets = new Map();
      const protocols = new Map();
      for (const row of series.series) {
        const point = buckets.get(row.bucket) || {t: row.bucket + series.step / 2, up: 0, down: 0};
        point.up += row.upload_bytes;
        point.down += row.download_bytes;
        buckets.set(row.bucket, point);
        protocols.set(row.protocol, (protocols.get(row.protocol) || 0) + row.upload_bytes + row.download_bytes);
      }
      graph(find("[data-history-chart]"), [...buckets.values()], series.start, series.end, "", series.step);
      find("[data-history-chart]").dataset.stale = "false";
      status.textContent = buckets.size
        ? `Measured bytes per ${series.step / 60}-minute interval · ${date.format(series.start * 1000)} to ${date.format(series.end * 1000)}`
        : "No retained measurements in this window.";
      textList(find("[data-protocols]"), [...protocols].map(([proto, n]) => `${proto} · ${bytes(n)}`), "No protocol totals.");
      for (const format of ["json", "csv"]) {
        const args = {window: windowName, format};
        if (device) args.device = device;
        find(`[data-export-${format}]`).href = `/api/traffic?${new URLSearchParams(args)}`;
      }
    } catch (error) {
      if (windowName !== find("[data-history-window]").value) return;
      find("[data-history-chart]").dataset.stale = "true";
      status.textContent = `History unavailable (${error.message}).`;
    }
  }

  for (const control of ["search", "state", "sort"]) {
    find(`[data-${control}]`)?.addEventListener("input", table);
  }
  find("[data-live-window]").addEventListener("change", renderLive);
  window.setInterval(measurementStatus, 1000);
  if (find("[data-history-window]")) {
    find("[data-history-window]").addEventListener("change", history);
    history();
    window.setInterval(history, 15000);
  }
  poll();
}
