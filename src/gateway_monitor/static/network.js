"use strict";

(function () {
  const SVG = "http://www.w3.org/2000/svg";
  const storeKey = "dcnmc.network.view.v1";
  const sampleLimit = 302;

  function slotPosition(slot) {
    let orbit = 0;
    let count = 8;
    let index = slot;
    while (index >= count) {
      index -= count;
      orbit++;
      count += 8;
    }
    const radius = 182 + 126 * orbit;
    const angle = -3 * Math.PI / 4 + 2 * Math.PI * (index + (orbit ? .5 : 0)) / count;
    return { x: Math.round(radius * 1.63 * Math.cos(angle)),
      y: Math.round(radius * .91 * Math.sin(angle)), slot };
  }

  function layout(devices, saved) {
    const positions = {};
    const slots = new Set();
    for (const {id} of devices) {
      const point = saved[id];
      if (!point || !Number.isFinite(point.x) || !Number.isFinite(point.y) ||
          !Number.isInteger(point.slot) || point.slot < 0 || slots.has(point.slot)) continue;
      positions[id] = point;
      slots.add(point.slot);
    }
    let slot = 0;
    for (const {id} of [...devices].sort((a,b) => a.id - b.id)) {
      if (positions[id]) continue;
      while (slots.has(slot)) slot++;
      positions[id] = slotPosition(slot);
      slots.add(slot);
    }
    return positions;
  }

  function trafficPoint(row, time, stale) {
    if (stale || !Number.isFinite(row.upload) || !Number.isFinite(row.download)) return null;
    return {time, up: row.upload, down: row.download, total: (row.upload_bytes || 0) + (row.download_bytes || 0)};
  }

  function activity(value) {
    return value > 0 ? Math.min(1, Math.log10(1 + value) / 7) : 0;
  }

  function initialDevice(rows) {
    const priority = {active:3, recent:2, inactive:1, historical:0};
    return [...rows].sort((a,b) => b.upload+b.download-a.upload-a.download ||
      (priority[b.state] || 0)-(priority[a.state] || 0) ||
      (b.last_seen || 0)-(a.last_seen || 0) || a.id-b.id)[0];
  }

  function mapSnapshot(previous, next) {
    return next.health.capture_state === "unavailable" ? previous || next : next;
  }

  function drawerDismissal(dialog, reduceMotion) {
    let exiting = false;
    return async () => {
      if (!dialog.open || exiting) return;
      if (reduceMotion.matches || typeof dialog.animate !== "function") {
        dialog.close();
        return;
      }
      exiting = true;
      const animation = dialog.animate([
        {transform:"translateX(0)", opacity:1},
        {transform:"translateX(30px)", opacity:0},
      ], {duration:160, easing:"ease-in", fill:"forwards"});
      try {
        await animation.finished;
      } catch { /* Close even if the browser cancels the animation. */ }
      dialog.close();
      animation.cancel();
      exiting = false;
    };
  }

  if (typeof module !== "undefined") {
    module.exports = {layout, trafficPoint, activity, initialDevice, mapSnapshot, drawerDismissal};
    return;
  }

  const root = document.querySelector("[data-network-map]");
  if (!root) return;
  const find = name => root.querySelector(`[data-${name}]`);
  const canvas = find("map-canvas");
  const drawer = find("device-drawer");
  const wires = find("wires");
  const tools = find("device-shortcuts");
  const search = root.querySelector("[name=map-search]");
  const nodes = new Map();
  const samples = new Map();
  const networkSamples = [];
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const dismissDrawer = drawerDismissal(drawer,reduceMotion);
  const clock = new Intl.DateTimeFormat(undefined, {hour:"2-digit", minute:"2-digit", second:"2-digit"});
  const date = new Intl.DateTimeFormat(undefined, {month:"short", day:"numeric", hour:"2-digit", minute:"2-digit"});

  let state = {};
  try { state = JSON.parse(sessionStorage.getItem(storeKey) || "{}") || {}; } catch { /* optional storage */ }
  let positions = state.positions || {};
  let view = state.view && [state.view.x,state.view.y,state.view.z].every(Number.isFinite) ? state.view : {x:0,y:0,z:1};
  let autoFit = !state.view;
  let snapshot, alerts, previewId, openId, panelRequest, drag, clickedAfterDrag;
  let returnFocus = null;
  let latest = 0;
  let stale = true;
  let arranging = false;
  let alertAt = 0;
  let fitting = false;
  let saveTimer;
  const text = (name,value) => { find(name).textContent = value; };

  function save() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      try { sessionStorage.setItem(storeKey, JSON.stringify({positions, view: autoFit ? null : view, window: find("map-window").value})); } catch { /* optional storage */ }
    }, 100);
  }

  if (["120","600"].includes(state.window)) find("map-window").value = state.window;

  function svg(name, attributes = {}) {
    const element = document.createElementNS(SVG,name);
    for (const [key,value] of Object.entries(attributes)) element.setAttribute(key,value);
    return element;
  }

  function icon(name) {
    const element = svg("svg", {class:"icon",viewBox:"0 0 24 24",fill:"none","aria-hidden":"true"});
    element.append(svg("use",{href:`#icon-${name}`}));
    return element;
  }

  function iconFor(device) {
    const label = `${device.name} ${device.hostname || ""}`.toLowerCase();
    if (/gateway|router|covr|access.point/.test(label)) return "gateway";
    if (/phone|ipad|pixel|galaxy|android|tablet/.test(label)) return "phone";
    if (/laptop|macbook|notebook/.test(label)) return "laptop";
    if (/desktop|imac|apple.tv|television|screen|\btv\b/.test(label)) return "display";
    return "device";
  }

  function span(className) {
    const el = document.createElement("span");
    el.className = className;
    return el;
  }

  function bytes(number) {
    if (!Number.isFinite(number)) return "—";
    const units = ["B","KiB","MiB","GiB","TiB"];
    let unit = 0;
    while (number >= 1024 && unit < units.length - 1) { number /= 1024; unit++; }
    return `${number.toFixed(unit ? 1 : 0)} ${units[unit]}`;
  }

  const rate = value => Number.isFinite(value) ? `${bytes(value)}/s` : "Unavailable";
  const policies = { blocked:"Forwarding blocked", destination:"Destination rules verified", shaped:"Bandwidth limits verified", pending:"Enforcement unconfirmed", none:"No active restrictions", unknown:"Enforcement unavailable" };
  const policyLabel = row => stale ? "Current policy unavailable" : policies[row.restriction] || policies.unknown;
  const deviceState = { active:"Active", recent:"Recently active", inactive:"Quiet", historical:"Historical" };

  function stateFor(row) {
    if (row.state === "active") return "active";
    if (!row.ip && !row.ipv6_addresses?.length) return "historical";
    return row.state;
  }

  function ipFor(row) { return row.ip || row.ipv6_addresses?.[0] || "No current address"; }

  function setView() {
    find("map-world").style.transform = `translate(${view.x}px,${view.y}px) scale(${view.z})`;
    text("zoom-level", `${Math.round(view.z * 100)}%`);
  }

  function zoom(multiplier, anchorX = 0, anchorY = 0) {
    const next = Math.max(.19, Math.min(2.6, view.z * multiplier));
    const f = next / view.z;
    view = {x:anchorX + (view.x - anchorX) * f, y:anchorY + (view.y - anchorY) * f, z:next};
    autoFit = false;
    setView();
    save();
  }

  function fit() {
    const points = [ {x:0,y:0}, ...(snapshot?.devices.filter(match).map(row=>positions[row.id]).filter(Boolean) || []) ];
    const minX = Math.min(...points.map(p=>p.x))-73, maxX = Math.max(...points.map(p=>p.x))+73;
    const minY = Math.min(...points.map(p=>p.y))-61, maxY = Math.max(...points.map(p=>p.y))+86;
    const {width,height} = canvas.getBoundingClientRect();
    if (!width || !height) return;
    const radiusX = Math.max(Math.abs(minX),Math.abs(maxX));
    const radiusY = Math.max(Math.abs(minY),Math.abs(maxY));
    const z = Math.min(1.12, (width-22)/(2*radiusX), (height-14)/(2*radiusY));
    view = {x:0,y:-3,z};
    setView();
  }

  wires.append(
    svg("ellipse",{cx:0,cy:0,rx:118,ry:79,class:"guide-ring"}),
    svg("ellipse",{cx:0,cy:0,rx:209,ry:137,class:"guide-ring outer"}),
  );
  setView();

  function position(entry, point) {
    entry.button.style.left = `${point.x}px`;
    entry.button.style.top = `${point.y}px`;
    for (const link of entry.links) {
      link.setAttribute("x2",point.x);
      link.setAttribute("y2",point.y);
    }
  }

  function makeNode(row) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "map-node";
    button.dataset.deviceId = row.id;
    const disc = span("node-disc");
    const dot = span("node-dot");
    const flag = span("node-flag");
    flag.hidden = true;
    const name = span("node-name");
    const speed = span("node-rate");
    disc.append(icon(iconFor(row)),dot,flag);
    button.append(disc,name,speed);
    const link = svg("line",{class:"map-connection",x1:0,y1:0});
    const up = svg("line",{class:"map-signal up",pathLength:100,x1:0,y1:0});
    const down = svg("line",{class:"map-signal down",pathLength:100,x1:0,y1:0});
    wires.append(link,up,down);
    find("map-nodes").append(button);
    const shortcut = document.createElement("button");
    shortcut.type = "button";
    const shortName = span("");
    shortcut.append(icon(iconFor(row)),shortName);
    tools.append(shortcut);
    for (const control of [button,shortcut]) {
      control.addEventListener("pointerenter", () => setPreview(row.id));
      control.addEventListener("focus", () => setPreview(row.id));
      control.addEventListener("click", () => {
        if (!(control === button && clickedAfterDrag)) openDevice(row.id,control);
      });
    }
    button.addEventListener("keydown", event => {
      const moves = {ArrowLeft:[-12,0],ArrowRight:[12,0],ArrowUp:[0,-12],ArrowDown:[0,12]};
      if (!arranging || !moves[event.key]) return;
      event.preventDefault();
      event.stopPropagation();
      const point = positions[row.id];
      const [x,y] = moves[event.key];
      moveDevice(row.id,point.x+x,point.y+y);
    });
    return {button,disc,flag,name,speed,shortcut,shortName,links:[link,up,down],row};
  }

  function setSignal(line, intensity) {
    line.style.display = intensity ? "" : "none";
    if (!intensity) return;
    line.style.setProperty("--strength",(0.35 + intensity * .58).toFixed(2));
    line.style.setProperty("--cycle",`${(5 - intensity * 3.6).toFixed(2)}s`);
  }

  function match(row) {
    const term = search.value.trim().toLowerCase();
    return [row.name,row.ip,row.mac,row.hostname,row.group,...(row.ipv6_addresses || [])].join(" ").toLowerCase().includes(term);
  }

  function renderNodes() {
    if (!snapshot) return;
    const present = new Set(snapshot.devices.map(row => row.id));
    for (const [id,entry] of nodes) {
      if (present.has(id)) continue;
      for (const el of [entry.button,entry.shortcut,...entry.links]) el.remove();
      nodes.delete(id);
      samples.delete(id);
    }
    const priorities = new Set(stale || reduceMotion.matches ? [] : snapshot.devices
      .filter(row => match(row) && row.upload + row.download > 0)
      .sort((a,b) => b.upload + b.download - a.upload - a.download)
      .slice(0,16).map(row => row.id));
    let visible = 0;
    for (const row of [...snapshot.devices].sort((a,b) => a.id-b.id)) {
      if (!nodes.has(row.id)) nodes.set(row.id,makeNode(row));
      const entry = nodes.get(row.id);
      entry.row = row;
      const stateName = stateFor(row);
      const found = match(row);
      const name = stale ? "Measurements unavailable" : deviceState[stateName];
      const restriction = policyLabel(row);
      const alertCount = alerts?.[row.id] || 0;
      const speed = stale ? "Unavailable" : row.upload + row.download > 0 ? rate(row.upload + row.download) : deviceState[stateName];
      entry.button.setAttribute("aria-label", `${row.name}, ${name}, ${restriction}${alertCount ? `, ${alertCount} open events` : ""}`);
      entry.button.dataset.state = stale ? "unavailable" : stateName;
      entry.name.textContent = row.name;
      entry.shortName.textContent = row.name;
      entry.speed.textContent = speed;
      entry.button.hidden = entry.shortcut.hidden = !found;
      entry.flag.hidden = stale || (["none","unknown",undefined].includes(row.restriction) && !alertCount);
      entry.flag.classList.toggle("warning",!["blocked","destination"].includes(row.restriction));
      entry.flag.textContent = !["none","unknown",undefined].includes(row.restriction) && !alertCount ? (row.restriction === "shaped" ? "↧" : "•") : "!";
      entry.links[0].setAttribute("class",`map-connection ${stateName === "historical" ? "historical" : stateName === "active" ? "" : "quiet"}`);
      entry.links[0].style.display = found ? "" : "none";
      setSignal(entry.links[1], priorities.has(row.id) ? activity(row.upload) : 0);
      setSignal(entry.links[2], priorities.has(row.id) ? activity(row.download) : 0);
      position(entry,positions[row.id]);
      if (found) visible++;
    }
    tools.hidden = visible === 0;
    const empty = find("map-empty");
    empty.hidden = visible > 0;
    empty.textContent = snapshot.devices.length ? "No devices match this search." : "No devices have been observed yet.";
    text("device-count",`${snapshot.devices.length} observed`);
    const matched = snapshot.devices.filter(match);
    if (!matched.some(row=>row.id===previewId)) {
      previewId = initialDevice(matched)?.id;
    }
    renderPreview();
  }

  function plot(element, points, seconds, dense = false) {
    const {width,height} = element.viewBox.baseVal;
    const end = points.at(-1)?.time;
    const start = (end || 0) - seconds * 1000;
    const series = points.filter(p=>p.time >= start);
    const pad = dense ? 4 : 8;
    const scale = Math.max(1, ...series.map(p=>Math.max(p.up,p.down)));
    const x = point => pad + (point.time-start)/(seconds*1000)*(width-pad*2);
    const y = (p,dir) => height-pad - p[dir]/scale*(height-pad*2);
    const elements = [0,.33,.66,1].map(row=>svg("line",{class:"chart-grid",x1:0,x2:width,y1:pad+row*(height-pad*2),y2:pad+row*(height-pad*2)}));
    for (const dir of ["down","up"]) {
      let segment = [];
      function draw() {
        if (!segment.length) return;
        const path = segment.map((p,i)=>`${i ? "L" : "M"}${x(p).toFixed(2)} ${y(p,dir).toFixed(2)}`).join(" ");
        if (segment.length > 1 && !dense) elements.push(svg("path",{class:`chart-fill ${dir}`, d:`${path} L${x(segment.at(-1))} ${height-pad} L${x(segment[0])} ${height-pad} Z`}));
        if (segment.length > 1) elements.push(svg("path",{class:`chart-line ${dir}`,d:path}));
        else elements.push(svg("circle",{class:`chart-line ${dir}`,cx:x(segment[0]),cy:y(segment[0],dir),r:1.6}));
      }
      for (const point of series) {
        if (segment.length && point.time - segment.at(-1).time > 12000) { draw(); segment = []; }
        segment.push(point);
      }
      draw();
    }
    element.replaceChildren(...elements);
    element.dataset.stale = stale;
    return series;
  }

  function setPreview(id) {
    if (previewId === id) return;
    previewId = id;
    renderPreview();
  }

  function renderPreview() {
    const row = nodes.get(previewId)?.row;
    for (const [id,entry] of nodes) {
      entry.button.dataset.previewed = entry.shortcut.dataset.previewed = String(id === previewId);
      entry.links[0].classList.toggle("selected",id === previewId);
    }
    find("inspector-empty").hidden = Boolean(row);
    find("inspector-device").hidden = !row;
    if (!row) return;
    find("inspector-icon").replaceChildren(icon(iconFor(row)));
    text("preview-name",row.name);
    text("preview-ip",ipFor(row));
    text("preview-state",stale ? "Measurements unavailable" : deviceState[stateFor(row)]);
    text("preview-policy",policyLabel(row));
    find("preview-policy").dataset.tone = !stale && ["blocked","destination","pending"].includes(row.restriction) ? "alert" : "neutral";
    text("preview-up",stale ? "—" : rate(row.upload));
    text("preview-down",stale ? "—" : rate(row.download));
    text("preview-flows",stale ? "—" : row.flows);
    text("preview-seen",row.last_seen ? date.format(row.last_seen * 1000) : "Unavailable");
    const series = plot(find("preview-chart"),samples.get(row.id) || [],+find("map-window").value,true);
    const observed = series.length > 1 ? Math.max(0,series.at(-1).total-series[0].total) : null;
    text("preview-total",stale ? "Unavailable" : bytes(observed));
    const unavailable = series.length ? "Showing last available measurements" : "No live measurements in this view";
    text("preview-period",stale ? unavailable : series.length < 2 ? "Collecting recent measurements" :
      `Measured over ${Math.round((series.at(-1).time-series[0].time)/1000)} s in this view`);
    const apps = find("preview-apps");
    apps.replaceChildren();
    if (stale || !row.applications?.length) {
      const item = document.createElement("li");
      item.textContent = stale ? "Unavailable" : "No classified open flows";
      apps.append(item);
    } else {
      for (const [protocol,name,size] of row.applications) {
        const item = document.createElement("li");
        const detail = document.createElement("span");
        item.textContent = `${name} · ${protocol}`;
        detail.textContent = bytes(size);
        item.append(detail);
        apps.append(item);
      }
    }
  }

  function history() {
    const elapsed = latest ? Math.max(0,Math.floor((Date.now()-latest)/1000)) : null;
    text("map-measurement",elapsed === null ? "Waiting for a measurement" :
      `${stale ? "Stale · " : ""}Last measurement ${clock.format(latest)} · ${elapsed} s ago`);
    const series = plot(find("map-chart"),networkSamples,+find("map-window").value);
    const scale = Math.max(1,...series.map(point=>Math.max(point.up,point.down)));
    text("chart-max",series.length ? rate(scale) : "");
    text("chart-zero",series.length ? "0 B/s" : "");
    find("chart-empty").hidden = series.length > 0;
    text("chart-empty",stale ? "Rates unavailable" : "Collecting measurements");
    text("chart-range",series.length > 1 ? `${clock.format(series[0].time)} – ${clock.format(series.at(-1).time)}` : "");
  }

  function drawerLive() {
    const row = nodes.get(openId)?.row;
    if (!row) return;
    text("drawer-name",row.name);
    text("drawer-ip",ipFor(row));
    text("drawer-rates",stale ? "Current rates unavailable" : `↑ ${rate(row.upload)}   ↓ ${rate(row.download)}`);
    plot(find("drawer-chart"),samples.get(row.id) || [],+find("map-window").value);
  }

  async function loadPanel(id) {
    panelRequest?.abort();
    panelRequest = new AbortController();
    const request = panelRequest;
    try {
      const response = await fetch(`/devices/${id}?panel=1`,{signal:request.signal,cache:"no-store"});
      if (!response.ok) throw Error(`HTTP ${response.status}`);
      const fragment = new DOMParser().parseFromString(await response.text(),"text/html").querySelector("[data-device-panel]");
      if (!fragment) throw Error("Device details unavailable");
      if (openId === id && panelRequest === request) {
        find("panel-content").replaceChildren(fragment);
        text("panel-feedback","");
        return true;
      }
    } catch (error) {
      if (error.name !== "AbortError" && openId === id) text("panel-feedback",`${error.message}. Use the full device view to retry.`);
    }
    return false;
  }

  async function retainedUsage() {
    const panel = find("drawer-history");
    if (!panel?.open || !openId) return;
    const id = openId;
    const timeWindow = find("drawer-history-window").value;
    text("drawer-history-state","Loading retained data…");
    try {
      const response = await fetch(`/api/traffic?device=${id}&window=${timeWindow}`,{signal:AbortSignal.timeout(4500),cache:"no-store"});
      if (!response.ok) throw Error(`HTTP ${response.status}`);
      const data = await response.json();
      if (id !== openId || timeWindow !== find("drawer-history-window").value) return;
      const buckets = new Map();
      for (const row of data.series) {
        if (!buckets.has(row.bucket)) buckets.set(row.bucket,{time:(row.bucket+data.step/2)*1000,up:0,down:0});
        const point = buckets.get(row.bucket);
        point.up += row.upload_bytes;
        point.down += row.download_bytes;
      }
      const points = [...buckets.values()].sort((a,b)=>a.time-b.time);
      const end = data.end * 1000;
      const start = data.start * 1000;
      const chart = find("drawer-history-chart");
      const max = Math.max(1,...points.map(p=>Math.max(p.up,p.down)));
      const bars = [];
      for (const point of points) {
        const x = Math.max(3,Math.min(471,475*(point.time-start)/(end-start)));
        const width = Math.max(1,Math.min(8,210*data.step/(data.end-data.start)));
        for (const [dir,offset] of [["up",-width],["down",0]]) {
          const height = 88*point[dir]/max;
          bars.push(svg("rect",{class:`retained-bar ${dir}`,x:x+offset,y:90-height,width,height}));
        }
      }
      chart.replaceChildren(...bars);
      const totals = points.reduce((sum,p)=>[sum[0]+p.up,sum[1]+p.down],[0,0]);
      text("drawer-history-state",points.length ? `↑ ${bytes(totals[0])} · ↓ ${bytes(totals[1])} across retained intervals` : "No retained measurements in this range.");
    } catch (error) {
      if (id === openId && timeWindow === find("drawer-history-window").value) text("drawer-history-state",`History unavailable (${error.message}).`);
    }
  }

  function openDevice(id, control) {
    const row = nodes.get(id)?.row;
    if (!row) return;
    openId = id;
    returnFocus = control;
    setPreview(id);
    find("full-device").href = `/devices/${id}`;
    find("drawer-icon").replaceChildren(icon(iconFor(row)));
    find("panel-content").replaceChildren();
    if (find("drawer-history")) {
      find("drawer-history").open = false;
      find("drawer-history-chart").replaceChildren();
      text("drawer-history-state","");
    }
    text("panel-feedback","Loading device details…");
    drawerLive();
    if (!drawer.open) drawer.showModal();
    find("close-drawer").focus();
    loadPanel(id);
  }

  function updateStatus(data) {
    const h = data?.health;
    const warnings = [];
    if (h?.capture_state === "degraded") warnings.push("Capture degraded. Observed totals can undercount.");
    if (h && !h.enforcement_synchronized && h.enforcement_available) warnings.push("Forwarding rules are unconfirmed.");
    if (h?.last_capture_loss) {
      const loss = h.last_capture_loss;
      warnings.push(`Last capture loss: ${loss.dropped_packets} of ${loss.offered_packets} frames at ${clock.format(loss.end * 1000)}.`);
    }
    if (stale) warnings.unshift("Live measurements are unavailable. Showing the last observed devices.");
    const warning = find("map-warning");
    warning.hidden = !warnings.length;
    warning.textContent = warnings.join(" ");
    const active = snapshot?.devices.filter(row=>row.state === "active").length || 0;
    text("map-status",stale ? "Measurements unavailable" : data.replay ? "Replay" : `${active} active on LAN`);
    find("map-dot").className = `status-dot ${warnings.length ? "warning" : "active"}`;
    text("net-up",stale ? "—" : rate(data.upload));
    text("net-down",stale ? "—" : rate(data.download));
    text("net-flows",stale ? "—" : data.flows);
  }

  function keep(queue,point) {
    if (!point) return;
    queue.push(point);
    if (queue.length > sampleLimit) queue.shift();
  }

  async function poll() {
    try {
      const getAlerts = Date.now() >= alertAt;
      const result = await fetch(`/api/live?view=network${getAlerts ? "&alerts=1" : ""}`,{
        cache:"no-store",signal:AbortSignal.timeout(4500),
      });
      if (!result.ok) throw Error(`HTTP ${result.status}`);
      const next = await result.json();
      stale = next.health.capture_state === "unavailable";
      if (getAlerts) {
        alertAt = Date.now()+20000;
        if ("open_alerts" in next) alerts = next.open_alerts;
      }
      const count = alerts && Object.values(alerts).reduce((a,b)=>a+b,0);
      const summary = find("alert-summary");
      summary.replaceChildren(document.createTextNode(count ? `${count} recent open events ` : "Security events "),icon("arrow"));
      const observed = mapSnapshot(snapshot,next);
      const changed = !snapshot || observed.devices.length !== snapshot.devices.length ||
        observed.devices.some(row => !positions[row.id]);
      snapshot = observed;
      if (changed) {
        positions = layout(observed.devices,positions);
        if (autoFit) fit();
        save();
      }
      find("map-fallback").hidden = true;
      if (!stale) {
        latest = next.sampled_at * 1000;
        const append = !next.replay || networkSamples.length === 0;
        if (append) {
          keep(networkSamples,trafficPoint(next,latest,false));
          const tracked = [...next.devices].sort((a,b) => Number(b.id===previewId || b.id===openId)-Number(a.id===previewId || a.id===openId) ||
            b.upload+b.download-a.upload-a.download).slice(0,192);
          const keepIds = new Set(tracked.map(row=>row.id));
          for (const id of samples.keys()) if (!keepIds.has(id)) samples.delete(id);
          for (const row of tracked) {
            if (!samples.has(row.id)) samples.set(row.id,[]);
            keep(samples.get(row.id),trafficPoint(row,latest,false));
          }
        }
      }
      updateStatus(next);
    } catch {
      stale = true;
      updateStatus(snapshot);
    } finally {
      renderNodes();
      history();
      drawerLive();
      setTimeout(poll,document.hidden ? 6500 : 2000);
    }
  }

  function moveDevice(id,x,y) {
    positions[id] = {...positions[id], x:Math.max(-2100,Math.min(2100,x)), y:Math.max(-2100,Math.min(2100,y))};
    position(nodes.get(id),positions[id]);
    autoFit = false;
    save();
  }

  canvas.addEventListener("pointerdown",event => {
    if (event.button !== 0) return;
    clickedAfterDrag = false;
    const node = event.target.closest(".map-node");
    if (node && !arranging) return;
    const id = node ? Number(node.dataset.deviceId) : null;
    drag = {id, pointer:event.pointerId, x:event.clientX,y:event.clientY,
      ox:id ? positions[id].x : view.x, oy:id ? positions[id].y : view.y, moved:false};
  });
  canvas.addEventListener("pointermove",event => {
    if (!drag || drag.pointer !== event.pointerId) return;
    const dx = event.clientX-drag.x, dy = event.clientY-drag.y;
    if (!drag.moved && Math.hypot(dx,dy)<5) return;
    if (!drag.moved) canvas.setPointerCapture(event.pointerId);
    drag.moved = true;
    if (drag.id) moveDevice(drag.id,drag.ox+dx/view.z,drag.oy+dy/view.z);
    else {
      view.x = drag.ox+dx;
      view.y = drag.oy+dy;
      autoFit = false;
      setView();
    }
  });
  function finishDrag() {
    if (!drag) return;
    clickedAfterDrag = drag.moved;
    drag = null;
    save();
  }
  canvas.addEventListener("pointerup",finishDrag);
  canvas.addEventListener("pointercancel",finishDrag);
  canvas.addEventListener("wheel",event=>{
    if (!event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    const rect = canvas.getBoundingClientRect();
    zoom(event.deltaY < 0 ? 1.12 : 1/1.12,event.clientX-rect.left-rect.width/2,event.clientY-rect.top-rect.height/2);
  },{passive:false});
  canvas.addEventListener("keydown",event=>{
    if (event.target !== canvas) return;
    const moves = {ArrowLeft:[32,0],ArrowRight:[-32,0],ArrowUp:[0,32],ArrowDown:[0,-32]};
    if (event.key === "+" || event.key === "=" || event.key === "-") { event.preventDefault(); zoom(event.key === "-" ? 1/1.2 : 1.2); }
    if (moves[event.key]) {
      event.preventDefault();
      view.x += moves[event.key][0];
      view.y += moves[event.key][1];
      autoFit = false;
      setView();
      save();
    }
  });
  root.querySelectorAll("[data-map-zoom]").forEach(button=>button.addEventListener("click",()=>zoom(button.dataset.mapZoom === "1" ? 1.2 : 1/1.2)));
  find("fit").addEventListener("click",()=>{autoFit = true; fit(); save();});
  find("reposition").addEventListener("click",event=>{
    arranging = !arranging;
    canvas.dataset.arranging = String(arranging);
    event.currentTarget.setAttribute("aria-pressed",String(arranging));
  });
  search.addEventListener("input",renderNodes);
  search.addEventListener("keydown",event=>{
    if (event.key === "Enter") {
      event.preventDefault();
      const entry = [...nodes.values()].find(entry=>!entry.button.hidden);
      if (!entry) return;
      const point = positions[entry.row.id];
      const z = Math.max(.9, Math.min(view.z,1.2));
      autoFit = false;
      view = {x:-point.x*z,y:-point.y*z,z};
      setView();
      save();
      entry.button.focus({preventScroll:true});
    }
  });
  find("map-window").addEventListener("change",()=>{history();renderPreview();drawerLive();save();});
  find("open-device").addEventListener("click",event=>openDevice(previewId,event.currentTarget));
  find("close-drawer").addEventListener("click",dismissDrawer);
  drawer.addEventListener("cancel",event=>{
    event.preventDefault();
    dismissDrawer();
  });
  find("drawer-history")?.addEventListener("toggle",retainedUsage);
  find("drawer-history-window")?.addEventListener("change",retainedUsage);
  drawer.addEventListener("close",()=>{
    panelRequest?.abort();
    openId = null;
    returnFocus?.focus({preventScroll:true});
  });
  drawer.addEventListener("submit",async event=>{
    const form = event.target;
    if (form.method !== "post" || !openId) return;
    const target = new URL(form.action,location.href);
    if (target.origin !== location.origin || !target.pathname.startsWith("/devices/")) return;
    event.preventDefault();
    if (form.dataset.submitting) return;
    const id = openId;
    form.dataset.submitting = "true";
    const values = new URLSearchParams(new FormData(form,event.submitter));
    text("panel-feedback","Saving…");
    try {
      const response = await fetch(target.href,{method:"POST",body:values,signal:AbortSignal.timeout(8000)});
      if (openId !== id) return;
      if (!response.ok) throw Error(`Request failed (HTTP ${response.status}). Review the device policy before retrying.`);
      const message = new DOMParser().parseFromString(await response.text(),"text/html").querySelector(".notice.error, .notice.success");
      const refreshed = await loadPanel(id);
      if (openId === id && refreshed) text("panel-feedback",message?.textContent.trim() || "Change saved.");
    } catch (error) {
      if (openId === id) text("panel-feedback",error.message);
    } finally {
      delete form.dataset.submitting;
    }
  });
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(()=>{
    if (fitting || !autoFit || !snapshot) return;
    fitting = true;
    requestAnimationFrame(()=>{fit();fitting = false;});
  }).observe(canvas);
  setInterval(()=>{
    if (!latest) return;
    text("map-measurement",`${stale ? "Stale · " : ""}Last measurement ${clock.format(latest)} · ${Math.max(0,Math.floor((Date.now()-latest)/1000))} s ago`);
  },1000);
  poll();
})();
