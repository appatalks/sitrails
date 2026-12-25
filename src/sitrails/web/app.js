import {createMonitoring} from "./monitoring.js";
import {createAgentGlass} from "./agent-glass.js";
import {initializeWorkspace} from "./workspace.js";
import {createAlerts} from "./alerts.js";
import {createStartupSettings} from "./startup-settings.js";
import {createModelInspection, renderModelEvidence} from "./model-inspection.js";
const $ = (id) => document.getElementById(id);
const SOURCE_NAMES = {pi_session: "Pi", pi_live: "Pi live", copilot_session: "Copilot", copilot_otel: "Copilot Chat (OTLP)", vscode_usage: "VS Code usage metadata", claude_code_session: "Claude Code", codex_session: "Codex", gemini_cli_session: "Gemini CLI", eva_sqlite: "EVA", lmstudio_diagnostics: "LM Studio", gguf_radar: "GGUF Radar", openai_proxy: "Model proxy", recorder: "Recorder"};
const LANES = {input: "Inputs", model: "Models / agents", tool: "Tools", memory: "Memory / artifacts", other: "Recording / other"};
const DETAIL_KINDS = new Set(["capture.payload", "capture.coverage", "assistant.turn_start", "assistant.turn_end", "session.start", "session.resume", "session.idle", "session.shutdown", "usage.session"]);
const state = {
  offset: 0, total: 0, query: "", trail: null, events: [], eventTotal: 0, eventOffset: 0,
  edges: [], selected: null, view: "timeline", history: [], groups: [], groupOffset: 0,
  groupTotal: 0, turn: "", listGeneration: 0, focusGeneration: 0, trailGeneration: 0,
  inspectGeneration: 0, contextAllTime: false, timer: null, settings: null, signature: "",
  focusSignature: "", refreshPending: null, refreshAgain: false,
  section: "trails",
};
const themeMedia = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme(theme = "system") {
  document.documentElement.dataset.theme = theme === "system" ? (themeMedia.matches ? "dark" : "light") : theme;
}
themeMedia.addEventListener("change", () => {
  if (!state.settings || prefs().theme === "system") applyTheme("system");
});
applyTheme();
function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
function error(message) { $("error").textContent = message; $("error").hidden = !message; }
async function api(path, options = {}) {
  const response = await fetch(path, {cache: "no-store", ...options});
  const body = await response.json();
  if (!response.ok) {
    const detail = Array.isArray(body.detail) ? body.detail.map((issue) => issue.msg).join("; ") : body.detail;
    throw new Error(detail || `Request failed (${response.status})`);
  }
  return body;
}
function prefs() { return state.settings.preferences; }
function dateOptions(extra) { return {...extra, ...(prefs().timezone === "utc" ? {timeZone: "UTC"} : {})}; }
function stamp(value) { return new Date(value).toLocaleString(undefined, dateOptions({month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"})); }
function clock(value) { return new Date(value).toLocaleTimeString(undefined, dateOptions({hour: "2-digit", minute: "2-digit", second: "2-digit"})); }
const badge = (status) => node("span", status, `badge ${status}`);
function trailIcon(trail) {
  const sources = (trail.source_types || "").split(",");
  const icons = {
    memory: ["Memory snapshot", "M4 6c0-4 16-4 16 0s-16 4-16 0v6c0 4 16 4 16 0V6M4 12v6c0 4 16 4 16 0v-6"],
    issues: ["Capture issue", "M12 3 2 21h20L12 3ZM12 9v5M12 17v1"],
    copilot: ["Copilot activity", "M5 8h14v12H5ZM12 4v4M10 4h4M8 12v2M16 12v2M9 17h6M2 11v6M22 11v6"],
    eva: ["EVA activity", "M12 4v16M12 5C6 0 2 7 5 10c-5 3-1 10 4 9l3 1M12 5c6-5 10 2 7 5 5 3 1 10-4 9l-3 1M5 10l4 2M19 10l-4 2"],
    inspection: ["Model file inspection", "M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5M12 12l6-6"],
    lmstudio: ["LM Studio activity", "M6 6h12v12H6ZM9 9h6v6H9ZM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"],
    proxy: ["Proxied model call", "M3 7h18l-4-4M21 17H3l4 4M21 7l-4 4M3 17l4-4"],
    tool: ["Tool activity", "M14 6a5 5 0 0 0-6 6l-5 5a3 3 0 0 0 4 4l5-5a5 5 0 0 0 6-6l-4 4-4-4 4-4Z"],
    activity: ["Recorded activity", "M3 4h18v13H9l-6 4V4ZM7 8h10M7 12h7"],
  };
  const kind = ["memory", "issues"].includes(trail.trail_type) ? trail.trail_type :
    sources.some((source) => ["copilot_session", "copilot_otel"].includes(source)) ? "copilot" :
    sources.includes("eva_sqlite") ? "eva" : sources.includes("gguf_radar") ? "inspection" : sources.includes("lmstudio_diagnostics") ? "lmstudio" :
    sources.includes("openai_proxy") ? "proxy" : trail.tool_count > 0 ? "tool" : "activity";
  const [label, path] = icons[kind];
  const tile = node("span", undefined, `trail-icon ${kind}`);
  tile.title = label;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [key, value] of Object.entries({viewBox: "0 0 24 24", role: "img", "aria-label": label,
    fill: "none", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round"})) svg.setAttribute(key, value);
  const shape = document.createElementNS("http://www.w3.org/2000/svg", "path");
  shape.setAttribute("d", path); svg.append(shape); tile.append(svg);
  return tile;
}
function lane(event) {
  if (["user.message", "eva.turn.user", "model.request"].includes(event.kind)) return "input";
  if (event.kind.startsWith("tool.")) return "tool";
  if (/^(eva\.memory|memory|artifact|file)\./.test(event.kind)) return "memory";
  if (/^(model|assistant)\./.test(event.kind) || event.kind === "eva.turn.assistant") return "model";
  return "other";
}
function mobilePanel(name) {
  document.body.dataset.panel = name;
  for (const panel of ["trails", "focus", "inspector"]) $(`mobile-${panel}`).setAttribute("aria-pressed", String(panel === name));
}
function inputTime(value) {
  if (!value) return "";
  const date = new Date(value + (prefs().timezone === "utc" ? "Z" : ""));
  if (Number.isNaN(date.getTime())) throw new Error("Choose a valid date and time");
  return date.toISOString();
}
function displayTimeInput(value) {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - (prefs().timezone === "local" ? date.getTimezoneOffset() * 60000 : 0)).toISOString().slice(0, 16);
}
function windowParams(context = false) {
  if (context && state.contextAllTime) return {after: "", before: ""};
  const relative = $("relative-window").value.trim();
  if (relative) return {after: relative, before: "now"};
  return {after: inputTime($("window-start").value), before: inputTime($("window-end").value)};
}
function eventParams(extra = {}) {
  return {
    q: $("event-query").value.trim(), lane: $("event-lane").value,
    status: $("event-status").value, include_details: String($("show-details").checked),
    order: "time", ...windowParams(true), ...extra,
  };
}
const monitoring = createMonitoring({api, node, windowParams, formatTimestamp: stamp, showTrails(model) {
  const select = $("model-filter");
  if (![...select.options].some((option) => option.value === model)) {const option = node("option", model); option.value = model; select.append(option);}
  select.value = model; state.offset = 0; switchSection("trails").catch((error) => windowError(error));
}});
const agentGlass = createAgentGlass({api, node});
const settingsTabs = ["display", "recording", "updates", "login", "forwarding", "service", "storage"];
let shownPurgeResult = false;
function selectSettingsTab(name) {
  for (const tab of settingsTabs) {
    const selected = tab === name;
    $(`settings-tab-${tab}`).setAttribute("aria-selected", String(selected));
    $(`settings-tab-${tab}`).tabIndex = selected ? 0 : -1;
    $(`settings-panel-${tab}`).hidden = !selected;
  }
  $("settings-form").hidden = !["display", "recording", "updates"].includes(name);
  $("settings-preference-actions").hidden = name === "updates";
  $("login-startup-form").hidden = name !== "login";
  $("startup-form").hidden = !["forwarding", "service"].includes(name);
  $("settings-storage").hidden = name !== "storage";
  $("settings-section").scrollTop = 0;
}
for (const tab of settingsTabs) {
  $(`settings-tab-${tab}`).addEventListener("click", () => selectSettingsTab(tab));
}
document.querySelector(".settings-tabs").addEventListener("keydown", (event) => {
  const index = settingsTabs.findIndex((tab) => document.activeElement === $(`settings-tab-${tab}`));
  if (index < 0) return;
  let next;
  if (event.key === "ArrowRight") next = (index + 1) % settingsTabs.length;
  else if (event.key === "ArrowLeft") next = (index + settingsTabs.length - 1) % settingsTabs.length;
  else if (event.key === "Home") next = 0;
  else if (event.key === "End") next = settingsTabs.length - 1;
  else return;
  event.preventDefault();
  selectSettingsTab(settingsTabs[next]);
  $(`settings-tab-${settingsTabs[next]}`).focus();
});
let handlingStartupInvalid = false;
$("startup-form").addEventListener("invalid", (event) => {
  if (handlingStartupInvalid) return;
  const panel = event.target.closest(".settings-panel");
  if (!panel) return;
  handlingStartupInvalid = true;
  setTimeout(() => {handlingStartupInvalid = false;}, 0);
  selectSettingsTab(panel.id.replace("settings-panel-", ""));
}, true);
const startupSettings = createStartupSettings({api, node, showSettingsTab: selectSettingsTab});
const modelInspection = createModelInspection({api, node, selectedTrail: () => state.trail, async openTrail(id) {
  await switchSection("trails");
  await refreshTrails();
  await selectTrail(id);
}, onRecorded() {refreshTrails().catch((e) => error(e.message));}});
const alerts = createAlerts({api, node, windowParams, formatTimestamp: stamp, async openEvidence(alert) {
  await switchSection("trails");
  await selectTrail(alert.trail_id);
  const event = await api(`/api/events/${alert.event_id}`);
  await locateEvent(event);
  await inspect(event);
}});
function windowError(failure) { error(failure.message); }
async function switchSection(section) {
  if (state.section === "settings" && section !== "settings") {
    startupSettings.close();
    applyTheme(prefs().theme);
  }
  state.section = section; document.body.dataset.section = section;
  if (location.hash !== `#${section}`) location.hash = section;
  $("section-select").value = section;
  for (const name of ["trails", "gguf-radar", "monitoring", "agent-glass", "alerts", "settings"]) $(`nav-${name}`).classList.toggle("active", section === name);
  $("gguf-radar-section").hidden = section !== "gguf-radar";
  $("monitoring-section").hidden = section !== "monitoring";
  $("agent-glass-section").hidden = section !== "agent-glass";
  $("alerts-section").hidden = section !== "alerts";
  $("settings-section").hidden = true;
  if (section === "agent-glass") agentGlass.start(); else agentGlass.stop();
  if (section !== "gguf-radar") modelInspection.stop();
  if (section === "monitoring") await monitoring.refresh(); else if (section === "trails") await refreshTrails();
  else if (section === "gguf-radar") await modelInspection.open();
  else if (section === "alerts") await alerts.refresh();
  else if (section === "settings") await showSettings();
}
window.addEventListener("hashchange", () => {
  const section = location.hash.slice(1) || "trails";
  if (["trails", "gguf-radar", "monitoring", "agent-glass", "alerts", "settings"].includes(section) && section !== state.section) switchSection(section).catch(windowError);
});
async function refreshStatus() {
  const status = await api("/api/status");
  $("app-version").textContent = status.version;
  const active = [];
  if (status.proxy_enabled) active.push("Model proxy");
  if (status.otel?.enabled) active.push("Copilot OTLP");
  if (status.vscode_usage?.enabled) active.push("VS Code usage");
  if (status.copilot?.enabled && status.copilot.files) active.push("Copilot");
  if (status.pi?.enabled && status.pi.files) active.push("Pi");
  if (status.eva?.status === "watching") active.push("EVA");
  if (status.lmstudio?.capturing) active.push("LM Studio");
  $("recording").textContent = status.paused ? "Recording paused" : status.degraded ? "Recording degraded" : status.coverage_gaps > 0 ? "Recording with coverage gaps" : active.length > 1 ? "Recording AI activity" : active[0] === "Copilot" ? "Watching Copilot" : active[0] === "Copilot OTLP" ? "Listening for Copilot OTLP" : status.copilot?.status === "searching" ? "Discovering AI activity" : "Recording";
  $("recording-dot").classList.toggle("offline", status.degraded || status.paused);
  $("content-mode").textContent = status.audit_trails_enabled === false ? "TEMPORARY TRAILS" : status.capture_content ? status.redaction_enabled === false ? "PAYLOADS ON · UNREDACTED" : "PAYLOADS ON · REDACTED" : "METADATA ONLY";
  $("audit-retention-banner").hidden = status.audit_trails_enabled !== false && !status.temporary_retention?.trail_count;
  if (status.temporary_retention) {
    const temporary = status.temporary_retention;
    const used = Math.ceil(temporary.usage_bytes / 104857.6) / 10;
    const limit = temporary.limit_bytes / 1048576;
    const overflow = status.otel?.metrics?.temporary_checkpoints?.overflow || 0;
    $("temporary-retention-status").textContent = `${used} / ${limit} MiB · ${temporary.evicted_trails} evicted · Cleared when the recorder stops${overflow ? ` · Metric checkpoint budget exceeded by ${overflow.toLocaleString()}` : ""}`;
  }
  $("active-total").textContent = status.proxy_enabled ? status.active_requests : status.active_sessions;
  $("activity-label").textContent = status.proxy_enabled ? "Proxy requests in flight" : "Active recorded sessions";
  $("capture-source").textContent = active.join(" + ") || "Waiting / paused";
  $("evidence-mode").textContent = status.proxy_enabled ? "Observed + reported" : "Session-reported";
  $("base-url").hidden = !status.proxy_enabled;
  $("base-url").textContent = `${location.origin}/v1`;
  $("capture-help").textContent = "Continue using your AI clients normally. Select a Trail, focus on a turn, and inspect the evidence.";
  const panel = $("transparency");
  panel.replaceChildren(node("p", status.capture_content ? `${status.redaction_enabled === false ? "Unredacted local" : "Redacted"} payloads enabled · ${Math.round(status.max_body_bytes / 1024)} KiB cap` : "Body capture disabled. Metadata only."));
  if (status.proxy_enabled) panel.append(node("p", `Proxy upstream: ${status.upstream}`));
  if (status.otel?.enabled) {
    panel.append(node("h3", "Copilot OpenTelemetry · local receiver"),
      node("p", `${status.otel.traces.received_spans} spans · ${status.otel.metrics.received_points} metric points received`),
      node("p", `Listening at ${location.origin}. VS Code export must be enabled separately; zero received signals means no OTLP capture has arrived yet.`));
    for (const [signal, counters] of [["Traces", status.otel.traces], ["Metrics", status.otel.metrics]]) {
      if (typeof counters.rejected_batches === "number") {
        panel.append(node("p", `${signal}: ${counters.received_batches} accepted batches · ${counters.rejected_batches} rejected batches`));
        if (counters.last_error) panel.append(node("p", `${signal} last rejection: ${counters.last_error}`, "redacted"));
      }
    }
    const checkpoints = status.otel.metrics.temporary_checkpoints;
    if (checkpoints?.overflow > 0) panel.append(node("p",
      `Temporary metric replay checkpoints exceed the ${checkpoints.limit.toLocaleString()} fingerprint budget by ${checkpoints.overflow.toLocaleString()}. Protected fingerprints are retained; this budget does not block fresh metrics.`, "redacted"));
  } else {
    panel.append(node("p", "Copilot OpenTelemetry receiver disabled at startup."));
  }
  if (status.copilot?.enabled) {
    const collector = status.copilot;
    panel.append(node("h3", collector.mode === "automatic" ? "Automatic Copilot discovery" : "Read-only Copilot collector"),
      node("p", `${collector.status} · ${collector.files} files · ${collector.imported_events} new events`),
      node("p", collector.mode === "automatic" ? "No source selection. No routing changes. Existing eligible history is included." : "No routing changes. The configured source is read-only; saved history is included."));
    if (collector.mode === "automatic") {
      collector.sources.forEach((source) => panel.append(node("p", `${source.directory} · ${source.status}`)));
      const roots = node("details"); roots.append(node("summary", "Discovery locations"));
      collector.search_roots.forEach((root) => roots.append(node("p", root))); panel.append(roots);
    } else panel.append(node("p", collector.directory));
    collector.errors.forEach((message) => panel.append(node("p", message, "redacted")));
    (collector.coverage_warnings || []).forEach((message) => panel.append(node("p", message)));
  }
  if (status.pi?.enabled) {
    const collector = status.pi;
    panel.append(node("h3", "Pi saved sessions · read-only"),
      node("p", `${collector.status} · ${collector.files} files · ${collector.imported_events} new events`),
      node("p", `${collector.root} · ${collector.omitted_entries} unsupported entries omitted`),
      node("p", "Recently active saved sessions are included. Streaming output and independent tool execution are not observed."));
    collector.errors.forEach((message) => panel.append(node("p", message, "redacted")));
  }
  if (status.pi_live?.enabled) {
    const collector = status.pi_live;
    panel.append(node("h3", "Pi live extension"),
      node("p", `${collector.status} · ${collector.accepted_events} events · ${collector.coverage_gaps} gaps`),
      node("p", "Live events are reported by Pi, not independently verified."));
    if (collector.last_error) panel.append(node("p", collector.last_error, "redacted"));
  }
  for (const [key, title] of [["claude_code", "Claude Code saved sessions · read-only"], ["codex", "Codex saved sessions · read-only"], ["gemini_cli", "Gemini CLI saved sessions · read-only"]]) {
    const collector = status[key];
    if (!collector?.enabled) continue;
    panel.append(node("h3", title),
      node("p", `${collector.status} · ${collector.files} files · ${collector.imported_events} new events`),
      node("p", `${collector.omitted_entries} unsupported entries omitted. Recently active saved transcripts are included; tool reports are the CLI's own record, not independent execution verification.`));
    collector.errors.forEach((message) => panel.append(node("p", message, "redacted")));
  }
  if (status.mcp_inventory?.enabled) {
    const inventory = status.mcp_inventory;
    panel.append(node("h3", "MCP server inventory · configuration only"),
      node("p", `${inventory.status} · ${inventory.servers.length} configured servers (limit ${inventory.limit})`),
      node("p", inventory.scope));
    for (const server of inventory.servers) {
      panel.append(node("p", `${server.name} · ${server.transport} · ${server.source}` +
        (typeof server.command === "string" ? ` · ${server.command}` : "") +
        (typeof server.url_host === "string" ? ` · ${server.url_host}` : "")));
    }
    inventory.errors.forEach((message) => panel.append(node("p", message, "redacted")));
  }
  if (status.vscode_usage?.enabled) {
    panel.append(node("h3", "VS Code numeric usage · read-only"),
      node("p", `${status.vscode_usage.status} · ${status.vscode_usage.databases} usage databases · ${status.vscode_usage.imported_events} new receipts`),
      node("p", status.vscode_usage.scope));
    status.vscode_usage.errors.forEach((message) => panel.append(node("p", message, "redacted")));
  }
  if (status.eva?.enabled) {
    panel.append(node("h3", "EVA · read-only"), node("p", `${status.eva.status} · ${status.eva.database}`), node("p", status.eva.scope), node("p", status.eva.history));
    status.eva.errors.forEach((message) => panel.append(node("p", message, "redacted")));
  }
  const gaps = status.lmstudio?.enabled ? status.lmstudio.detected_endpoints.filter((endpoint) => !endpoint.capturing) : [];
  if (status.lmstudio?.enabled) {
    const sourceStatus = status.lmstudio.status === "not_monitoring" ? "Not monitoring" : status.lmstudio.status;
    panel.append(node("h3", "LM Studio diagnostics"), node("p", `${sourceStatus} · ${status.lmstudio.imported_events} records · ${status.lmstudio.dropped_records} gaps`), node("p", status.lmstudio.limitations));
    status.lmstudio.errors.forEach((message) => panel.append(node("p", message, status.lmstudio.status === "not_monitoring" ? undefined : "redacted")));
  }
  $("coverage-gap").hidden = !gaps.length;
  const endpointStatuses = {available: "available, traffic not captured", authentication_required: "authentication required", probe_failed: "discovery probe failed"};
  $("coverage-gap").replaceChildren(node("h3", "Local model endpoints"), ...gaps.map((endpoint) => node("p", `${endpoint.endpoint} — Not monitoring (${endpointStatuses[endpoint.status] || endpoint.status}).`)));
  for (const [title, list] of [["Observing", status.observing], ["Not observing", status.not_observing], ["Not persisted", status.not_persisted]]) {
    panel.append(node("strong", title));
    const ul = node("ul", undefined, "disclosure-list"); list.forEach((item) => ul.append(node("li", item))); panel.append(ul);
  }
  panel.append(node("p", status.privacy_notice));
}
async function refreshFacets() {
  const data = await api("/api/trails/facets");
  monitoring.setSources(data.sources);
  if (document.activeElement?.tagName === "SELECT") return;
  for (const [id, key, label] of [["source-filter", "sources", "All sources"], ["model-filter", "models", "All models"], ["agent-filter", "agents", "All agents"]]) {
    const select = $(id), chosen = select.value, values = [...data[key]];
    if (chosen && !values.includes(chosen)) values.push(chosen);
    const first = node("option", label); first.value = ""; select.replaceChildren(first);
    for (const value of values) {const option = node("option", key === "sources" ? SOURCE_NAMES[value] || value : value); option.value = value; select.append(option);}
    select.value = chosen;
  }
  $("facet-notice").hidden = !data.truncated;
}
async function refreshTrails() {
  const generation = ++state.listGeneration;
  const [sort, order] = $("sort-trails").value.split(":");
  const query = new URLSearchParams({q: state.query, limit: 25, offset: state.offset, sort, order,
    source: $("source-filter").value, status: $("status-filter").value, trail_type: $("type-filter").value,
    model: $("model-filter").value, agent: $("agent-filter").value, ...windowParams()});
  const data = await api(`/api/trails?${query}`);
  if (generation !== state.listGeneration) return;
  state.total = data.total;
  $("trail-total").textContent = data.total;
  $("list-count").textContent = `${data.total ? state.offset + 1 : 0}–${state.offset + data.items.length} / ${data.total}`;
  $("previous").disabled = state.offset === 0; $("next").disabled = state.offset + 25 >= data.total;
  $("selection-note").hidden = !state.trail || data.items.some((trail) => trail.trail_id === state.trail.trail_id);
  const list = $("trails"), scroll = list.scrollTop;
  list.replaceChildren();
  if (!data.items.length) list.append(node("div", "No matching Trails. Reset filters or adjust the time window.", "empty-list"));
  for (const trail of data.items) {
    const card = node("button", undefined, `trail-card${state.trail?.trail_id === trail.trail_id ? " selected" : ""}`);
    card.setAttribute("aria-label", `Inspect Trail: ${trail.display_name}`);
    const top = node("div", undefined, "trail-card-top"), title = node("span", trail.display_name, "trail-title");
    const heading = node("div", undefined, "trail-card-heading");
    title.title = trail.display_name; heading.append(trailIcon(trail), title);
    top.append(heading, badge(trail.status));
    const source = (trail.source_types || "").split(",").map((kind) => SOURCE_NAMES[kind] || kind).join(" + ");
    const meta = node("div", undefined, "trail-meta"); meta.append(node("span", stamp(trail.last_activity)), node("span", `${trail.event_count} records`));
    const retention = trail.retention === "mixed" ? "Saved + temporary" : trail.retention === "temporary" ? "Temporary" : "Saved";
    card.append(top, node("div", `${source} · ${trail.trail_type} · ${retention}`, "trail-source"), node("div", `${trail.agent} · ${trail.model} · ${(trail.source_types || "").split(",").includes("gguf_radar") ? "Local file inspection" : trail.capture_mode === "session" ? "Session-reported" : "Proxy-observed"}`, "trail-agent"), meta);
    card.addEventListener("click", () => selectTrail(trail.trail_id).catch((e) => error(e.message)));
    list.append(card);
  }
  list.scrollTop = scroll;
}
async function selectTrail(id, remember = true) {
  const generation = ++state.trailGeneration;
  const trail = await api(`/api/trails/${id}`);
  if (generation !== state.trailGeneration) return;
  if (remember && state.trail && state.trail.trail_id !== id) state.history.push({id: state.trail.trail_id, turn: state.turn, offset: state.eventOffset});
  const changed = state.trail?.trail_id !== id;
  state.trail = trail;
  if (changed) {
    state.selected = null; state.eventOffset = 0; state.turn = ""; state.groupOffset = 0; state.contextAllTime = false; state.signature = "";
    $("event-query").value = ""; $("event-lane").value = ""; $("event-status").value = "";
    $("inspector-content").className = "muted inspector-placeholder";
    $("inspector-content").textContent = "Select an event or activity card to inspect it.";
  }
  renderTrail();
  await loadFocus();
  await refreshTrails();
  mobilePanel("focus");
}
function renderTrail() {
  const trail = state.trail;
  $("empty-detail").hidden = true; $("trail-detail").hidden = false;
  $("detail-title").textContent = trail.display_name; $("detail-id").textContent = trail.trail_id;
  $("back-trail").hidden = !state.history.length;
  $("export").href = `/api/trails/${trail.trail_id}/export`;
  $("export").setAttribute("download", `sitrails-${trail.trail_id}.json`);
  const origin = $("name-origin"); origin.replaceChildren();
  if (trail.title_event_id) {
    const button = node("button", trail.title_kind === "memory" ? "Name from recorded memory" : trail.title_kind === "inspection" ? "Name from the inspected file" : "Name from the first recorded input");
    button.addEventListener("click", () => openEvent(trail.title_event_id).catch((e) => error(e.message))); origin.append(button);
  }
  origin.append(node("span", ` · ${trail.model}`));
  const retention = trail.retention === "mixed" ? "Saved + temporary" : trail.retention === "temporary" ? "Temporary" : "Saved";
  $("detail-summary").replaceChildren(badge(trail.status), node("span", retention), node("span", `${trail.request_count} requests`), node("span", `${trail.event_count} evidence records`), node("span", trail.tokens === null ? "Usage unavailable" : `${trail.tokens} reported tokens`));
}
function renderTurns() {
  const select = $("turn-select"), chosen = state.turn;
  select.replaceChildren(node("option", "All turns")); select.firstChild.value = "";
  state.groups.forEach((group, index) => {
    const label = `${group.turn_key === "sequence:0" ? "Prelude" : `Turn ${state.groupOffset + index + 1}`} · ${clock(group.started_at)} · ${group.event_count} records`;
    const option = node("option", label); option.value = group.turn_key; select.append(option);
  });
  if (chosen && !state.groups.some((group) => group.turn_key === chosen)) {
    const option = node("option", "Selected turn (outside this turn page)"); option.value = chosen; select.append(option);
  }
  select.value = chosen;
  $("turn-page-previous").disabled = state.groupOffset === 0;
  $("turn-page-next").disabled = state.groupOffset + 100 >= state.groupTotal;
}
function focusSignature(trail = state.trail, options = eventParams()) {
  return JSON.stringify([trail, options, state.view, state.turn, state.eventOffset, state.groupOffset]);
}
async function loadFocus(extra = {}) {
  if (!state.trail) return;
  const generation = ++state.focusGeneration, trail = state.trail, id = trail.trail_id;
  const options = eventParams();
  const groups = await api(`/api/trails/${id}/turns?${new URLSearchParams({...options, limit: 100, offset: state.groupOffset})}`);
  if (generation !== state.focusGeneration) return;
  state.groups = groups.items; state.groupTotal = groups.total;
  if (state.view === "graph" && !state.turn && state.groups.length) state.turn = state.groups[0].turn_key;
  renderTurns();
  const query = new URLSearchParams({...options, turn: state.turn, limit: prefs().event_page_size, offset: state.eventOffset, ...extra});
  const page = await api(`/api/trails/${id}/events?${query}`);
  if (generation !== state.focusGeneration) return;
  state.events = page.items; state.eventTotal = page.total; state.eventOffset = page.offset;
  state.edges = page.items.length ? await api(`/api/trails/${id}/relationships?ids=${page.items.map((event) => event.event_id).join(",")}`) : [];
  if (generation !== state.focusGeneration) return;
  state.focusSignature = focusSignature(trail, options);
  $("focus-description").textContent = state.contextAllTime ? "Context view: all times. Trail-list time filters are unchanged." : state.turn ? (state.turn.startsWith("sequence:") ? "Chronological display grouping — not proof of causation." : "Aligned by a source-reported request / turn identity.") : "Bounded chronological page. Choose a turn, activity type, error, or time to focus.";
  if (extra.locate && page.located_index === null) $("focus-description").textContent = "The linked event is outside these focus filters. Use Locate in the inspector to open its full context.";
  renderEvents();
}
function highlight() {
  const related = new Set(state.edges.filter((edge) => edge.source_event_id === state.selected || edge.target_event_id === state.selected).flatMap((edge) => [edge.source_event_id, edge.target_event_id]));
  document.querySelectorAll("[data-event-id]").forEach((element) => {
    element.classList.toggle("selected", element.dataset.eventId === state.selected);
    element.classList.toggle("related", related.has(element.dataset.eventId) && element.dataset.eventId !== state.selected);
  });
}
function renderEvents() {
  const signature = JSON.stringify([state.view, state.eventOffset, state.events.map((event) => event.event_id)]);
  if (signature !== state.signature) {
    state.signature = signature;
    const timeline = $("timeline"); timeline.replaceChildren();
    if (!state.events.length) timeline.append(node("p", "No events match this focus. Change the search, turn, activity type, or time window.", "notice"));
    state.events.forEach((event, index) => {
      const step = node("div", undefined, "event-step");
      const button = node("button", undefined, "event-button"); button.dataset.eventId = event.event_id;
      button.append(node("span", event.subject, "event-title"));
      const info = node("span", undefined, "event-info");
      info.append(node("span", clock(event.timestamp)), node("span", LANES[lane(event)]), node("span", event.evidence.type, "evidence"));
      if (event.status === "error") info.append(badge("error"));
      button.append(info); button.addEventListener("click", () => inspect(event).catch((e) => error(e.message)));
      step.append(node("span", String(state.eventOffset + index + 1), "step-number"), node("span", lane(event) === "tool" ? "↗" : "·", `step-icon ${event.status}`), button);
      timeline.append(step);
    });
    renderGraph();
  }
  $("timeline").hidden = state.view !== "timeline"; $("graph").hidden = state.view !== "graph";
  for (const view of ["timeline", "graph"]) $(`${view}-tab`).setAttribute("aria-selected", String(state.view === view));
  const start = state.eventTotal ? state.eventOffset + 1 : 0;
  $("event-range").textContent = `${start}–${state.eventOffset + state.events.length} / ${state.eventTotal}`;
  $("event-first").disabled = $("event-previous").disabled = state.eventOffset === 0;
  $("event-next").disabled = $("event-last").disabled = state.eventOffset + prefs().event_page_size >= state.eventTotal;
  $("event-jump").max = Math.max(1, state.eventTotal);
  highlight();
}
function renderGraph() {
  const graph = $("graph"); graph.replaceChildren();
  const board = node("div", undefined, "activity-board");
  for (const [key, label] of [["input", "Inputs"], ["model", "Model / agent"], ["tool", "Tools"], ["memory", "Memory / artifacts / other"]]) {
    const column = node("section", undefined, "activity-column");
    const events = state.events.filter((event) => lane(event) === key || (key === "memory" && lane(event) === "other"));
    column.append(node("h3", `${label} · ${events.length}`));
    const stack = node("div", undefined, "activity-stack");
    if (!events.length) stack.append(node("p", "No event in this filtered page", "lane-empty"));
    events.forEach((event) => {
      const card = node("button", undefined, `graph-node ${event.status}`); card.dataset.eventId = event.event_id;
      card.setAttribute("aria-label", event.subject);
      card.append(node("strong", event.subject), node("span", `${clock(event.timestamp)} · ${event.evidence.type}`), node("code", event.kind));
      card.addEventListener("click", () => inspect(event).catch((e) => error(e.message))); stack.append(card);
    });
    column.append(stack); board.append(column);
  }
  graph.append(board);
}
async function openEvent(id) {
  const event = await api(`/api/events/${id}`);
  if (event.trail_id !== state.trail?.trail_id) await selectTrail(event.trail_id);
  await inspect(event);
}
async function locateEvent(event) {
  state.contextAllTime = true; state.turn = ""; state.groupOffset = 0; state.eventOffset = 0;
  $("event-query").value = ""; $("event-lane").value = ""; $("event-status").value = "";
  if (DETAIL_KINDS.has(event.kind)) $("show-details").checked = true;
  await loadFocus({locate: event.event_id}); mobilePanel("focus");
  document.querySelector(`[data-event-id="${event.event_id}"]`)?.scrollIntoView({block: "nearest"});
}
async function inspect(event) {
  const generation = ++state.inspectGeneration;
  state.selected = event.event_id; highlight(); mobilePanel("inspector");
  const panel = $("inspector-content"); panel.className = "inspector-body"; panel.replaceChildren(node("h3", event.subject), badge(event.status));
  const locate = node("button", "Locate this step", "button secondary");
  locate.addEventListener("click", () => locateEvent(event).catch((e) => error(e.message))); panel.append(locate);
  const fields = {Kind: event.kind, Source: event.source.name, Actor: event.actor.name, Time: `${stamp(event.timestamp)} (${prefs().timezone})`, Evidence: `${event.evidence.type} · ${Math.round(event.evidence.confidence * 100)}%`, "Source location": event.source.instance};
  const dl = node("dl"); Object.entries(fields).forEach(([key, value]) => dl.append(node("dt", key), node("dd", value))); panel.append(dl);
  if (Object.keys(event.redactions).length) panel.append(node("div", `${event.attributes?.local_redaction === "disabled" ? "Detected; local content retained unredacted" : "Filtered before storage"}: ${Object.entries(event.redactions).map(([key, value]) => `${key}: ${value}`).join(" · ")}`, "redacted"));
  panel.append(node("h3", "Follow evidence"));
  const links = node("div", undefined, "evidence-links"); panel.append(links);
  const edges = await api(`/api/trails/${event.trail_id}/relationships?ids=${event.event_id}`);
  if (generation !== state.inspectGeneration) return;
  if (!edges.length) links.append(node("p", "No recorded relationship", "muted"));
  for (const edge of edges) {
    const outgoing = edge.source_event_id === event.event_id, otherId = outgoing ? edge.target_event_id : edge.source_event_id;
    const other = state.events.find((item) => item.event_id === otherId);
    const labels = {derived_from: ["See origin", "See derived evidence"], caused_by: ["See preceding request", "See resulting activity"], references: ["See related evidence", "See related evidence"], followed_by: ["See adjacent step", "See adjacent step"]};
    const label = labels[edge.kind]?.[outgoing ? 0 : 1] || edge.kind.replaceAll("_", " ");
    const button = node("button", `${label} · ${other?.subject || "Open linked event"}`, "button secondary");
    button.title = `${edge.kind} · ${edge.evidence.type}`; button.addEventListener("click", () => openEvent(otherId).catch((e) => error(e.message))); links.append(button);
  }
  const metadata = node("details"); metadata.append(node("summary", "Source IDs and metadata"), node("pre", JSON.stringify({event_id: event.event_id, trace_id: event.trace_id, parent_span_id: event.parent_span_id, attributes: event.attributes}, null, 2))); panel.append(metadata);
  const payloadHeading = node("h3", "Sanitized payload"); panel.append(payloadHeading);
  const body = node("pre", "Loading evidence…"); panel.append(body);
  try {
    const evidence = event.payload_ref ? {payload_ref: event.payload_ref, redaction_enabled: event.attributes?.local_redaction !== "disabled"} : await api(`/api/events/${event.event_id}/payload`);
    if (generation !== state.inspectGeneration) return;
    payloadHeading.textContent = evidence.redaction_enabled === false ? "Unredacted local payload" : "Sanitized payload";
    if (evidence.recovered) panel.insertBefore(node("p", "Payload recovered from source evidence; original metadata is preserved.", "notice"), body);
    if (evidence.redactions && Object.keys(evidence.redactions).length) panel.insertBefore(node("div", `${evidence.redaction_enabled === false ? "Detected; local content retained unredacted" : "Filtered before storage"}: ${Object.entries(evidence.redactions).map(([key, value]) => `${key}: ${value}`).join(" · ")}`, "redacted"), body);
    const payload = evidence.payload_ref ? await api(`/api/objects/${evidence.payload_ref}`) : null;
    if (generation !== state.inspectGeneration) return;
    if (!evidence.payload_ref) body.textContent = `No body stored (${event.attributes.capture || "not supplied by source"}).`;
    else body.textContent = JSON.stringify(payload, null, 2);
    if (event.kind === "inspection.model_file" && ["SUSPICIOUS", "MALICIOUS"].includes(event.attributes?.verdict)) {
      const summary = node("section", undefined, "model-inspection-evidence-summary");
      renderModelEvidence(summary, event, evidence, payload, node);
      panel.insertBefore(summary, payloadHeading);
    }
  } catch (e) {if (generation === state.inspectGeneration) body.textContent = `Evidence unavailable: ${e.message}`;}
}
function scheduleRefresh() {
  if (state.timer) clearInterval(state.timer);
  state.timer = prefs().refresh_seconds ? setInterval(() => {
    if (!document.hidden && state.section !== "settings") return refresh(true).catch((e) => error(e.message));
  }, prefs().refresh_seconds * 1000) : null;
}
function refresh(automatic = false) {
  if (state.refreshPending) {
    if (!automatic) state.refreshAgain = true;
    return state.refreshPending;
  }
  state.refreshPending = (async () => {
    do {
      state.refreshAgain = false;
      await refreshNow(automatic);
      automatic = false;
    } while (state.refreshAgain);
  })().finally(() => {state.refreshPending = null;});
  return state.refreshPending;
}
async function refreshNow(automatic) {
  if (state.section === "settings") {
    await refreshStatus(); return;
  }
  if (state.section === "alerts") {
    await Promise.all([refreshStatus(), alerts.refresh()]); return;
  }
  if (state.section === "monitoring") {
    await Promise.all([refreshStatus(), refreshFacets(), monitoring.refresh()]); return;
  }
  await Promise.all([refreshStatus(), refreshTrails(), refreshFacets()]);
  if (state.trail) {
    const id = state.trail.trail_id, generation = state.trailGeneration;
    const trail = await api(`/api/trails/${id}`);
    if (generation !== state.trailGeneration || state.trail?.trail_id !== id) return;
    state.trail = trail; renderTrail();
    if (!automatic || state.focusSignature !== focusSignature() || $("relative-window").value.trim()) await loadFocus();
  }
  error("");
}
async function applyWindow() {
  state.offset = 0; state.eventOffset = 0; state.turn = ""; state.groupOffset = 0; state.contextAllTime = false; state.signature = "";
  const bounds = windowParams();
  $("time-window-label").textContent = $("relative-window").value.trim() ? `Rolling ${$("relative-window").value.trim()} · ${prefs().timezone} display` : bounds.after || bounds.before ? `Custom window · ${prefs().timezone} display` : `All recorded times · ${prefs().timezone} display`;
  if (state.section === "monitoring") await monitoring.refresh();
  else if (state.section === "alerts") await alerts.refresh(true);
  else {await refreshTrails(); if (state.trail) await loadFocus();}
  error("");
}
async function showSettings() {
  $("forwarding-health").textContent = "Checking forwarding status...";
  state.settings = await api("/api/settings");
  const preferences = prefs();
  for (const [id, key] of [["setting-audit-trails", "audit_trails_enabled"], ["setting-redaction", "redaction_enabled"], ["setting-payloads", "capture_content"], ["setting-copilot", "copilot_enabled"], ["setting-pi", "pi_enabled"], ["setting-pi-reasoning", "capture_pi_reasoning"], ["setting-claude-code", "claude_code_enabled"], ["setting-codex", "codex_enabled"], ["setting-gemini-cli", "gemini_cli_enabled"], ["setting-mcp-inventory", "mcp_inventory_enabled"], ["setting-vscode-usage", "vscode_usage_enabled"], ["setting-copilot-reasoning", "capture_copilot_reasoning"], ["setting-eva", "eva_enabled"], ["setting-lmstudio", "lmstudio_enabled"]]) {
    $(id).checked = preferences[key];
    $(id).disabled = !state.settings.capabilities[key] || (["capture_copilot_reasoning", "capture_pi_reasoning"].includes(key) && !preferences.capture_content);
  }
  $("setting-experimental-secret-detection").checked = preferences.experimental_secret_detection_enabled === true;
  $("setting-experimental-secret-detection").disabled = state.settings.capabilities?.experimental_secret_detection_enabled !== true;
  $("setting-outbound-policy").checked = preferences.outbound_policy_enabled === true;
  $("setting-approved-origins").value = (preferences.approved_request_origins || []).join("\n");
  $("setting-workspace-roots").value = (preferences.workspace_roots || []).join("\n");
  $("setting-http-tools").value = JSON.stringify(preferences.http_tool_mappings || [], null, 2);
  $("setting-refresh").value = preferences.refresh_seconds; $("setting-page-size").value = preferences.event_page_size;
  $("setting-retention").value = preferences.retention_days ?? 0;
  $("setting-temporary-retention").value = preferences.temporary_retention_mib ?? 256;
  $("setting-timezone").value = preferences.timezone; $("setting-theme").value = preferences.theme;
  $("setting-view").value = preferences.default_view;
  $("setting-window").value = preferences.default_window; $("setting-details").checked = preferences.show_details;
  $("setting-alert-notifications").checked = preferences.alert_notifications_enabled;
  $("settings-fixed").textContent = `Recorder port ${state.settings.fixed.port} · Proxy ${state.settings.fixed.proxy_enabled ? "configured at startup" : "disabled"} · OTLP receiver ${state.settings.fixed.otel_enabled ? "enabled" : "disabled at startup"}`;
  startupSettings.load(state.settings.startup);
  $("settings-version").textContent = `Running Sitrails ${$("app-version").textContent}`;
  $("settings-error").hidden = true; $("settings-saved").hidden = true;
  if (state.section !== "settings") return;
  if (state.settings.startup.purge_result && !shownPurgeResult) {
    selectSettingsTab("storage");
    shownPurgeResult = true;
  }
  $("settings-section").hidden = false;
  $("settings-title").focus({preventScroll: true});
}
function bind(id, action) { $(id).addEventListener("click", () => Promise.resolve().then(action).catch((e) => error(e.message))); }
function resetTrailFilters() {
  state.query = ""; $("query").value = ""; $("search-preset").value = "";
  for (const id of ["source-filter", "status-filter", "type-filter", "model-filter", "agent-filter"]) $(id).value = "";
  $("sort-trails").value = "recent:desc"; $("relative-window").value = ""; $("window-start").value = ""; $("window-end").value = "";
}
$("search-form").addEventListener("submit", (event) => {
  event.preventDefault(); state.query = $("query").value; state.offset = 0;
  $("search-preset").value = state.query;
  refreshTrails().then(() => error("")).catch((e) => error(e.message));
});
$("query").addEventListener("input", () => {$("search-preset").value = $("query").value;});
$("search-preset").addEventListener("change", () => {
  const query = $("search-preset").value;
  if (!query) return;
  resetTrailFilters();
  state.query = query; $("query").value = query; $("search-preset").value = query;
  applyWindow().catch((e) => error(e.message));
});
for (const id of ["source-filter", "status-filter", "type-filter", "sort-trails", "model-filter", "agent-filter"]) $(id).addEventListener("change", () => {state.offset = 0; refreshTrails().catch((e) => error(e.message));});
bind("previous", () => {state.offset = Math.max(0, state.offset - 25); return refreshTrails();});
bind("next", () => {state.offset += 25; return refreshTrails();});
bind("refresh", refresh);
bind("reset-filters", async () => {
  resetTrailFilters(); await applyWindow();
});
$("window-form").addEventListener("submit", (event) => {event.preventDefault(); applyWindow().catch((e) => error(e.message));});
document.querySelectorAll("[data-window]").forEach((button) => button.addEventListener("click", () => {$("relative-window").value = button.dataset.window; $("window-start").value = ""; $("window-end").value = ""; applyWindow().catch((e) => error(e.message));}));
for (const id of ["window-start", "window-end"]) $(id).addEventListener("input", () => {$("relative-window").value = "";});
$("relative-window").addEventListener("input", () => {$("window-start").value = ""; $("window-end").value = "";});
$("event-search").addEventListener("submit", (event) => {event.preventDefault(); state.eventOffset = 0; state.turn = ""; state.groupOffset = 0; loadFocus().catch((e) => error(e.message));});
for (const id of ["event-lane", "event-status", "show-details"]) $(id).addEventListener("change", () => {state.eventOffset = 0; state.signature = ""; loadFocus().catch((e) => error(e.message));});
$("turn-select").addEventListener("change", () => {state.turn = $("turn-select").value; state.eventOffset = 0; loadFocus().catch((e) => error(e.message));});
for (const [id, direction] of [["turn-page-previous", -1], ["turn-page-next", 1]]) bind(id, () => {state.groupOffset = Math.max(0, state.groupOffset + direction * 100); state.turn = ""; state.eventOffset = 0; return loadFocus();});
for (const [id, offset] of [["event-first", () => 0], ["event-previous", () => Math.max(0, state.eventOffset - prefs().event_page_size)], ["event-next", () => state.eventOffset + prefs().event_page_size], ["event-last", () => Math.floor(Math.max(0, state.eventTotal - 1) / prefs().event_page_size) * prefs().event_page_size]]) bind(id, () => {state.eventOffset = offset(); return loadFocus();});
$("event-jump-form").addEventListener("submit", (event) => {event.preventDefault(); const number = Number($("event-jump").value); if (!Number.isInteger(number) || number < 1 || number > state.eventTotal) return error("Choose an event number in the current result range"); state.eventOffset = Math.floor((number - 1) / prefs().event_page_size) * prefs().event_page_size; loadFocus().catch((e) => error(e.message));});
$("event-time-form").addEventListener("submit", (event) => {event.preventDefault(); try {const at = inputTime($("event-time").value); if (!at) return error("Choose a time to jump to"); loadFocus({at}).catch((e) => error(e.message));} catch (e) {error(e.message);}});
for (const view of ["timeline", "graph"]) bind(`${view}-tab`, () => {state.view = view; state.signature = ""; state.eventOffset = 0; return loadFocus();});
bind("back-trail", async () => {const previous = state.history.pop(); if (previous) {await selectTrail(previous.id, false); state.turn = previous.turn; state.eventOffset = previous.offset; await loadFocus();}});
for (const panel of ["trails", "focus", "inspector"]) bind(`mobile-${panel}`, () => mobilePanel(panel));
bind("settings-open", () => switchSection("settings")); bind("nav-settings", () => switchSection("settings"));
bind("settings-close", () => switchSection("trails"));
$("settings-recording-link").addEventListener("click", (event) => {
  event.preventDefault();
  switchSection("settings").then(() => selectSettingsTab("recording")).catch(windowError);
});
bind("settings-check-updates", async () => {
  const button = $("settings-check-updates"), result = $("settings-update-result");
  button.disabled = true;
  result.className = "";
  result.textContent = "Checking GitHub for updates...";
  try {
    const check = await api("/api/updates/check", {method: "POST"});
    const message = check.status === "update_available"
      ? `Sitrails ${check.latest_version} is available (running ${check.current_version}).`
      : check.status === "ahead"
        ? `Running ${check.current_version}, which is newer than the latest stable release ${check.latest_version}.`
        : `Sitrails ${check.current_version} is up to date.`;
    result.replaceChildren(node("p", message));
    const link = node("a", `View release ${check.latest_version}`, "button secondary");
    link.href = check.release_url; link.target = "_blank"; link.rel = "noopener noreferrer";
    result.append(link);
    if (check.status === "update_available") {
      const instruction = node("p", "To install, run ");
      instruction.append(node("code", check.update_command), node("span", ", then restart Sitrails and refresh the browser."));
      result.append(instruction);
    }
  } catch (failure) {
    result.className = "redacted";
    result.textContent = `Update check failed: ${failure.message}. Try again when GitHub is reachable.`;
  } finally {
    button.disabled = false;
  }
});
bind("nav-trails", () => switchSection("trails")); bind("nav-monitoring", () => switchSection("monitoring"));
bind("nav-agent-glass", () => switchSection("agent-glass"));
bind("nav-gguf-radar", () => switchSection("gguf-radar"));
bind("nav-alerts", () => switchSection("alerts"));
$("section-select").addEventListener("change", () => switchSection($("section-select").value).catch((failure) => error(failure.message)));
$("setting-theme").addEventListener("change", () => applyTheme($("setting-theme").value));
$("setting-payloads").addEventListener("change", () => {
  for (const [id, key] of [["setting-copilot-reasoning", "capture_copilot_reasoning"], ["setting-pi-reasoning", "capture_pi_reasoning"]]) {
    const reasoning = $(id);
    if (!$("setting-payloads").checked) reasoning.checked = false;
    reasoning.disabled = !$("setting-payloads").checked || !state.settings.capabilities[key];
  }
});
$("settings-form").addEventListener("submit", async (event) => {
  event.preventDefault(); $("settings-save").disabled = true;
  const preferences = {
    audit_trails_enabled: $("setting-audit-trails").checked,
    temporary_retention_mib: Number($("setting-temporary-retention").value),
    redaction_enabled: $("setting-redaction").checked,
    retention_days: Number($("setting-retention").value),
    capture_content: $("setting-payloads").checked, copilot_enabled: $("setting-copilot").checked,
    pi_enabled: $("setting-pi").checked,
    claude_code_enabled: $("setting-claude-code").checked,
    codex_enabled: $("setting-codex").checked,
    gemini_cli_enabled: $("setting-gemini-cli").checked,
    mcp_inventory_enabled: $("setting-mcp-inventory").checked,
    capture_pi_reasoning: $("setting-pi-reasoning").checked,
    vscode_usage_enabled: $("setting-vscode-usage").checked,
    capture_copilot_reasoning: $("setting-copilot-reasoning").checked,
    eva_enabled: $("setting-eva").checked, lmstudio_enabled: $("setting-lmstudio").checked,
    refresh_seconds: Number($("setting-refresh").value), event_page_size: Number($("setting-page-size").value),
    timezone: $("setting-timezone").value, theme: $("setting-theme").value,
    default_view: $("setting-view").value,
    default_window: $("setting-window").value.trim(), show_details: $("setting-details").checked,
    alert_notifications_enabled: $("setting-alert-notifications").checked,
  };
  if (state.settings.capabilities?.experimental_secret_detection_enabled === true) {
    preferences.experimental_secret_detection_enabled = $("setting-experimental-secret-detection").checked;
  }
  try {
    preferences.outbound_policy_enabled = $("setting-outbound-policy").checked;
    preferences.approved_request_origins = $("setting-approved-origins").value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
    preferences.workspace_roots = $("setting-workspace-roots").value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
    preferences.http_tool_mappings = JSON.parse($("setting-http-tools").value || "[]");
    const previousWindow = prefs().default_window;
    const previousZone = prefs().timezone;
    const preservedTimes = ["window-start", "window-end", "event-time"].map((id) => [id, inputTime($(id).value)]);
    state.settings = await api("/api/settings", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify(preferences)});
    state.eventOffset = 0; state.view = prefs().default_view; state.signature = "";
    applyTheme(prefs().theme);
    $("show-details").checked = prefs().show_details; scheduleRefresh(); $("settings-saved").hidden = false;
    if (previousZone !== prefs().timezone) preservedTimes.forEach(([id, value]) => {$(id).value = displayTimeInput(value);});
    if (previousWindow !== prefs().default_window) {
      $("relative-window").value = prefs().default_window; $("window-start").value = ""; $("window-end").value = "";
      state.offset = 0; state.turn = ""; state.groupOffset = 0; state.contextAllTime = false;
    }
    await refresh();
  } catch (e) {$("settings-error").textContent = e.message; $("settings-error").hidden = false;}
  finally {$("settings-save").disabled = false;}
});
try {
  state.settings = await api("/api/settings"); state.view = prefs().default_view;
  applyTheme(prefs().theme);
  $("relative-window").value = prefs().default_window; $("show-details").checked = prefs().show_details;
  mobilePanel("trails"); await refresh(); scheduleRefresh();
  initializeWorkspace({onError: error});
  $("nav-settings").disabled = false;
  $("nav-monitoring").disabled = false; $("nav-agent-glass").disabled = false; $("section-select").disabled = false;
  $("nav-alerts").disabled = false; $("nav-gguf-radar").disabled = false;
  const section = location.hash.slice(1);
  if (["trails", "gguf-radar", "monitoring", "agent-glass", "alerts", "settings"].includes(section) && section !== state.section) await switchSection(section);
} catch (e) {error(e.message);}
