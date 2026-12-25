const $ = (id) => document.getElementById(id);
const COLORS = ["#526fed", "#48adab", "#9b7cdb", "#e8aa58", "#dc748e", "#6e9ed2", "#91b96a", "#8390a8"];
const number = (value) => value === null ? "Not reported" : Number(value).toLocaleString();
const dollars = (value) => value === null ? "Not estimated" : `$${Number(value).toLocaleString(undefined, {minimumFractionDigits: 2, maximumFractionDigits: 6})}`;
const SOURCE_NAMES = {pi_session: "Saved Pi sessions", pi_live: "Pi live extension", copilot_session: "Saved Copilot sessions", copilot_otel: "Copilot OTLP", vscode_usage: "VS Code numeric usage", openai_proxy: "Model proxy", eva_sqlite: "EVA saved conversations", lmstudio_diagnostics: "LM Studio diagnostics", claude_code_session: "Claude Code sessions", codex_session: "Codex sessions", gemini_cli_session: "Gemini CLI sessions"};
function costLabel(row) {
  if (row.estimated_cost_usd !== null) return dollars(row.estimated_cost_usd);
  if (row.rate_basis.includes("No verified matching rate")) return "No verified pricing rate";
  if (row.rate_basis.includes("Invalid reported token counters")) return "Invalid token report";
  if (row.rate_basis.includes("Token breakdown unavailable")) return "Needs input/output breakdown";
  return "Pricing details unsupported";
}
const tokenLabel = (value) => value === null ? "Not reported by source" : number(value);
function svgNode(tag, attributes = {}, text) {
  const item = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) item.setAttribute(name, String(value));
  if (text !== undefined) item.textContent = text;
  return item;
}
function chartSvg(label, width, height) {
  const svg = svgNode("svg", {viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": label, class: "monitor-svg"});
  svg.append(svgNode("title", {}, label)); return svg;
}
function valueOf(row, measure) {
  return measure === "tokens" ? Number(row.total_tokens || 0) : measure === "cost" ? Number(row.estimated_cost_usd || 0) : row.responses;
}
export function createMonitoring({api, node, windowParams, formatTimestamp, showTrails}) {
  let report = null, generation = 0, urlGeneration = 0, urlPending = null, displayedUrlKey = null, urlFilterKey = null, urlOffset = 0, urlPageSize = 100, overrides = [], catalog = null;
  const tabs = ["overview", "calls", "turns", "sessions", "missing", "urls"];
  let selectedTab = "overview";
  function message(text) {$("monitor-error").textContent = text; $("monitor-error").hidden = !text;}
  function refreshUrls() {
    let params;
    try {params = new URLSearchParams({...windowParams(), source: $("monitor-source").value});}
    catch (error) {
      ++urlGeneration; displayedUrlKey = null;
      $("monitor-urls").querySelector("tbody").replaceChildren();
      $("monitor-url-status").textContent = "";
      $("monitor-url-error").textContent = error.message; $("monitor-url-error").hidden = false;
      return Promise.resolve();
    }
    const filterKey = params.toString();
    if (filterKey !== urlFilterKey) {urlFilterKey = filterKey; urlOffset = 0;}
    params.set("offset", String(urlOffset));
    const key = params.toString();
    if (urlPending && urlPending.key === key && urlPending.generation === urlGeneration) return urlPending.promise;
    const current = ++urlGeneration, table = $("monitor-urls").querySelector("tbody");
    const keepResults = displayedUrlKey === key;
    if (!keepResults) {table.replaceChildren(); displayedUrlKey = null;}
    $("monitor-url-error").hidden = true;
    $("monitor-url-status").textContent = keepResults ? "Refreshing the URL index; previous results remain visible…" : "Loading the URL index…";
    $("monitor-url-previous").disabled = true; $("monitor-url-next").disabled = true;
    const promise = (async () => {
      try {
        const result = await api(`/api/monitoring/urls?${params}`);
        if (current !== urlGeneration) return;
        const rows = document.createDocumentFragment();
        for (const row of result.urls) {
          const tr = node("tr");
          tr.append(node("td", row.url), node("td", number(row.events)), node("td", row.sources.map((source) => SOURCE_NAMES[source] || source).join(", ")), node("td", formatTimestamp(row.last_seen)));
          rows.append(tr);
        }
        if (!result.urls.length) {
          const tr = node("tr"), td = node("td", "No URL candidates found in available recorded content.");
          td.colSpan = 4; tr.append(td); rows.append(tr);
        }
        table.replaceChildren(rows); displayedUrlKey = key; urlPageSize = result.page_size;
        $("monitor-url-status").textContent = `${number(result.urls.length)} distinct URLs on this page · ${number(result.events_indexed)} indexed events${result.incomplete_events ? ` · ${number(result.incomplete_events)} event${result.incomplete_events === 1 ? "" : "s"} could not be fully indexed` : ""}. Event counts are not visits.`;
        $("monitor-url-previous").disabled = result.offset === 0;
        $("monitor-url-next").disabled = !result.has_more;
      } catch (error) {
        if (current !== urlGeneration) return;
        $("monitor-url-status").textContent = keepResults ? "Previous results may be out of date." : "";
        $("monitor-url-error").textContent = error.message; $("monitor-url-error").hidden = false;
      } finally {
        if (urlPending?.generation === current) urlPending = null;
      }
    })();
    urlPending = {key, generation: current, promise};
    return promise;
  }
  function selectTab(name) {
    selectedTab = name;
    for (const tab of tabs) {
      const selected = tab === name;
      $(`monitor-tab-${tab}`).setAttribute("aria-selected", String(selected));
      $(`monitor-tab-${tab}`).tabIndex = selected ? 0 : -1;
      $(`monitor-panel-${tab}`).hidden = !selected;
    }
    if (name === "urls") refreshUrls();
    else ++urlGeneration;
  }
  for (const tab of tabs) $(`monitor-tab-${tab}`).addEventListener("click", () => selectTab(tab));
  $("monitor-url-previous").addEventListener("click", () => {urlOffset = Math.max(0, urlOffset - urlPageSize); refreshUrls();});
  $("monitor-url-next").addEventListener("click", () => {urlOffset += urlPageSize; refreshUrls();});
  $("monitor-tabs").addEventListener("keydown", (event) => {
    const index = tabs.findIndex((tab) => document.activeElement === $(`monitor-tab-${tab}`));
    if (index < 0) return;
    let next;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else return;
    event.preventDefault(); selectTab(tabs[next]); $(`monitor-tab-${tabs[next]}`).focus();
  });
  function renderTrend() {
    const measure = $("monitor-measure").value, points = report.trend;
    const label = measure === "tokens" ? "Reported tokens" : measure === "cost" ? "Estimated USD" : "Recorded responses";
    $("monitor-trend-title").textContent = `${label} over time`;
    $("monitor-bucket-label").textContent = `${report.bucket} buckets · UTC`;
    const container = $("monitor-trend"); container.replaceChildren();
    const max = Math.max(0, ...points.map((point) => valueOf(point, measure)));
    if (!points.length || !max) {
      container.append(node("p", `No ${label.toLowerCase()} to graph in this window. Missing usage or prices are not zero.`, "chart-empty")); return;
    }
    const width = 620, height = 240, left = 52, top = 18, plotHeight = 175, plotWidth = 548;
    const svg = chartSvg(`${label} trend, ${points.length} UTC buckets`, width, height);
    for (let i = 0; i <= 4; i++) {
      const y = top + plotHeight - (i / 4) * plotHeight;
      svg.append(svgNode("line", {x1: left, x2: left + plotWidth, y1: y, y2: y, stroke: "#e8edf6"}));
      svg.append(svgNode("text", {x: left - 7, y: y + 4, "text-anchor": "end", class: "chart-axis"}, measure === "cost" ? (max * i / 4).toFixed(4) : Math.round(max * i / 4).toLocaleString()));
    }
    const step = plotWidth / points.length;
    points.forEach((point, index) => {
      const value = valueOf(point, measure), barHeight = (value / max) * plotHeight;
      const bar = svgNode("rect", {x: left + index * step + Math.min(3, step * .12), y: top + plotHeight - barHeight, width: Math.max(.5, step * .75), height: barHeight, rx: Math.min(3, step * .1), fill: COLORS[0], opacity: .9});
      bar.append(svgNode("title", {}, `${point.timestamp}: ${measure === "cost" ? dollars(value) : number(value)} ${label.toLowerCase()}`)); svg.append(bar);
      if (index === 0 || index === points.length - 1 || index === Math.floor(points.length / 2)) {
        svg.append(svgNode("text", {x: left + index * step + step / 2, y: 218, "text-anchor": "middle", class: "chart-axis"}, point.timestamp.slice(5, report.bucket === "hour" ? 16 : 10).replace("T", " ")));
      }
    });
    container.append(svg);
  }
  function renderMix() {
    const measure = $("monitor-measure").value, label = measure === "tokens" ? "reported tokens" : measure === "cost" ? "priced estimates" : "recorded responses";
    $("monitor-mix-label").textContent = `Share of ${label}`;
    const rows = report.models.map((row) => ({...row, value: valueOf(row, measure)})).filter((row) => row.value > 0).sort((a, b) => b.value - a.value);
    const shown = rows.slice(0, 7), remainder = rows.slice(7).reduce((sum, row) => sum + row.value, 0);
    if (remainder) shown.push({model: "Other models", provider: "", value: remainder});
    const total = shown.reduce((sum, row) => sum + row.value, 0);
    const holder = $("monitor-donut"), legend = $("monitor-legend");
    holder.replaceChildren(); legend.replaceChildren();
    if (!total) {holder.append(node("p", "No available values for this measure.", "chart-empty")); return;}
    const svg = chartSvg(`Model share of ${label}`, 220, 220), radius = 76, circumference = 2 * Math.PI * radius;
    svg.append(svgNode("circle", {cx: 110, cy: 110, r: radius, fill: "none", stroke: "#edf1f8", "stroke-width": 25}));
    let offset = 0;
    shown.forEach((row, index) => {
      const arc = circumference * row.value / total, color = COLORS[index];
      const ring = svgNode("circle", {cx: 110, cy: 110, r: radius, fill: "none", stroke: color, "stroke-width": 25, "stroke-dasharray": `${arc} ${circumference - arc}`, "stroke-dashoffset": -offset, transform: "rotate(-90 110 110)"});
      ring.append(svgNode("title", {}, `${row.model} (${row.provider || "combined"}): ${(100 * row.value / total).toFixed(1)}%`)); svg.append(ring); offset += arc;
      const entry = node("div", undefined, "monitor-legend-item"), swatch = svgNode("svg", {width: 9, height: 9});
      swatch.append(svgNode("rect", {width: 9, height: 9, rx: 3, fill: color}));
      entry.append(swatch, node("span", `${row.model} · ${(100 * row.value / total).toFixed(1)}%`)); legend.append(entry);
    });
    svg.append(svgNode("text", {x: 110, y: 108, "text-anchor": "middle", class: "donut-total"}, measure === "cost" ? dollars(total) : number(total)));
    svg.append(svgNode("text", {x: 110, y: 127, "text-anchor": "middle", class: "chart-axis"}, label)); holder.append(svg);
  }
  function render() {
    if (!report.cumulative_usage || !report.turn_usage || report.models.some((row) =>
      typeof row.reported_usage_records !== "number" || typeof row.missing_usage_records !== "number"
    )) {
      throw new Error("Restart Sitrails after updating to load the new Monitoring coverage support.");
    }
    const summary = report.summary;
    $("monitor-responses").textContent = number(summary.responses);
    $("monitor-model-count").textContent = `${summary.models} models · ${summary.trails} Trails`;
    $("monitor-tokens").textContent = summary.reported_total_tokens === null ? "No token reports" : number(summary.reported_total_tokens);
    $("monitor-token-split").textContent = `Input ${number(summary.reported_input_tokens)} · Output ${number(summary.reported_output_tokens)}`;
    $("monitor-cost").textContent = dollars(summary.estimated_cost_usd);
    $("monitor-priced").textContent = `${summary.priced_records}/${summary.usage_observations} priced · ${summary.unpriced_records} unpriced`;
    $("monitor-coverage").textContent = summary.usage_observations ? `${Math.round(100 * summary.token_records / summary.usage_observations)}%` : "No data";
    $("monitor-missing").textContent = `${summary.token_records}/${summary.usage_observations} token reports · ${summary.missing_token_records} missing · ${summary.invalid_usage_records} invalid`;
    $("monitor-notice").textContent = report.notice;
    $("monitor-rate-date").textContent = `Provider snapshot verified ${report.pricing.verified_at}`;
    const table = $("monitor-models").querySelector("tbody"); table.replaceChildren();
    const reportedModels = report.models.filter((row) => row.reported_usage_records > 0);
    for (const row of reportedModels) {
      const tr = node("tr"), name = node("td"), button = node("button", row.model, "model-trail-link");
      button.addEventListener("click", () => showTrails(row.model));
      const identity = row.provider === "unknown"
        ? `Provider not reported · via ${row.access}`
        : `${row.provider} · via ${row.access}`;
      name.append(button, node("small", identity));
      name.append(node("small", row.source_types.map((source) => SOURCE_NAMES[source] || source).join(" + ")));
      const input = node("td", tokenLabel(row.input_tokens)), output = node("td", tokenLabel(row.output_tokens));
      if (row.cached_input_tokens !== null) input.append(node("small", `${number(row.cached_input_tokens)} cached (included)`));
      if (row.reasoning_tokens !== null) output.append(node("small", `${number(row.reasoning_tokens)} reasoning (included)`));
      const coverage = node("td");
      coverage.append(
        node("div", `${row.token_records}/${row.usage_observations} token reports · ${row.priced_records}/${row.usage_observations} priced`),
        node("small", `Input ${row.input_records}/${row.usage_observations} · Output ${row.output_records}/${row.usage_observations} · ${row.missing_token_records} missing totals · ${row.invalid_usage_records} invalid`),
        node("small", row.rate_basis.join("; "))
      );
      tr.append(name, node("td", number(row.responses)), input, output, node("td", tokenLabel(row.total_tokens)), node("td", costLabel(row)), coverage);
      table.append(tr);
    }
    if (!reportedModels.length) {const tr = node("tr"), td = node("td", "No per-call token reports in this window. Activity without token counters is listed separately below."); td.colSpan = 7; tr.append(td); table.append(tr);}
    const turns = report.turn_usage;
    $("monitor-turn-scope").textContent = turns.scope;
    $("monitor-turn-credits").textContent = turns.reported_copilot_credits === null
      ? "No reported Copilot credits in this window"
      : `${Number(turns.reported_copilot_credits).toLocaleString(undefined, {maximumFractionDigits: 9})} reported Copilot credits · ${turns.credit_reports} turn receipts · not USD`;
    const turnTable = $("monitor-turn-models").querySelector("tbody");
    turnTable.replaceChildren();
    for (const row of turns.models) {
      const tr = node("tr"), model = node("td"), button = node("button", row.model, "model-trail-link");
      button.addEventListener("click", () => showTrails(row.model)); model.append(button);
      const input = node("td", tokenLabel(row.input_tokens));
      if (row.cached_input_tokens !== null) input.append(node("small", `${number(row.cached_input_tokens)} cached (included)`));
      const scope = node("td", `Observed ${formatTimestamp(row.latest_receipt)}`);
      scope.append(node("small", `Whole-turn reported totals · ${row.invalid_reports} invalid · no per-call USD estimate`));
      tr.append(model, node("td", number(row.turns)), input, node("td", tokenLabel(row.output_tokens)),
        node("td", tokenLabel(row.total_tokens)), scope);
      turnTable.append(tr);
    }
    if (!turns.models.length) {
      const explanation = turns.credit_reports
        ? "Copilot credits are reported, but no model token totals are present in these turn receipts."
        : "No numeric turn receipts in this window. Enable VS Code numeric usage metadata in Settings to collect them.";
      const tr = node("tr"), td = node("td", explanation);
      td.colSpan = 6; tr.append(td); turnTable.append(tr);
    }
    const cumulative = report.cumulative_usage;
    $("monitor-session-count").textContent = `${cumulative.sessions} session${cumulative.sessions === 1 ? "" : "s"} with saved snapshots`;
    $("monitor-session-scope").textContent = cumulative.scope;
    const sessionTable = $("monitor-session-models").querySelector("tbody");
    sessionTable.replaceChildren();
    for (const row of cumulative.models) {
      const tr = node("tr"), name = node("td"), button = node("button", row.model, "model-trail-link");
      button.addEventListener("click", () => showTrails(row.model));
      name.append(button, node("small", `Session-reported · via ${row.access}`));
      const input = node("td", number(row.input_tokens)), output = node("td", number(row.output_tokens));
      if (row.cached_input_tokens !== null) input.append(node("small", `${number(row.cached_input_tokens)} cache read (included)`));
      if (row.cache_write_tokens !== null) input.append(node("small", `${number(row.cache_write_tokens)} cache write (included)`));
      if (row.reasoning_tokens !== null) output.append(node("small", `${number(row.reasoning_tokens)} reasoning (included)`));
      const scope = node("td", `Snapshot ${formatTimestamp(row.latest_snapshot)}`);
      scope.append(node("small", `${row.reported_snapshots}/${row.sessions} token reports · ${row.invalid_snapshots} invalid`),
        node("small", `Cost not estimated: ${row.rate_basis}`));
      tr.append(name, node("td", number(row.sessions)), node("td", number(row.requests_total)),
        input, output, node("td", number(row.total_tokens)), scope);
      sessionTable.append(tr);
    }
    if (!cumulative.models.length) {
      const tr = node("tr"), td = node("td", "No cumulative snapshot in this window. Older snapshots may appear with All time selected; active sessions may not have emitted a shutdown snapshot yet.");
      td.colSpan = 7; tr.append(td); sessionTable.append(tr);
    }
    const missingModels = report.models.filter((row) => row.missing_usage_records > 0);
    $("monitor-activity-count").textContent = `${missingModels.reduce((total, row) => total + row.missing_usage_records, 0)} records without usable token counters`;
    const activityTable = $("monitor-activity-models").querySelector("tbody");
    activityTable.replaceChildren();
    for (const row of missingModels) {
      const tr = node("tr"), name = node("td"), button = node("button", row.model, "model-trail-link");
      button.addEventListener("click", () => showTrails(row.model));
      name.append(button, node("small", `via ${row.access}`));
      const sources = Object.entries(row.missing_usage_sources).map(([source, count]) =>
        `${SOURCE_NAMES[source] || source}: ${number(count)}`
      ).join(" · ");
      const explanation = row.invalid_usage_records
        ? `${row.invalid_usage_records} invalid token reports; other missing counters were not reported by the source.`
        : "Token counters not reported by this source. Waiting does not reconstruct missing per-call usage.";
      tr.append(name, node("td", number(row.missing_usage_records)), node("td", sources), node("td", explanation));
      activityTable.append(tr);
    }
    if (!missingModels.length) {
      const tr = node("tr"), td = node("td", "No recorded activity without token counters in this window.");
      td.colSpan = 4; tr.append(td); activityTable.append(tr);
    }
    $("monitor-subscription").textContent = report.subscription.sessions ? `Copilot: ${report.subscription.latest_premium_requests_total} latest cumulative premium-request units across ${report.subscription.sessions} sessions. ${report.subscription.scope}.` : "No subscription checkpoints in this window. API-rate estimates do not represent subscription billing.";
    renderTrend(); renderMix();
  }
  async function refresh() {
    const current = ++generation;
    if (selectedTab === "urls") refreshUrls();
    try {
      const result = await api(`/api/monitoring?${new URLSearchParams({...windowParams(), source: $("monitor-source").value, bucket: $("monitor-bucket").value})}`);
      if (current !== generation) return;
      report = result; message(""); render();
    } catch (error) {if (current === generation) message(`Usage report: ${error.message}`);}
  }
  function renderOverrides() {
    const list = $("price-overrides"); list.replaceChildren();
    if (!overrides.length) list.append(node("p", "No local overrides. Verified model rates apply; Copilot estimates are API-equivalent, not subscription charges.", "monitor-notice"));
    overrides.forEach((rate, index) => {
      const row = node("div", undefined, "price-row"), remove = node("button", "Remove", "button secondary");
      remove.type = "button"; remove.addEventListener("click", () => {overrides.splice(index, 1); renderOverrides();});
      row.append(node("span", `${rate.provider} · ${rate.model} · input $${rate.input}, output $${rate.output} per 1M${rate.cached_input !== null ? `, cached $${rate.cached_input}` : ""}`), remove); list.append(row);
    });
  }
  async function openPricing() {
    const data = await api("/api/pricing"); catalog = data.catalog; overrides = data.overrides.rates.map((rate) => ({...rate}));
    $("pricing-scope").textContent = `Verified ${catalog.verified_at} · ${catalog.currency} per million tokens. ${catalog.scope}`;
    const sources = $("pricing-sources"); sources.replaceChildren();
    for (const [provider, url] of Object.entries(catalog.sources)) {const link = node("a", `${provider} official pricing`); link.href = url; link.target = "_blank"; link.rel = "noopener noreferrer"; sources.append(link);}
    const rates = $("pricing-catalog"); rates.replaceChildren();
    catalog.rates.forEach((rate) => rates.append(node("p", `${rate.provider} · ${rate.model} · input $${rate.input} / output $${rate.output} / cached $${rate.cached_input ?? "not supplied"}${rate.aliases?.length ? ` · verified aliases: ${rate.aliases.join(", ")}` : ""}`)));
    renderOverrides(); $("pricing-error").hidden = true; $("pricing-dialog").showModal();
  }
  $("monitor-measure").addEventListener("change", () => {if (report) {renderTrend(); renderMix();}});
  for (const id of ["monitor-source", "monitor-bucket"]) $(id).addEventListener("change", refresh);
  $("monitor-refresh").addEventListener("click", refresh);
  $("pricing-open").addEventListener("click", () => openPricing().catch((error) => message(error.message)));
  $("pricing-close").addEventListener("click", () => $("pricing-dialog").close());
  $("price-entry").addEventListener("submit", (event) => {
    event.preventDefault();
    const rate = {provider: $("price-provider").value, model: $("price-model").value.trim(), input: $("price-input").value, output: $("price-output").value, cached_input: $("price-cached").value || null};
    const index = overrides.findIndex((existing) => existing.provider === rate.provider && existing.model === rate.model);
    if (index >= 0) overrides[index] = rate; else overrides.push(rate);
    renderOverrides(); $("price-entry").reset();
  });
  $("pricing-save").addEventListener("click", async () => {
    $("pricing-save").disabled = true;
    try {await api("/api/pricing", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify({rates: overrides})}); $("pricing-dialog").close(); await refresh();}
    catch (error) {$("pricing-error").textContent = error.message; $("pricing-error").hidden = false;}
    finally {$("pricing-save").disabled = false;}
  });
  return {refresh, setSources(values) {
    const select = $("monitor-source"), chosen = select.value;
    const first = node("option", "All sources"); first.value = ""; select.replaceChildren(first);
    values.forEach((source) => {const option = node("option", source); option.value = source; select.append(option);}); select.value = chosen;
  }};
}
