const $ = (id) => document.getElementById(id);
const COLORS = ["#526fed", "#48adab", "#9b7cdb", "#e8aa58", "#dc748e", "#6e9ed2", "#91b96a", "#8390a8"];
const number = (value) => value === null ? "Unavailable" : Number(value).toLocaleString();
const dollars = (value) => value === null ? "Unpriced" : `$${Number(value).toLocaleString(undefined, {minimumFractionDigits: 2, maximumFractionDigits: 6})}`;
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
export function createMonitoring({api, node, windowParams, showTrails}) {
  let report = null, generation = 0, overrides = [], catalog = null;
  function message(text) {$("monitor-error").textContent = text; $("monitor-error").hidden = !text;}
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
    const summary = report.summary;
    $("monitor-responses").textContent = number(summary.responses);
    $("monitor-model-count").textContent = `${summary.models} models · ${summary.trails} Trails`;
    $("monitor-tokens").textContent = number(summary.reported_total_tokens);
    $("monitor-token-split").textContent = `Input ${number(summary.reported_input_tokens)} · Output ${number(summary.reported_output_tokens)}`;
    $("monitor-cost").textContent = dollars(summary.estimated_cost_usd);
    $("monitor-priced").textContent = `${summary.priced_records}/${summary.usage_observations} priced · ${summary.unpriced_records} unpriced`;
    $("monitor-coverage").textContent = summary.usage_observations ? `${Math.round(100 * summary.token_records / summary.usage_observations)}%` : "No data";
    $("monitor-missing").textContent = `${summary.token_records}/${summary.usage_observations} token reports · ${summary.missing_token_records} missing · ${summary.invalid_usage_records} invalid`;
    $("monitor-notice").textContent = report.notice;
    $("monitor-rate-date").textContent = `Provider snapshot verified ${report.pricing.verified_at}`;
    const table = $("monitor-models").querySelector("tbody"); table.replaceChildren();
    for (const row of report.models) {
      const tr = node("tr"), name = node("td"), button = node("button", row.model, "model-trail-link");
      button.addEventListener("click", () => showTrails(row.model));
      const identity = row.provider === "unknown"
        ? `Provider not reported · via ${row.access}`
        : `${row.provider} · via ${row.access}`;
      name.append(button, node("small", identity));
      const input = node("td", number(row.input_tokens)), output = node("td", number(row.output_tokens));
      if (row.cached_input_tokens !== null) input.append(node("small", `${number(row.cached_input_tokens)} cached (included)`));
      if (row.reasoning_tokens !== null) output.append(node("small", `${number(row.reasoning_tokens)} reasoning (included)`));
      const coverage = node("td");
      coverage.append(
        node("div", `${row.token_records}/${row.usage_observations} token reports · ${row.priced_records}/${row.usage_observations} priced`),
        node("small", `Input ${row.input_records}/${row.usage_observations} · Output ${row.output_records}/${row.usage_observations} · ${row.missing_token_records} missing totals · ${row.invalid_usage_records} invalid`),
        node("small", row.rate_basis.join("; "))
      );
      tr.append(name, node("td", number(row.responses)), input, output, node("td", number(row.total_tokens)), node("td", dollars(row.estimated_cost_usd)), coverage);
      table.append(tr);
    }
    if (!report.models.length) {const tr = node("tr"), td = node("td", "No model responses or usage observations in this window."); td.colSpan = 7; tr.append(td); table.append(tr);}
    $("monitor-subscription").textContent = report.subscription.sessions ? `Copilot: ${report.subscription.latest_premium_requests_total} latest cumulative premium-request units across ${report.subscription.sessions} sessions. ${report.subscription.scope}.` : "No subscription checkpoints in this window. API-rate estimates do not represent subscription billing.";
    renderTrend(); renderMix();
  }
  async function refresh() {
    const current = ++generation;
    try {
      const result = await api(`/api/monitoring?${new URLSearchParams({...windowParams(), source: $("monitor-source").value, bucket: $("monitor-bucket").value})}`);
      if (current !== generation) return;
      report = result; message(""); render();
    } catch (error) {if (current === generation) message(error.message);}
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
