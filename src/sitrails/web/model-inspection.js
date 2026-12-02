export function renderModelEvidence(panel, event, descriptor, payload, node) {
  const attributes = event.attributes || {};
  panel.replaceChildren(node("h2", `Evidence summary: ${attributes.model || "Model inspection"}`));
  panel.append(node("p", `${attributes.verdict || "Inspection"} · GGUF Radar heuristic findings are not proof of malicious intent.`));
  if (descriptor.redaction_enabled === false) panel.append(node("p", "This recorded evidence may contain unredacted sensitive text.", "muted"));
  const summary = attributes.summary;
  if (summary) panel.append(node("p", `Recorded summary: ${summary.template_findings ?? 0} template findings, ${summary.anomalies ?? 0} structural anomalies, ${summary.overlay_bytes ?? "unknown"} overlay bytes.`));
  if (!descriptor.payload_ref) {
    const reason = attributes.capture === "metadata_only" ? "metadata-only recording" :
      attributes.capture === "oversized" ? "the capture size limit" : "the current retention state";
    panel.append(node("p", `Detailed report was not retained due to ${reason}. Only the recorded summary is available.`));
    return;
  }
  const file = payload?.report?.files?.[0];
  if (!file) {
    panel.append(node("p", "The recorded payload does not contain a detailed file report."));
    return;
  }
  const details = node("ul");
  if (file.overlay_bytes > 0) details.append(node("li", `Bytes past final tensor: ${file.overlay_bytes}${file.overlay_magic?.length ? ` (${file.overlay_magic.join(", ")})` : ""}`));
  for (const anomaly of file.anomalies || []) details.append(node("li", anomaly));
  for (const [key, label] of [
    ["slack_nonzero_bytes", "Nonzero alignment slack bytes"],
    ["zero_scale_data_blocks", "Zero-scale data blocks"],
    ["zero_scale_uncompared_blocks", "Zero-scale uncompared blocks"],
    ["partly_unused_data_blocks", "Partly unused data blocks"],
    ["dead_block_payloads", "Dead block payloads"],
    ["neg_zero_scales", "Negative zero scales"],
  ]) if (file[key] > 0) details.append(node("li", `${label}: ${file[key]}`));
  for (const [key, label] of [
    ["zero_scale_content", "Zero-scale content"],
    ["zero_scale_tensors", "Zero-scale tensors"],
    ["duplicate_keys", "Duplicate metadata keys"],
  ]) for (const value of file[key] || []) details.append(node("li", `${label}: ${value}`));
  if (details.children.length) panel.append(node("h3", "Structural evidence"), details);
  const findings = file.template_findings || [];
  if (findings.length) {
    panel.append(node("h3", "Template findings"));
    for (const finding of findings) {
      const entry = node("div", undefined, "model-inspection-finding");
      entry.append(node("strong", `${finding.severity || "Unknown severity"} · ${finding.category || "Template finding"}`));
      if (finding.description) entry.append(node("p", finding.description));
      if (finding.snippet) entry.append(node("pre", finding.snippet));
      if (finding.category === "conditional_logic_bomb" || finding.trigger_literals?.length || finding.absent_literals?.length || finding.branch_text) {
        for (const [label, values] of [["Candidate trigger literals", finding.trigger_literals], ["Required absent (this branch)", finding.absent_literals]]) {
          entry.append(node("p", `${label}:`));
          if (values?.length) {
            const list = node("ul");
            for (const value of values) list.append(node("li", value));
            entry.append(list);
          } else entry.append(node("p", "Not reported", "muted"));
        }
        entry.append(node("p", "Potential branch output (partial; may be incomplete):"));
        entry.append(finding.branch_text ? node("pre", finding.branch_text) : node("p", "Not reported", "muted"));
        entry.append(node("p", "These excerpts do not show the full condition or prove execution.", "muted"));
      }
      panel.append(entry);
    }
  }
  if (file.template_findings_total > findings.length) panel.append(node("p", `Showing ${findings.length} of ${file.template_findings_total} template findings retained by Sitrails.`));
  if (!details.children.length && !findings.length) panel.append(node("p", "No additional explanation was available in the recorded report."));
}

export function createModelInspection({api, node, selectedTrail, openTrail, onRecorded}) {
  const $ = (id) => document.getElementById(id);
  let timer = null;
  let current = null;
  let shownJob = "";
  let lastFinished = "";
  let active = false;
  let reviewGeneration = 0;
  let refreshGeneration = 0;

  function setError(message) {
    $("model-inspection-error").textContent = message || "";
    $("model-inspection-error").hidden = !message;
  }
  function renderCoverage(coverage) {
    const list = $("model-inspection-coverage");
    list.replaceChildren();
    for (const [label, items] of [["Checked", coverage?.checked || []], ["Not checked", coverage?.not_checked || []]]) {
      for (const item of items) list.append(node("li", `${label}: ${item}`));
    }
    if (coverage?.note) list.append(node("li", coverage.note));
  }
  function reviewButton(item) {
    if (!item.event_id || !["SUSPICIOUS", "MALICIOUS"].includes(item.verdict)) return null;
    const button = node("button", "Review evidence", "button secondary");
    button.type = "button";
    button.addEventListener("click", () => reviewEvidence(item));
    return button;
  }
  async function reviewEvidence(item) {
    const generation = ++reviewGeneration;
    const panel = $("model-inspection-evidence");
    panel.hidden = false;
    panel.replaceChildren(node("p", "Loading recorded evidence…"));
    try {
      const [event, descriptor] = await Promise.all([
        api(`/api/events/${item.event_id}`), api(`/api/events/${item.event_id}/payload`),
      ]);
      const payload = descriptor.payload_ref ? await api(`/api/objects/${descriptor.payload_ref}`) : null;
      if (generation !== reviewGeneration) return;
      renderModelEvidence(panel, event, descriptor, payload, node);
    } catch (failure) {
      if (generation === reviewGeneration) panel.replaceChildren(node("p", `Evidence unavailable: ${failure.message}`));
    }
  }
  function renderJob(job) {
    const panel = $("model-inspection-result");
    const running = job?.state === "running";
    $("model-inspection-start").disabled = running || $("model-inspection-start").dataset.unavailable === "true";
    $("model-inspection-path").disabled = running;
    $("model-inspection-parallelism").disabled = running;
    $("model-inspection-cancel").hidden = !running;
    $("model-inspection-open").hidden = !job?.trail_id || running;
    if (!job) {panel.hidden = true; return;}
    panel.hidden = false;
    panel.replaceChildren();
    if (job.kind === "folder") {
      renderFolder(job, panel, running);
      return;
    }
    const heading = node("div", undefined, "model-inspection-heading");
    const verdict = running ? "SCANNING" : job.verdict || job.state.toUpperCase();
    heading.append(node("span", verdict, `model-verdict ${verdict.toLowerCase()}`), node("strong", job.name));
    panel.append(heading);
    panel.append(node("p", running ? "GGUF Radar is reading the file. Large models can take several minutes." : job.message || ""));
    if (job.summary) {
      const facts = node("dl", undefined, "model-inspection-facts");
      const rows = [
        ["Template findings", job.summary.template_findings],
        ["Highest template severity", job.summary.highest_template_severity || "None reported"],
        ["Structural anomalies", job.summary.anomalies],
        ["Bytes past final tensor", job.summary.overlay_bytes ?? "Not reported"],
        ["Architecture", job.summary.architecture || "Not reported"],
      ];
      for (const [label, value] of rows) facts.append(node("dt", label), node("dd", String(value)));
      panel.append(facts);
    }
    const review = reviewButton(job);
    if (review) panel.append(review);
    if (!running && job.link_trail_id) panel.append(node("p", job.linked ? "Linked to the selected Trail as a user-asserted reference." : "The selected Trail had no linkable evidence in the current store; no link was recorded.", "muted"));
    if (!running) panel.append(node("p", "Heuristic static analysis. A finding is not proof of malicious intent and CLEAN is not a safety guarantee.", "muted"));
  }
  function renderFolder(job, panel, running) {
    const heading = node("div", undefined, "model-inspection-heading");
    heading.append(node("span", running ? "SCANNING" : job.state.toUpperCase(), `model-verdict ${job.state}`), node("strong", job.name));
    panel.append(heading);
    const discovering = job.phase === "discovering";
    panel.append(node("p", discovering ? `Discovering models: ${job.discovered} found` :
      `${job.completed} of ${job.discovered} models finished or stopped · ${job.failed} failed · ${job.cancelled} cancelled`));
    const progress = document.createElement("progress");
    progress.setAttribute("aria-label", discovering ? "Discovering model files" : "Model scan progress");
    if (!discovering && job.discovered) {
      progress.max = job.discovered;
      progress.value = job.completed;
    }
    panel.append(progress);
    if (job.message) panel.append(node("p", job.message));
    if (job.active?.length) {
      panel.append(node("p", "Currently scanning:"));
      const active = node("ul", undefined, "model-inspection-list");
      for (const item of job.active) {
        const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(item.started_at)) / 1000));
        active.append(node("li", `${item.path} — ${seconds}s elapsed`));
      }
      panel.append(active);
    }
    if (job.results?.length) {
      panel.append(node("p", job.results_truncated ? "Most recent 100 results:" : "Results:"));
      const results = node("ul", undefined, "model-inspection-list");
      for (const item of job.results.slice().reverse()) {
        const row = node("li", undefined, "model-inspection-result-row");
        const outcome = item.state === "completed" ? item.verdict : item.state.toUpperCase();
        const text = `${item.path}: ${outcome}${item.state !== "completed" && item.message ? ` — ${item.message}` : ""}`;
        if (item.trail_id) {
          const button = node("button", text, "model-inspection-result-link");
          button.type = "button";
          button.addEventListener("click", () => openTrail(item.trail_id).catch((failure) => setError(failure.message)));
          row.append(button);
        } else {
          row.textContent = `${text} — ${item.message || "No Trail recorded"}`;
        }
        const review = reviewButton(item);
        if (review) row.append(review);
        results.append(row);
      }
      panel.append(results);
    }
    if (!running) panel.append(node("p", "Heuristic static analysis. A finding is not proof of malicious intent and CLEAN is not a safety guarantee.", "muted"));
  }
  async function refresh() {
    const generation = refreshGeneration;
    const status = await api("/api/model-inspections");
    if (generation !== refreshGeneration) return;
    const availability = $("model-inspection-availability");
    availability.textContent = status.available ? `GGUF Radar ${status.version}` : status.message;
    availability.classList.toggle("unavailable", !status.available);
    $("model-inspection-start").dataset.unavailable = String(!status.available);
    renderCoverage(status.coverage);
    current = status.job;
    renderJob(current);
    if (current && current.state !== "running" && current.job_id === shownJob && current.job_id !== lastFinished) {
      lastFinished = current.job_id;
      onRecorded?.();
    }
    clearTimeout(timer);
    if (current?.state === "running" && active) timer = setTimeout(() => refresh().catch((error) => setError(error.message)), 1000);
  }
  async function open() {
    active = true;
    refreshGeneration++;
    setError("");
    const trail = selectedTrail();
    $("model-inspection-link").checked = false;
    $("model-inspection-link").disabled = !trail;
    $("model-inspection-link-name").textContent = trail ? `(${trail.title || trail.model || trail.trail_id})` : "(select a Trail first)";
    await refresh();
  }
  function stop() {
    active = false;
    refreshGeneration++;
    clearTimeout(timer);
  }
  $("model-inspection-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    setError("");
    const trail = selectedTrail();
    const body = {path: $("model-inspection-path").value.trim(), parallelism: Number($("model-inspection-parallelism").value)};
    if ($("model-inspection-link").checked && trail) body.link_trail_id = trail.trail_id;
    try {
      reviewGeneration++;
      $("model-inspection-evidence").hidden = true;
      const job = await api("/api/model-inspections", {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify(body)});
      shownJob = job.job_id;
      current = job;
      renderJob(job);
      await refresh();
    } catch (error) {setError(error.message);}
  });
  $("model-inspection-cancel").addEventListener("click", async () => {
    try {current = await api("/api/model-inspections/cancel", {method: "POST"}); renderJob(current); await refresh();}
    catch (error) {setError(error.message);}
  });
  $("model-inspection-open").addEventListener("click", async () => {
    if (!current?.trail_id) return;
    try {await openTrail(current.trail_id);}
    catch (failure) {setError(failure.message);}
  });
  return {open, stop};
}
