import {createRuleManager} from "./alert-rules.js";

export function createAlerts({api, node, windowParams, formatTimestamp, openEvidence}) {
  const $ = (id) => document.getElementById(id);
  let offset = 0;
  let generation = 0;
  let renderedAlerts = new Map();
  const pageSize = 25;
  const ruleManager = createRuleManager({api, node, onChanged: () => refresh(true)});
  function showError(failure) {
    $("alerts-error").textContent = failure.message;
    $("alerts-error").hidden = false;
  }
  function detailField(parent, label, value, copy = false) {
    const row = node("div", undefined, "alert-detail-field");
    row.append(node("span", label, "alert-detail-label"));
    if (copy) {
      const input = node("textarea"); input.rows = 2; input.readOnly = true; input.spellcheck = false;
      input.value = value; input.setAttribute("aria-label", label);
      const button = node("button", undefined, "button secondary alert-copy");
      button.type = "button"; button.title = `Copy ${label}`;
      button.setAttribute("aria-label", `Copy ${label}`);
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(value);
          button.title = `${label} copied`; button.setAttribute("aria-label", `${label} copied`);
        } catch {
          input.focus(); input.select();
          button.title = "Clipboard unavailable; selected for manual copying";
        }
      });
      row.append(input, button);
    } else row.append(node("span", value, "alert-detail-value"));
    parent.append(row);
  }
  function maskSecrets(parent = document) {
    for (const button of parent.querySelectorAll(".alert-secret-toggle")) {
      button.dispatchEvent(new Event("mask-secret"));
    }
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) maskSecrets();
  });
  window.addEventListener("hashchange", () => maskSecrets());
  function secretField(parent, alert, identifier, descriptor) {
    if (descriptor.local_redaction_enabled === false) {
      if (typeof identifier.secret_value === "string") {
        detailField(parent, "Captured value", identifier.secret_value, true);
      } else {
        parent.append(node("p", "Original value unavailable in retained evidence or session cache. Previously redacted values cannot be reconstructed.", "alert-secret-status"));
      }
      return;
    }
    const row = node("div", undefined, "alert-detail-field");
    const label = node("span", "Masked value", "alert-detail-label");
    row.append(label);
    const button = node("button", identifier.mask, "alert-detail-value alert-secret-toggle");
    button.type = "button";
    button.disabled = identifier.reveal_available !== true;
    const unavailable = identifier.reveal_id
      ? "Original value unavailable: recorder restarted or session cache expired."
      : "Original value unavailable: no session original was retained.";
    button.title = button.disabled ? unavailable : "Reveal captured secret";
    button.setAttribute("aria-label", "Reveal captured secret");
    button.setAttribute("aria-pressed", "false");
    const status = node("p", button.disabled ? unavailable : "", "alert-secret-status");
    status.setAttribute("role", "status");
    let generation = 0;
    let timeout;
    function mask() {
      generation++;
      clearTimeout(timeout);
      button.textContent = identifier.mask;
      label.textContent = "Masked value";
      button.setAttribute("aria-pressed", "false");
      button.setAttribute("aria-label", "Reveal captured secret");
      if (identifier.reveal_available === true) {
        button.disabled = false;
        button.title = "Reveal captured secret";
      }
    }
    button.addEventListener("mask-secret", mask);
    button.addEventListener("click", async () => {
      if (button.getAttribute("aria-pressed") === "true") {mask(); return;}
      const current = ++generation;
      button.disabled = true;
      status.textContent = "";
      try {
        const result = await api(`/api/events/${alert.event_id}/secrets/${encodeURIComponent(identifier.reveal_id)}/reveal`, {method: "POST"});
        if (current !== generation || !button.isConnected || document.hidden) return;
        if (typeof result.value !== "string") throw new Error("Original value unavailable.");
        button.textContent = result.value;
        label.textContent = "Revealed value";
        button.title = "Hide captured secret";
        button.setAttribute("aria-label", "Hide captured secret");
        button.setAttribute("aria-pressed", "true");
        timeout = setTimeout(mask, 30000);
      } catch {
        if (current === generation) status.textContent = "Original value unavailable; it may have expired from this recorder session.";
      } finally {
        if (current === generation) button.disabled = false;
      }
    });
    row.append(button);
    parent.append(row, status);
  }
  function secretIdentifiers(descriptor, event) {
    const identifiers = descriptor.context_identifiers ?? event?.attributes?.context_identifiers;
    const rank = {not_ignored: 0, unknown: 1, ignored: 2};
    return Array.isArray(identifiers) ? identifiers.filter((item) =>
      item && typeof item.provider === "string" && typeof item.mask === "string"
    ).slice(0, 16).sort((left, right) => (rank[left.ignore_status] ?? 1) - (rank[right.ignore_status] ?? 1)) : [];
  }
  function candidateGroup(parent, identifier) {
    const group = node("div", undefined, "alert-secret-candidate");
    group.dataset.ignoreStatus = identifier.ignore_status || "unknown";
    detailField(group, "Reporting status", {
      not_ignored: "Alert candidate", ignored: "Ignored by text rule",
    }[identifier.ignore_status] || "Attribution unavailable");
    detailField(group, "Likely provider", identifier.provider);
    parent.append(group);
    return group;
  }
  function candidateContext(parent, identifier, descriptor) {
    const group = candidateGroup(parent, identifier);
    if (typeof identifier.location === "string") detailField(group, "Field", identifier.location);
    if (descriptor.local_redaction_enabled === false && typeof identifier.secret_context === "string") {
      detailField(group, "Context", identifier.secret_context);
    } else if (typeof identifier.context === "string") {
      detailField(group, descriptor.local_redaction_enabled === false ? "Retained context (redacted history)" : "Context", identifier.context);
    }
    if (typeof identifier.fingerprint === "string" && /^[0-9a-f]{64}$/.test(identifier.fingerprint)) {
      detailField(group, "SHA-256", identifier.fingerprint, true);
    }
    return group;
  }
  async function loadSecretPreview(alert, container) {
    container.replaceChildren(node("p", "Loading secret identifiers..."));
    try {
      const descriptor = await api(`/api/events/${alert.event_id}/payload`);
      container.replaceChildren(node("h4", "Captured candidates"));
      const retained = secretIdentifiers(descriptor);
      const visible = retained.filter((identifier) => identifier.ignore_status !== "ignored");
      if (!retained.length) {
        container.append(node("p", "No masked identifier was retained for this event. Original values cannot be recovered from redacted history."));
      } else if (!visible.length) {
        container.append(node("p", "No non-ignored retained candidates under current text-ignore rules."));
      }
      for (const identifier of visible) {
        secretField(candidateGroup(container, identifier), alert, identifier, descriptor);
      }
    } catch {
      container.replaceChildren(node("p", "Secret identifiers unavailable."));
      const retry = node("button", "Retry loading identifiers", "button secondary");
      retry.type = "button";
      retry.addEventListener("click", () => loadSecretPreview(alert, container));
      container.append(retry);
    }
  }
  async function loadEvidence(alert, container) {
    container.replaceChildren(node("p", "Loading recorded evidence..."));
    try {
      const [event, trail, descriptor] = await Promise.all([
        api(`/api/events/${alert.event_id}`), api(`/api/trails/${alert.trail_id}`),
        api(`/api/events/${alert.event_id}/payload`),
      ]);
      container.replaceChildren();
      detailField(container, "Trail", trail.display_name);
      detailField(container, "Event", event.subject);
      detailField(container, "Activity", event.kind);
      detailField(container, "Actor", event.actor.name);
      detailField(container, "Evidence", event.evidence.type);
      if (["secret-in-context", "secret-in-output"].includes(alert.rule_id)) {
        const captured = node("section", undefined, "alert-secret-metadata");
        captured.append(node("h4", "Secret context"));
        const retained = secretIdentifiers(descriptor, event);
        if (!retained.length) {
          captured.append(node("p", "No masked identifier was retained for this event. Original values cannot be recovered from redacted history."));
        }
        for (const identifier of retained.filter((item) => item.ignore_status !== "ignored")) {
          candidateContext(captured, identifier, descriptor);
        }
        container.append(captured);
        const ignored = retained.filter((identifier) => identifier.ignore_status === "ignored");
        if (ignored.length) {
          const extra = node("details", undefined, "alert-secret-metadata alert-ignored-evidence");
          extra.append(node("summary", `Ignored evidence (${ignored.length})`));
          for (const identifier of ignored) {
            secretField(candidateContext(extra, identifier, descriptor), alert, identifier, descriptor);
          }
          extra.addEventListener("toggle", () => {if (!extra.open) maskSecrets(extra);});
          container.append(extra);
        }
      }
      container.append(node("h4", descriptor.redaction_enabled === false
        ? "Unredacted recorded payload" : "Sanitized recorded payload"));
      if (!descriptor.payload_ref) {
        container.append(node("p", "No payload available in the recorded evidence.")); return;
      }
      const payload = await api(`/api/objects/${descriptor.payload_ref}`);
      if (payload?.capture === "threat_only") {
        container.append(node("p", "Full payload was not retained (threat-only mode). Only redaction receipts and available masked identifiers remain."));
        return;
      }
      const text = JSON.stringify(payload, null, 2);
      container.append(node("pre", text.slice(0, 65536), "alert-payload"));
      if (text.length > 65536) container.append(node("p", "Preview limited to 65,536 characters. Open evidence for the full inspector."));
    } catch (failure) {
      container.replaceChildren(node("p", `Evidence unavailable: ${failure.message}`));
      const retry = node("button", "Retry loading evidence", "button secondary");
      retry.type = "button"; retry.addEventListener("click", () => loadEvidence(alert, container));
      container.append(retry);
    }
  }
  async function review(alert, action) {
    await api(`/api/alerts/${alert.alert_id}`, {
      method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify({action}),
    });
    await refresh();
  }
  async function refresh(reset = false) {
    if (reset) offset = 0;
    const current = ++generation;
    $("alerts-error").hidden = true;
    try {
      const params = new URLSearchParams({...windowParams(), limit: String(pageSize), offset: String(offset)});
      for (const key of ["severity", "min_confidence", "category", "status", "source"]) params.set(key, $(`alerts-${key}`).value);
      const [report, ruleSignature] = await Promise.all([api(`/api/alerts?${params}`), ruleManager.refresh()]);
      if (current !== generation) return;
      if (offset && offset >= report.total) {offset = 0; return refresh();}
      const coverage = report.coverage;
      $("alerts-notice").textContent = report.notice;
      const paused = coverage.saved_pending_paused || 0;
      $("alerts-coverage").textContent = `${coverage.checked.toLocaleString()} events scanned / ${coverage.evaluated.toLocaleString()} tool argument observations evaluated / ${coverage.unavailable.toLocaleString()} unavailable / ${coverage.pending.toLocaleString()} events pending${paused ? ` / ${paused.toLocaleString()} saved events paused` : ""}`;
      const selectedSource = $("alerts-source").value;
      $("alerts-source").replaceChildren(new Option("All sources", ""));
      for (const source of new Set([...report.sources, selectedSource].filter(Boolean))) $("alerts-source").add(new Option(source, source));
      $("alerts-source").value = selectedSource;
      const list = $("alerts-list");
      const nextAlerts = new Map();
      const items = [];
      for (const alert of report.items) {
        const signature = JSON.stringify([alert, ruleSignature, report.redaction_enabled]);
        const previous = renderedAlerts.get(alert.alert_id);
        if (previous?.signature === signature) {
          nextAlerts.set(alert.alert_id, previous); items.push(previous.item); continue;
        }
        const item = node("article", undefined, `alert-item ${alert.severity}`);
        item.dataset.alertId = alert.alert_id;
        const heading = node("header");
        heading.append(node("span", alert.severity.toUpperCase(), "alert-severity"), node("h3", alert.title));
        const summaries = {
          "secret-in-context": "Secret pattern detected in model context. Review the captured candidates below.",
          "secret-in-output": "Secret pattern detected in recorded model or tool output. Review the linked evidence.",
          "sensitive-file-access": "Recorded tool arguments reference a credential-bearing file.",
          "potential-exfiltration": "Recorded command requests an upload of a sensitive file.",
          "download-and-execute": "Recorded download piped to a shell or saved file passed to a shell. Execution is not confirmed.",
          "action-after-unreviewed-content": "A tool action reused a distinctive string from prior tool output absent from recorded user messages. Influence and execution are not proven.",
          "tool-definition-drift": "The recorded definition of a named tool changed between requests. Model-visible behavior change is not proven.",
        };
        const summary = alert.confidence === "low" && ["secret-in-context", "secret-in-output"].includes(alert.rule_id)
          ? "Legacy authorization-pattern match; credential evidence is insufficient."
          : summaries[alert.rule_id] || alert.explanation.replace(/\s+/g, " ").trim();
        item.append(heading, node("p", summary.length > 160 ? `${summary.slice(0, 157)}...` : summary, "alert-summary"));
        item.append(node("p", `${formatTimestamp(alert.timestamp)} / ${alert.source} / ${alert.confidence} confidence / ${alert.status}`, "alert-meta"));
        if (["secret-in-context", "secret-in-output"].includes(alert.rule_id)) {
          const preview = node("section", undefined, "alert-captured-secret");
          item.append(preview);
          loadSecretPreview(alert, preview);
        }
        const identity = node("details", undefined, "alert-details");
        identity.open = previous?.item.querySelector("details").open || false;
        identity.append(node("summary", "Alert details"));
        const fields = node("div", undefined, "alert-detail-fields");
        for (const [label, value] of [["Alert ID", alert.alert_id], ["Rule ID", alert.rule_id],
          ["Trail ID", alert.trail_id], ["Event ID", alert.event_id]]) detailField(fields, label, value, true);
        detailField(fields, "Rule version", String(alert.rule_version));
        detailField(fields, "Source", alert.source);
        detailField(fields, "Event time", formatTimestamp(alert.timestamp));
        detailField(fields, "Confidence", alert.confidence);
        const recorded = node("div", undefined, "alert-recorded-evidence");
        let loaded = false;
        identity.addEventListener("toggle", () => {
          if (!identity.open) maskSecrets(item);
          if (identity.open && !loaded) {loaded = true; loadEvidence(alert, recorded);}
        });
        const collapse = node("button", "Collapse details", "button secondary");
        collapse.type = "button";
        collapse.addEventListener("click", () => {
          identity.open = false; identity.querySelector("summary").focus();
        });
        const explanation = node("p", alert.explanation, "alert-explanation");
        if (report.redaction_enabled === false) {
          const archive = node("details", undefined, "alert-capture-explanation");
          archive.append(node("summary", "Capture-time explanation (redacted)"), explanation);
          identity.append(archive, fields, recorded, collapse);
        } else identity.append(explanation, fields, recorded, collapse);
        item.append(identity);
        const controls = node("div", undefined, "alert-actions");
        if (alert.status === "open") {
          const reviewed = node("button", "Mark reviewed", "button");
          reviewed.type = "button";
          reviewed.addEventListener("click", async () => {
            reviewed.disabled = true;
            reviewed.textContent = "Reviewing...";
            try {await review(alert, "acknowledged");}
            catch (failure) {showError(failure);}
            finally {reviewed.disabled = false; reviewed.textContent = "Mark reviewed";}
          });
          controls.append(reviewed);
        }
        const evidence = node("button", "Open evidence", "button secondary");
        evidence.type = "button";
        evidence.addEventListener("click", () => openEvidence(alert).catch(showError));
        controls.append(evidence);
        const label = node("label", "Review status ");
        const status = node("select");
        status.setAttribute("aria-label", `Review status: ${alert.title}`);
        for (const [value, text] of [["open", "Open"], ["acknowledged", "Acknowledged"], ["resolved", "Resolved"]]) status.add(new Option(text, value));
        status.value = alert.status === "suppressed" ? "open" : alert.status;
        status.disabled = alert.status === "suppressed";
        status.addEventListener("change", async () => {
          status.disabled = true;
          try {await review(alert, status.value);} catch (failure) {showError(failure); status.value = alert.status;}
          finally {status.disabled = false;}
        });
        label.append(status); controls.append(label);
        const suppress = node("button", alert.status === "suppressed" ? "Unsuppress rule in this Trail" : "Suppress rule in this Trail", "button secondary");
        suppress.type = "button";
        suppress.addEventListener("click", async () => {
          suppress.disabled = true;
          try {await review(alert, alert.status === "suppressed" ? "unsuppress" : "suppress");}
          catch (failure) {showError(failure);}
          finally {suppress.disabled = false;}
        });
        const ignore = node("button", "Add rule to ignore list", "button secondary");
        ignore.type = "button";
        ignore.addEventListener("click", async () => {
          ignore.disabled = true;
          try {await ruleManager.addAlertIgnore(alert);}
          catch (failure) {showError(failure);}
          finally {ignore.disabled = false;}
        });
        controls.append(suppress, ignore); item.append(controls);
        nextAlerts.set(alert.alert_id, {signature, item}); items.push(item);
      }
      if (!items.length) items.push(node("p", coverage.pending ? "Scan in progress. No matching findings yet." : "No matching alerts in recorded evidence.", "alerts-empty"));
      const keep = new Set(items);
      for (const child of [...list.children]) if (!keep.has(child)) child.remove();
      items.forEach((item, index) => {
        if (list.children[index] !== item) list.insertBefore(item, list.children[index] || null);
      });
      renderedAlerts = nextAlerts;
      $("alerts-range").textContent = report.total ? `${offset + 1}-${offset + report.items.length} of ${report.total}` : "0 alerts";
      $("alerts-previous").disabled = offset === 0;
      $("alerts-next").disabled = offset + pageSize >= report.total;
    } catch (failure) {
      if (current === generation) showError(failure);
    }
  }
  for (const key of ["severity", "min_confidence", "category", "status", "source"]) $(`alerts-${key}`).addEventListener("change", () => refresh(true));
  $("alerts-refresh").addEventListener("click", () => refresh());
  $("alerts-previous").addEventListener("click", () => {offset = Math.max(0, offset - pageSize); refresh();});
  $("alerts-next").addEventListener("click", () => {offset += pageSize; refresh();});
  return {refresh};
}