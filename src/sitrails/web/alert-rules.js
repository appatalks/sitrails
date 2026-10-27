export function createRuleManager({api, node, onChanged}) {
  const $ = (id) => document.getElementById(id);
  const secretPatterns = {
    github_cli_example: "GitHub CLI empty-token example",
    github_auth_fingerprint: "GitHub authentication fingerprint",
  };
  const patternExamples = {
    github_cli_example: {
      text: "`GITHUB_TOKEN= gh`",
      scope: "Only inside backtick-quoted examples on one line; arguments may follow gh. Populated tokens and other credentials are still checked.",
    },
    github_auth_fingerprint: {
      text: 'gh.auth.fingerprint="token:a1b2c3d4"',
      scope: "Only fingerprint values with 8-128 hexadecimal characters after token:. Other values and neighboring credentials are still checked.",
    },
  };
  let rules = [];
  let ignores = [];
  let editingIgnore = null;
  let candidateAlert = null;
  let alertCandidates = [];
  let previewGeneration = 0;
  let signature = "";
  let editing = null;
  let pendingImport = null;
  let deleting = null;
  function showError(id, failure) {
    $(id).textContent = failure.message;
    $(id).hidden = false;
  }
  function button(symbol, title, action) {
    const control = node("button", symbol, "button secondary rule-icon");
    control.type = "button"; control.title = title; control.setAttribute("aria-label", title);
    control.addEventListener("click", action);
    return control;
  }
  async function writeRule(rule) {
    await api(`/api/alert-rules/${rule.id}`, {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify({schema_version: 1, rules: [rule]})});
    await onChanged();
  }
  async function writeIgnores(next) {
    await api("/api/alert-rule-ignores", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify({schema_version: 1, rules: [], ignores: next})});
    await onChanged();
  }
  function conditionLabel(condition) {
    if (condition.field === "secret_pattern") return `Secret pattern: ${condition.values.map((value) => secretPatterns[value] || value).join(", ")}`;
    return `${condition.field} ${condition.operator === "command_prefix" ? "starts with tokens" : condition.operator === "contains_all" ? "contains all" : "contains any"}: ${condition.values.join(", ")}`;
  }
  function showPatternExamples(parent, patterns) {
    parent.replaceChildren();
    for (const pattern of patterns) {
      const example = patternExamples[pattern];
      if (!example) continue;
      const item = node("div", undefined, "ignore-pattern-example");
      item.append(node("span", "Matched text", "rule-meta"), node("code", example.text), node("p", example.scope));
      parent.append(item);
    }
  }
  function cleanRule(rule) {
    const {builtin, version, ...definition} = rule;
    return definition;
  }
  function render() {
    $("rules-count").textContent = `${rules.filter((rule) => rule.enabled).length} active / ${rules.length} total`;
    $("rules-export").disabled = !rules.length && !ignores.length;
    const list = $("rules-list"); list.replaceChildren();
    for (const rule of rules) {
      const item = node("article", undefined, "rule-item"); item.dataset.ruleId = rule.id;
      const heading = node("header");
      heading.append(node("h3", rule.name), node("span", rule.severity, `rule-severity ${rule.severity}`));
      item.append(heading, node("p", rule.description), node("p", `${rule.builtin ? "Built-in" : "Custom"} / ${rule.id}`, "rule-meta"));
      if (rule.conditions) {
        const conditions = node("ul", undefined, "rule-conditions");
        for (const condition of rule.conditions) conditions.append(node("li", conditionLabel(condition)));
        item.append(conditions);
      }
      const actions = node("div", undefined, "rule-actions");
      const label = node("label");
      const enabled = node("input"); enabled.type = "checkbox"; enabled.checked = rule.enabled;
      enabled.setAttribute("aria-label", `Enable ${rule.name}`);
      enabled.addEventListener("change", async () => {
        enabled.disabled = true;
        try {await writeRule({...cleanRule(rule), enabled: enabled.checked});}
        catch (failure) {enabled.checked = rule.enabled; showError("rules-error", failure);}
        finally {enabled.disabled = false;}
      });
      label.append(enabled, node("span", rule.enabled ? "Enabled" : "Disabled")); actions.append(label);
      actions.append(button("\u270e", `Edit ${rule.name}`, () => openEditor(rule)));
      if (!rule.builtin) {
        actions.append(button("\u00d7", `Delete ${rule.name}`, () => {
          deleting = rule; $("rule-delete-name").textContent = rule.name;
          $("rule-delete-error").hidden = true; $("rule-delete-dialog").showModal();
        }));
      }
      item.append(actions); list.append(item);
    }
    const ignoredList = $("ignores-list"); ignoredList.replaceChildren();
    $("ignores-count").textContent = `${ignores.filter((entry) => entry.enabled).length} active / ${ignores.length} total`;
    for (const entry of ignores) {
      const item = node("article", undefined, "rule-item"); item.dataset.ignoreId = entry.id;
      const rule = rules.find((candidate) => candidate.id === entry.rule_id);
      const scope = {"secret-in-both": "Context and output", "secret-in-context": "Input / model context", "secret-in-output": "Model / tool output"};
      item.append(node("h3", entry.name), node("p", entry.pattern ? `Applies to: ${scope[entry.rule_id]}` : `Ignored finding: ${rule?.name || entry.rule_id}`, "rule-meta"));
      if (entry.pattern) {
        const definition = node("div", undefined, "ignore-pattern-example");
        definition.append(node("span", entry.pattern.mode === "sha256" ? "SHA-256 fingerprint" : "Matched text", "rule-meta"), node("code", entry.pattern.text));
        definition.append(node("p", `${({regex: "Regular expression", literal: "Plain text", sha256: "SHA-256 fingerprint"})[entry.pattern.mode]} / ${entry.pattern.case_sensitive ? "Case sensitive" : "Ignore case"}`));
        item.append(definition);
      }
      const conditions = node("ul", undefined, "rule-conditions");
      for (const condition of entry.conditions) {
        const conditionItem = node("li", conditionLabel(condition));
        if (condition.field === "secret_pattern") {
          const examples = node("div"); showPatternExamples(examples, condition.values);
          conditionItem.append(examples);
        }
        conditions.append(conditionItem);
      }
      const actions = node("div", undefined, "rule-actions");
      const label = node("label");
      const enabled = node("input"); enabled.type = "checkbox"; enabled.checked = entry.enabled;
      enabled.setAttribute("aria-label", `Enable ignore ${entry.name}`);
      enabled.addEventListener("change", async () => {
        enabled.disabled = true;
        try {await writeIgnores(ignores.map((item) => item.id === entry.id ? {...item, enabled: enabled.checked} : item));}
        catch (failure) {enabled.checked = entry.enabled; showError("rules-error", failure);}
        finally {enabled.disabled = false;}
      });
      label.append(enabled, node("span", entry.enabled ? "Enabled" : "Disabled"));
      actions.append(label, button("\u270e", `Edit ignore ${entry.name}`, () => openIgnoreEditor(entry)));
      actions.append(button("\u00d7", `Delete ignore ${entry.name}`, () => {
        writeIgnores(ignores.filter((item) => item.id !== entry.id)).catch((failure) => showError("rules-error", failure));
      }));
      if (conditions.childElementCount) item.append(conditions);
      item.append(actions); ignoredList.append(item);
    }
  }
  async function refresh() {
    try {
      const report = await api("/api/alert-rules");
      const next = JSON.stringify([report.rules, report.ignores || []]);
      if (next !== signature) {rules = report.rules; ignores = report.ignores || []; signature = next; render();}
      $("rules-error").hidden = true;
    } catch (failure) {showError("rules-error", failure);}
    return signature;
  }
  function addCondition(condition = {field: "command", operator: "contains_any", values: []}, prefix = "rule") {
    const parent = $(`${prefix}-conditions`);
    if (parent.children.length >= 10) return;
    const row = node("fieldset", undefined, "rule-condition");
    row.append(node("legend", "Condition"));
    for (const [key, title, choices] of [
      ["field", "Field", [["command", "Command"], ["path", "File path"], ["tool", "Tool name"], ...(prefix === "ignore" && condition.field === "secret_pattern" ? [["secret_pattern", "Legacy secret pattern"]] : [])]],
      ["operator", "Match", [["contains_any", "Contains any"], ["contains_all", "Contains all"], ["command_prefix", "Token prefix"]]],
    ]) {
      const label = node("label", title); const select = node("select"); select.dataset.key = key;
      select.setAttribute("aria-label", title);
      for (const [value, text] of choices) select.add(new Option(text, value));
      select.value = condition[key]; label.append(select); row.append(label);
    }
    const label = node("label", "Values (one per line)");
    const values = node("textarea"); values.dataset.key = "values"; values.rows = 3;
    values.required = true; values.maxLength = 4019; values.value = condition.values.join("\n");
    values.setAttribute("aria-label", "Values (one per line)"); label.append(values); row.append(label);
    if (prefix === "ignore") {
      const patternLabel = node("label", "Secret patterns", "rule-patterns");
      const patterns = node("select"); patterns.multiple = true; patterns.size = 2;
      patterns.dataset.key = "patterns"; patterns.setAttribute("aria-label", "Secret patterns");
      for (const [value, text] of Object.entries(secretPatterns)) {
        const option = new Option(text, value); option.selected = condition.values.includes(value);
        patterns.add(option);
      }
      patternLabel.append(patterns); row.append(patternLabel);
      const examples = node("div"); patternLabel.append(examples);
      const updateExamples = () => showPatternExamples(examples, [...patterns.selectedOptions].map((option) => option.value));
      patterns.addEventListener("change", updateExamples); updateExamples();
      const field = row.querySelector('[data-key="field"]');
      const operator = row.querySelector('[data-key="operator"]');
      const updateFields = () => {
        const patterned = field.value === "secret_pattern";
        label.hidden = patterned; values.disabled = patterned;
        patternLabel.hidden = !patterned; patterns.disabled = !patterned; patterns.required = patterned;
        operator.disabled = patterned;
        if (patterned) operator.value = "contains_any";
      };
      field.addEventListener("change", updateFields); updateFields();
    }
    row.append(button("\u00d7", "Remove condition", () => {
      if (parent.children.length > 1 || prefix === "rule" && editing?.detector === "builtin") row.remove();
      $(`${prefix}-add-condition`).disabled = parent.children.length >= 10;
    }));
    parent.append(row); $(`${prefix}-add-condition`).disabled = parent.children.length >= 10;
  }
  function readConditions(prefix) {
    const conditions = [...$(`${prefix}-conditions`).children].map((row) => ({
      field: row.querySelector('[data-key="field"]').value,
      operator: row.querySelector('[data-key="operator"]').value,
      values: row.querySelector('[data-key="field"]').value === "secret_pattern"
        ? [...row.querySelector('[data-key="patterns"]').selectedOptions].map((option) => option.value)
        : row.querySelector('[data-key="values"]').value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean),
    }));
    if (conditions.some((condition) => !condition.values.length || condition.values.length > 20 || condition.values.some((value) => value.length > 200))) throw new Error("Each condition needs 1-20 values, at most 200 characters each.");
    if (conditions.some((condition) => condition.operator === "command_prefix" && condition.field !== "command")) throw new Error("Command prefix matching requires the Command field.");
    return conditions;
  }
  function clearPreview() {
    previewGeneration += 1;
    $("ignore-preview").hidden = true; $("ignore-test-error").hidden = true;
    $("ignore-editor-error").hidden = true;
  }
  function updateIgnoreKind(selectedRule = $("ignore-rule").value) {
    const text = $("ignore-kind").value === "text";
    $("ignore-text-fields").hidden = !text; $("ignore-text-fields").disabled = !text;
    $("ignore-tool-fields").hidden = text; $("ignore-tool-fields").disabled = text;
    const choices = text ? [["secret-in-both", "Both (context and output)"], ["secret-in-context", "Input / model context"], ["secret-in-output", "Model / tool output"]] : rules.map((rule) => [rule.id, rule.name]);
    $("ignore-rule").replaceChildren(...choices.map(([value, name]) => new Option(name, value)));
    $("ignore-rule").value = choices.some(([value]) => value === selectedRule) ? selectedRule : text ? "secret-in-both" : "secret-in-output";
    clearPreview();
  }
  function readIgnoreEntry() {
    const text = $("ignore-kind").value === "text";
    return {
      id: $("ignore-id").value, name: $("ignore-name").value.trim() || "Pattern preview",
      rule_id: $("ignore-rule").value, enabled: $("ignore-enabled").checked,
      conditions: text ? [] : readConditions("ignore"),
      pattern: text ? {text: $("ignore-pattern-text").value, mode: $("ignore-pattern-mode").value, case_sensitive: $("ignore-pattern-case").checked} : null,
    };
  }
  function updatePatternMode() {
    const fingerprint = $("ignore-pattern-mode").value === "sha256";
    $("ignore-pattern-label").textContent = fingerprint ? "SHA-256 fingerprint" : "Matched text";
    $("ignore-pattern-case").disabled = fingerprint;
    if (fingerprint) $("ignore-pattern-case").checked = true;
    clearPreview();
  }
  function openIgnoreEditor(entry = null, draft = false) {
    candidateAlert = null; alertCandidates = [];
    $("ignore-candidate-field").hidden = true; $("ignore-candidate").replaceChildren();
    $("ignore-save").disabled = false;
    editingIgnore = draft ? null : entry;
    $("ignore-editor-form").reset(); $("ignore-editor-error").hidden = true;
    $("ignore-editor-title").textContent = entry && !draft ? "Edit ignore entry" : "New ignore entry";
    $("ignore-id").value = entry?.id || `ignore-${crypto.randomUUID().slice(0, 8)}`;
    $("ignore-id").readOnly = Boolean(entry) && !draft;
    $("ignore-name").value = entry?.name || "";
    $("ignore-enabled").checked = entry?.enabled ?? true;
    $("ignore-kind").value = !entry || entry.pattern ? "text" : "arguments";
    $("ignore-pattern-text").value = entry?.pattern?.text || "";
    $("ignore-pattern-mode").value = entry?.pattern?.mode || "literal";
    $("ignore-pattern-case").checked = entry?.pattern?.case_sensitive ?? true;
    updatePatternMode();
    $("ignore-advanced").open = false;
    updateIgnoreKind(entry?.rule_id || "secret-in-both");
    $("ignore-conditions").replaceChildren();
    for (const condition of entry?.conditions || [{field: "command", operator: "command_prefix", values: []}]) addCondition(condition, "ignore");
    $("ignore-editor-dialog").showModal();
  }
  function selectCandidate() {
    const identifier = alertCandidates[Number($("ignore-candidate").value)];
    if (!identifier || !candidateAlert) return;
    clearPreview(); $("ignore-pattern-text").value = identifier.ignore_fingerprint;
    $("ignore-pattern-mode").value = "sha256"; $("ignore-pattern-case").checked = true;
    updatePatternMode();
  }
  async function addAlertIgnore(alert) {
    const draft = await api(`/api/alerts/${alert.alert_id}/ignore-draft`, {method: "POST"});
    openIgnoreEditor(draft.entry, true);
    candidateAlert = alert; alertCandidates = draft.candidates;
    if (alertCandidates.length) {
      $("ignore-candidate-field").hidden = alertCandidates.length < 2;
      $("ignore-candidate").replaceChildren(...alertCandidates.map((identifier, index) => new Option(`${identifier.mask} / ${identifier.provider}`, String(index))));
      selectCandidate();
    }
  }
  $("ignore-candidate").addEventListener("change", selectCandidate);
  $("ignore-editor-dialog").addEventListener("close", () => {
    if (candidateAlert) $("ignore-editor-form").reset();
    candidateAlert = null; alertCandidates = [];
    $("ignore-candidate").replaceChildren(); $("ignore-candidate-field").hidden = true;
  });
  $("ignore-kind").addEventListener("change", () => updateIgnoreKind());
  $("ignore-pattern-mode").addEventListener("change", updatePatternMode);
  for (const id of ["ignore-pattern-text", "ignore-pattern-mode", "ignore-pattern-case", "ignore-test-text", "ignore-rule", "ignore-enabled"]) $(id).addEventListener("input", clearPreview);
  $("ignore-test").addEventListener("click", async () => {
    clearPreview();
    const current = previewGeneration;
    $("ignore-test").disabled = true;
    try {
      const report = await api("/api/alert-pattern-preview", {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify({entry: readIgnoreEntry(), sample: $("ignore-test-text").value})});
      if (current !== previewGeneration || !$("ignore-editor-dialog").open) return;
      const noun = (count, singular, plural = `${singular}s`) => `${count} ${count === 1 ? singular : plural}`;
      $("ignore-preview-summary").textContent = `${noun(report.match_count, "text match", "text matches")}${report.limited ? "+" : ""} / ${noun(report.ignored_signals, "ignored signal")} / ${noun(report.remaining_signals, "remaining signal")}`;
      $("ignore-preview-outcome").textContent = report.would_alert ? "A secret alert would still be raised." : "No secret alert for this sample.";
      $("ignore-preview-redacted").textContent = report.redacted;
      $("ignore-preview").hidden = false;
    } catch (failure) {if (current === previewGeneration) showError("ignore-test-error", failure);}
    finally {$("ignore-test").disabled = false;}
  });
  $("ignore-new").addEventListener("click", () => openIgnoreEditor());
  $("ignore-editor-cancel").addEventListener("click", () => $("ignore-editor-dialog").close());
  $("ignore-add-condition").addEventListener("click", () => addCondition(undefined, "ignore"));
  $("ignore-editor-form").addEventListener("submit", async (event) => {
    event.preventDefault(); $("ignore-save").disabled = true; $("ignore-editor-error").hidden = true;
    try {
      const entry = readIgnoreEntry();
      await writeIgnores([...ignores.filter((item) => item.id !== editingIgnore?.id), entry]);
      $("ignore-editor-dialog").close();
    } catch (failure) {showError("ignore-editor-error", failure);}
    finally {$("ignore-save").disabled = false;}
  });
  function openEditor(rule = null) {
    editing = rule;
    $("rule-editor-form").reset(); $("rule-editor-error").hidden = true;
    $("rule-editor-title").textContent = rule ? "Edit rule" : "New rule";
    $("rule-id").value = rule?.id || `custom-${crypto.randomUUID().slice(0, 8)}`;
    $("rule-id").readOnly = Boolean(rule);
    $("rule-name").value = rule?.name || "";
    $("rule-description").value = rule?.description || "";
    $("rule-severity").value = rule?.severity || "medium";
    $("rule-category").value = rule?.category || "execution";
    $("rule-enabled").checked = rule?.enabled ?? true;
    $("rule-conditions").replaceChildren();
    for (const condition of rule?.conditions ?? [undefined]) addCondition(condition);
    $("rule-add-condition").disabled = $("rule-conditions").children.length >= 10;
    $("rule-editor-dialog").showModal();
  }
  $("rule-new").addEventListener("click", () => openEditor());
  $("rule-editor-cancel").addEventListener("click", () => $("rule-editor-dialog").close());
  $("rule-add-condition").addEventListener("click", () => addCondition());
  $("rule-editor-form").addEventListener("submit", async (event) => {
    event.preventDefault(); $("rule-save").disabled = true; $("rule-editor-error").hidden = true;
    try {
      const conditions = readConditions("rule");
      const rule = {id: $("rule-id").value, name: $("rule-name").value.trim(), description: $("rule-description").value.trim(), severity: $("rule-severity").value, category: $("rule-category").value, enabled: $("rule-enabled").checked, detector: editing?.detector || "conditions", conditions};
      await api(editing ? `/api/alert-rules/${editing.id}` : "/api/alert-rules", {method: editing ? "PUT" : "POST", headers: {"content-type": "application/json"}, body: JSON.stringify({schema_version: 1, rules: [rule]})});
      $("rule-editor-dialog").close(); await onChanged();
    } catch (failure) {showError("rule-editor-error", failure);}
    finally {$("rule-save").disabled = false;}
  });
  $("rules-import").addEventListener("click", () => {
    pendingImport = null; $("rule-import-file").value = ""; $("rule-import-preview").replaceChildren();
    $("rule-import-error").hidden = true; $("rule-import-confirm").disabled = true;
    $("rule-import-dialog").showModal();
  });
  $("rule-import-cancel").addEventListener("click", () => $("rule-import-dialog").close());
  $("rule-import-file").addEventListener("change", async () => {
    pendingImport = null; $("rule-import-confirm").disabled = true;
    $("rule-import-error").hidden = true; $("rule-import-preview").replaceChildren();
    const file = $("rule-import-file").files[0];
    if (!file) return;
    try {
      if (file.size > 1048576) throw new Error("Rule imports are limited to 1 MiB.");
      const bundle = JSON.parse(await file.text());
      if (bundle.schema_version !== 1 || !Array.isArray(bundle.rules) || bundle.rules.length > 105 || (bundle.ignores !== undefined && (!Array.isArray(bundle.ignores) || bundle.ignores.length > 100))) throw new Error("Expected a version 1 bundle with up to 100 custom rules, 5 built-ins, and 100 ignore entries.");
      $("rule-import-preview").append(node("p", `${bundle.rules.length} rules ready for validation`));
      for (const rule of bundle.rules) $("rule-import-preview").append(node("p", `${rule.name || "Unnamed"} / ${rule.id || "Missing ID"}`));
      for (const entry of bundle.ignores || []) $("rule-import-preview").append(node("p", `Ignore: ${entry.name || "Unnamed"} / ${entry.rule_id || "Missing rule"}`));
      pendingImport = bundle; $("rule-import-confirm").disabled = false;
    } catch (failure) {showError("rule-import-error", failure);}
  });
  $("rule-import-confirm").addEventListener("click", async () => {
    if (!pendingImport) return;
    $("rule-import-confirm").disabled = true;
    try {
      await api("/api/alert-rules", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify(pendingImport)});
      $("rule-import-dialog").close(); await onChanged();
    } catch (failure) {showError("rule-import-error", failure);}
    finally {$("rule-import-confirm").disabled = false;}
  });
  $("rules-export").addEventListener("click", () => {
    const bundle = {schema_version: 1, rules: rules.map(cleanRule), ignores};
    const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], {type: "application/json"}));
    const link = node("a"); link.href = url; link.download = "sitrails-alert-rules.json";
    document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  $("rule-delete-cancel").addEventListener("click", () => $("rule-delete-dialog").close());
  $("rule-delete-confirm").addEventListener("click", async () => {
    if (!deleting) return;
    $("rule-delete-confirm").disabled = true;
    try {await api(`/api/alert-rules/${deleting.id}`, {method: "DELETE"}); $("rule-delete-dialog").close(); await onChanged();}
    catch (failure) {showError("rule-delete-error", failure);}
    finally {$("rule-delete-confirm").disabled = false;}
  });
  for (const view of ["findings", "rules"]) $(`alerts-view-${view}`).addEventListener("click", () => {
    $("alerts-section").dataset.view = view;
    for (const name of ["findings", "rules"]) $(`alerts-view-${name}`).setAttribute("aria-selected", String(name === view));
  });
  return {refresh, addAlertIgnore};
}