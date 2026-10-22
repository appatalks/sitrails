export function createRuleManager({api, node, onChanged}) {
  const $ = (id) => document.getElementById(id);
  let rules = [];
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
  function cleanRule(rule) {
    const {builtin, version, ...definition} = rule;
    return definition;
  }
  function render() {
    $("rules-count").textContent = `${rules.filter((rule) => rule.enabled).length} active / ${rules.length} total`;
    $("rules-export").disabled = !rules.some((rule) => !rule.builtin);
    const list = $("rules-list"); list.replaceChildren();
    for (const rule of rules) {
      const item = node("article", undefined, "rule-item"); item.dataset.ruleId = rule.id;
      const heading = node("header");
      heading.append(node("h3", rule.name), node("span", rule.severity, `rule-severity ${rule.severity}`));
      item.append(heading, node("p", rule.description), node("p", `${rule.builtin ? "Built-in" : "Custom"} / ${rule.id}`, "rule-meta"));
      if (rule.conditions) {
        const conditions = node("ul", undefined, "rule-conditions");
        for (const condition of rule.conditions) conditions.append(node("li", `${condition.field} ${condition.operator === "contains_all" ? "contains all" : "contains any"}: ${condition.values.join(", ")}`));
        item.append(conditions);
      }
      const actions = node("div", undefined, "rule-actions");
      const label = node("label");
      const enabled = node("input"); enabled.type = "checkbox"; enabled.checked = rule.enabled;
      enabled.disabled = rule.builtin; enabled.setAttribute("aria-label", `Enable ${rule.name}`);
      enabled.addEventListener("change", async () => {
        enabled.disabled = true;
        try {await writeRule({...cleanRule(rule), enabled: enabled.checked});}
        catch (failure) {enabled.checked = rule.enabled; showError("rules-error", failure);}
        finally {enabled.disabled = false;}
      });
      label.append(enabled, node("span", rule.enabled ? "Enabled" : "Disabled")); actions.append(label);
      if (!rule.builtin) {
        actions.append(button("\u270e", `Edit ${rule.name}`, () => openEditor(rule)));
        actions.append(button("\u00d7", `Delete ${rule.name}`, () => {
          deleting = rule; $("rule-delete-name").textContent = rule.name;
          $("rule-delete-error").hidden = true; $("rule-delete-dialog").showModal();
        }));
      }
      item.append(actions); list.append(item);
    }
  }
  async function refresh() {
    try {
      const report = await api("/api/alert-rules");
      const next = JSON.stringify(report.rules);
      if (next !== signature) {rules = report.rules; signature = next; render();}
      $("rules-error").hidden = true;
    } catch (failure) {showError("rules-error", failure);}
  }
  function addCondition(condition = {field: "command", operator: "contains_any", values: []}) {
    const parent = $("rule-conditions");
    if (parent.children.length >= 10) return;
    const row = node("fieldset", undefined, "rule-condition");
    row.append(node("legend", "Condition"));
    for (const [key, title, choices] of [
      ["field", "Field", [["command", "Command"], ["path", "File path"], ["tool", "Tool name"]]],
      ["operator", "Match", [["contains_any", "Contains any"], ["contains_all", "Contains all"]]],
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
    row.append(button("\u00d7", "Remove condition", () => {
      if (parent.children.length > 1) row.remove();
      $("rule-add-condition").disabled = parent.children.length >= 10;
    }));
    parent.append(row); $("rule-add-condition").disabled = parent.children.length >= 10;
  }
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
    for (const condition of rule?.conditions || [undefined]) addCondition(condition);
    $("rule-editor-dialog").showModal();
  }
  $("rule-new").addEventListener("click", () => openEditor());
  $("rule-editor-cancel").addEventListener("click", () => $("rule-editor-dialog").close());
  $("rule-add-condition").addEventListener("click", () => addCondition());
  $("rule-editor-form").addEventListener("submit", async (event) => {
    event.preventDefault(); $("rule-save").disabled = true; $("rule-editor-error").hidden = true;
    try {
      const conditions = [...$("rule-conditions").children].map((row) => ({
        field: row.querySelector('[data-key="field"]').value,
        operator: row.querySelector('[data-key="operator"]').value,
        values: row.querySelector('[data-key="values"]').value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean),
      }));
      if (conditions.some((condition) => !condition.values.length || condition.values.length > 20 || condition.values.some((value) => value.length > 200))) throw new Error("Each condition needs 1-20 values, at most 200 characters each.");
      const rule = {id: $("rule-id").value, name: $("rule-name").value.trim(), description: $("rule-description").value.trim(), severity: $("rule-severity").value, category: $("rule-category").value, enabled: $("rule-enabled").checked, conditions};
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
      if (file.size > 131072) throw new Error("Rule imports are limited to 128 KiB.");
      const bundle = JSON.parse(await file.text());
      if (bundle.schema_version !== 1 || !Array.isArray(bundle.rules) || !bundle.rules.length || bundle.rules.length > 100) throw new Error("Expected a version 1 rule bundle with 1-100 rules.");
      $("rule-import-preview").append(node("p", `${bundle.rules.length} rules ready for validation`));
      for (const rule of bundle.rules) $("rule-import-preview").append(node("p", `${rule.name || "Unnamed"} / ${rule.id || "Missing ID"}`));
      pendingImport = bundle; $("rule-import-confirm").disabled = false;
    } catch (failure) {showError("rule-import-error", failure);}
  });
  $("rule-import-confirm").addEventListener("click", async () => {
    if (!pendingImport) return;
    $("rule-import-confirm").disabled = true;
    try {
      await api("/api/alert-rules", {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify(pendingImport)});
      $("rule-import-dialog").close(); await onChanged();
    } catch (failure) {showError("rule-import-error", failure);}
    finally {$("rule-import-confirm").disabled = false;}
  });
  $("rules-export").addEventListener("click", () => {
    const bundle = {schema_version: 1, rules: rules.filter((rule) => !rule.builtin).map(cleanRule)};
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
  return {refresh};
}