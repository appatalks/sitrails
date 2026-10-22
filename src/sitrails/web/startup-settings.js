export function createStartupSettings({api, node}) {
  const $ = (id) => document.getElementById(id);
  const fields = ["home", "upstream", "port", "max_body_bytes", "timeout_seconds", "max_concurrent", "capture_content", "proxy_enabled", "otel_enabled", "copilot_sessions", "copilot_auto_discover", "eva_enabled", "eva_db", "lmstudio_enabled", "lmstudio_port"];
  const toggles = new Set(["capture_content", "proxy_enabled", "otel_enabled", "copilot_auto_discover", "eva_enabled", "lmstudio_enabled"]);
  const numbers = new Set(["port", "max_body_bytes", "timeout_seconds", "max_concurrent", "lmstudio_port"]);
  let state = null;
  let reconnectTimer = null;
  function error(failure) {
    $("startup-error").textContent = failure.message; $("startup-error").hidden = false;
  }
  function load(report) {
    state = report;
    for (const key of fields) {
      const input = $(`startup-${key}`);
      if (toggles.has(key)) input.checked = report.pending[key]; else input.value = report.pending[key];
      input.disabled = report.locked.includes(key);
      input.title = input.disabled ? "Restricted by explicit launch options" : "";
    }
    $("startup-status").textContent = report.restart_required ? "Saved changes are pending a restart." : "No pending startup changes.";
    $("startup-locks").textContent = report.locked.length ? `Launch restrictions: ${report.locked.join(", ")}. Relaunch without the corresponding disable flags to allow these options.` : "";
    $("startup-config-path").textContent = `Configuration: ${report.config_path}`;
    $("startup-restart").disabled = !report.restart_required || !report.restart_supported;
    $("startup-discard").disabled = !report.restart_required;
    $("startup-manual").hidden = report.restart_supported;
    $("startup-error").hidden = true;
  }
  $("startup-form").addEventListener("submit", async (event) => {
    event.preventDefault(); $("startup-save").disabled = true; $("startup-error").hidden = true;
    try {
      const desired = {};
      for (const key of fields) {
        const input = $(`startup-${key}`);
        desired[key] = toggles.has(key) ? input.checked : numbers.has(key) ? Number(input.value) : input.value.trim();
      }
      const report = await api("/api/startup-settings", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify(desired)});
      load(report);
    } catch (failure) {error(failure);}
    finally {$("startup-save").disabled = false;}
  });
  $("startup-discard").addEventListener("click", async () => {
    $("startup-discard").disabled = true;
    try {load(await api("/api/startup-settings", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify(state.active)}));}
    catch (failure) {error(failure); $("startup-discard").disabled = false;}
  });
  $("startup-restart").addEventListener("click", () => {
    const summary = $("restart-changes"); summary.replaceChildren();
    for (const key of fields) if (state.active[key] !== state.pending[key]) summary.append(node("li", `${key}: ${String(state.active[key]) || "(automatic)"} -> ${String(state.pending[key]) || "(automatic)"}`));
    $("restart-next-url").textContent = state.next_url;
    $("restart-error").hidden = true; $("restart-confirm-dialog").showModal();
  });
  $("restart-cancel").addEventListener("click", () => $("restart-confirm-dialog").close());
  $("restart-confirm").addEventListener("click", async () => {
    $("restart-confirm").disabled = true;
    try {
      const response = await api("/api/restart", {method: "POST"});
      $("restart-confirm-dialog").close();
      $("startup-status").textContent = "Restarting recorder...";
      $("startup-restart").disabled = true; $("startup-save").disabled = true;
      const link = $("startup-reconnect"); link.href = response.url; link.hidden = false;
      if (response.url !== location.origin) {
        reconnectTimer = setTimeout(() => location.assign(response.url), 1500);
        return;
      }
      const deadline = Date.now() + 30000;
      async function reconnect() {
        try {
          const report = await api("/api/settings");
          if (report.startup.restarting || report.startup.restart_required) throw new Error("Restart pending");
          location.assign(response.url); return;
        } catch {
          if (Date.now() < deadline) reconnectTimer = setTimeout(reconnect, 500);
          else error(new Error("Automatic reconnect timed out. Use Open restarted recorder or restart from the terminal."));
        }
      }
      reconnectTimer = setTimeout(reconnect, 500);
    } catch (failure) {
      $("restart-error").textContent = failure.message; $("restart-error").hidden = false;
    } finally {$("restart-confirm").disabled = false;}
  });
  window.addEventListener("pagehide", () => clearTimeout(reconnectTimer));
  return {load};
}