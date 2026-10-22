export function createStartupSettings({api, node}) {
  const $ = (id) => document.getElementById(id);
  const fields = ["home", "upstream", "port", "max_body_bytes", "timeout_seconds", "max_concurrent", "capture_content", "proxy_enabled", "otel_enabled", "copilot_sessions", "copilot_auto_discover", "eva_enabled", "eva_db", "lmstudio_enabled", "lmstudio_port", "s3_bucket", "s3_prefix", "s3_region", "s3_profile", "s3_use_keyring"];
  const toggles = new Set(["capture_content", "proxy_enabled", "otel_enabled", "copilot_auto_discover", "eva_enabled", "lmstudio_enabled", "s3_use_keyring"]);
  const numbers = new Set(["port", "max_body_bytes", "timeout_seconds", "max_concurrent", "lmstudio_port"]);
  let state = null;
  let reconnectTimer = null;
  let credentialsChanged = false;
  const secretFields = ["s3-access-key-id", "s3-secret-access-key", "s3-session-token"];
  function clearSecrets() {
    for (const id of secretFields) $(id).value = "";
  }
  function credentialError(message) {
    $("s3-credentials-error").textContent = message;
    $("s3-credentials-error").hidden = false;
  }
  async function loadCredentials() {
    try {
      const report = await api("/api/s3-credentials");
      $("s3-keyring-status").textContent = !report.available ? "System keyring unavailable or locked." : report.stored ? "Credentials stored in the system keyring." : "No credentials stored in the system keyring.";
      $("s3-credentials-save").disabled = !report.available;
      $("s3-credentials-remove").disabled = !report.available || !report.stored;
      for (const id of secretFields) $(id).disabled = !report.available;
    } catch {
      $("s3-keyring-status").textContent = "System keyring status unavailable.";
      $("s3-credentials-save").disabled = true;
      $("s3-credentials-remove").disabled = true;
      for (const id of secretFields) $(id).disabled = true;
    }
  }
  async function updateCredentials(method, credentials) {
    $("s3-credentials-save").disabled = true;
    $("s3-credentials-remove").disabled = true;
    $("s3-credentials-error").hidden = true;
    try {
      await api("/api/s3-credentials", {method, headers: {"content-type": "application/json"}, ...(credentials ? {body: JSON.stringify(credentials)} : {})});
      credentialsChanged = true;
      $("startup-status").textContent = "Saved changes are pending a restart.";
      $("startup-restart").disabled = !state.restart_supported;
    } catch {
      credentialError("Credential change failed. Check that the system keyring is unlocked and available.");
    } finally {
      clearSecrets();
      await loadCredentials();
    }
  }
  $("s3-credentials-save").addEventListener("click", () => {
    const credentials = {access_key_id: $("s3-access-key-id").value, secret_access_key: $("s3-secret-access-key").value, session_token: $("s3-session-token").value};
    clearSecrets();
    if (!credentials.access_key_id || !credentials.secret_access_key) {
      credentialError("Access key ID and secret access key are required.");
      return;
    }
    void updateCredentials("PUT", credentials);
  });
  $("s3-credentials-remove").addEventListener("click", () => {
    clearSecrets();
    if (window.confirm("Remove stored S3 credentials? Restart the recorder to stop using credentials already loaded in memory.")) void updateCredentials("DELETE");
  });
  $("settings-dialog").addEventListener("close", clearSecrets);
  function error(failure) {
    $("startup-error").textContent = failure.message; $("startup-error").hidden = false;
  }
  function load(report) {
    state = report;
    credentialsChanged = credentialsChanged || Boolean(report.credentials_changed);
    for (const key of fields) {
      const input = $(`startup-${key}`);
      if (toggles.has(key)) input.checked = report.pending[key]; else input.value = report.pending[key];
      input.disabled = report.locked.includes(key);
      input.title = input.disabled ? "Restricted by explicit launch options" : "";
    }
    $("startup-status").textContent = report.restart_required || credentialsChanged ? "Saved changes are pending a restart." : "No pending startup changes.";
    $("forwarding-status").textContent = report.active.s3_bucket ? `Active destination: s3://${report.active.s3_bucket}/${report.active.s3_prefix}` : "Forwarding is disabled.";
    $("startup-locks").textContent = report.locked.length ? `Launch restrictions: ${report.locked.join(", ")}. Relaunch without the corresponding disable flags to allow these options.` : "";
    $("startup-config-path").textContent = `Configuration: ${report.config_path}`;
    $("startup-restart").disabled = (!report.restart_required && !credentialsChanged) || !report.restart_supported;
    $("startup-discard").disabled = !report.restart_required;
    $("startup-manual").hidden = report.restart_supported;
    $("startup-error").hidden = true;
    clearSecrets();
    void loadCredentials();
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
    if (credentialsChanged) summary.append(node("li", "AWS credentials changed in system keyring."));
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