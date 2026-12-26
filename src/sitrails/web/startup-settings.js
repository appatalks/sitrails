export function createStartupSettings({api, node, showSettingsTab}) {
  const $ = (id) => document.getElementById(id);
  const fields = ["home", "upstream", "port", "max_body_bytes", "timeout_seconds", "max_concurrent", "capture_content", "proxy_enabled", "otel_enabled", "copilot_sessions", "copilot_auto_discover", "eva_enabled", "eva_db", "lmstudio_enabled", "lmstudio_port", "s3_bucket", "s3_prefix", "s3_region", "s3_profile", "s3_use_keyring"];
  const toggles = new Set(["capture_content", "proxy_enabled", "otel_enabled", "copilot_auto_discover", "eva_enabled", "lmstudio_enabled", "s3_use_keyring"]);
  const numbers = new Set(["port", "max_body_bytes", "timeout_seconds", "max_concurrent", "lmstudio_port"]);
  let state = null;
  let reconnectTimer = null;
  let forwardingTimer = null;
  let credentialsChanged = false;
  let loginReport = null;
  const purgeOperationKey = "sitrails-purge-operation";
  // Native window engines can expose sessionStorage while localStorage is
  // undefined or throws; the purge operation ID only needs to survive
  // in-page retries, so fall back to any working store.
  let purgeStore = null;
  function purgeStorage() {
    if (purgeStore) return purgeStore;
    const candidates = [];
    try {candidates.push(window.localStorage);} catch {}
    try {candidates.push(window.sessionStorage);} catch {}
    for (const storage of candidates) {
      try {
        if (storage && typeof storage.setItem === "function") {
          storage.setItem(`${purgeOperationKey}-probe`, "1");
          storage.removeItem(`${purgeOperationKey}-probe`);
          purgeStore = storage;
          return storage;
        }
      } catch {}
    }
    return null;
  }
  function readPurgeOperationId() {
    try {return purgeStorage()?.getItem(purgeOperationKey) ?? null;}
    catch {return null;}
  }
  function savePurgeOperationId(operationId) {
    try {
      const storage = purgeStorage();
      if (!storage) return false;
      storage.setItem(purgeOperationKey, operationId);
      return true;
    } catch {return false;}
  }
  function removePurgeOperationId() {
    try {purgeStorage()?.removeItem(purgeOperationKey);}
    catch {}
  }
  async function apiWithin(path, options, timeout) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {return await api(path, {...options, signal: controller.signal});}
    finally {clearTimeout(timer);}
  }
  function showPurgeResult(result) {
    $("purge-result").hidden = false;
    $("purge-result").textContent = ["completed", "completed_with_warning"].includes(result.status) ? `Local logs purged: ${result.events.toLocaleString()} events, ${result.trails.toLocaleString()} Trails, and ${result.objects.toLocaleString()} payloads removed. Recording resumed with a fresh capture boundary.${result.status === "completed_with_warning" ? " SQLite space reclamation was not completed." : ""}` : result.status === "incomplete" ? "Local logs were removed, but payload cleanup is incomplete. Restart the managed recorder to resume cleanup." : result.status === "accepted" ? "Purge is pending. Restart the managed recorder to retry." : result.status === "failed_before_deletion" ? "Local log purge failed before deletion. No local evidence was deleted." : `Local log purge failed: ${result.message} Inspect local evidence before retrying; some data may already have been removed.`;
  }
  function loginControls() {
    const enabled = $("login-enabled").checked;
    if (!enabled) $("login-tray").checked = false;
    $("login-enabled").disabled = !loginReport?.supported;
    $("login-tray").disabled = !loginReport?.supported || !enabled || (!loginReport.tray_available && !$("login-tray").checked);
    $("login-save").disabled = !loginReport?.supported;
  }
  function showLogin(report) {
    loginReport = report;
    $("login-enabled").checked = report.enabled;
    $("login-tray").checked = report.tray;
    loginControls();
    $("login-status").textContent = !report.supported ? "Login startup is unavailable on this platform." : !report.tray_available ? "Tray dependencies are unavailable in this installation." : report.enabled ? "Enabled for future logins." : "Disabled.";
  }
  async function loadLogin() {
    $("login-error").hidden = true;
    try {showLogin(await api("/api/login-startup"));}
    catch {
      loginReport = null;
      loginControls();
      $("login-status").textContent = "Login startup status unavailable.";
    }
  }
  $("login-enabled").addEventListener("change", loginControls);
  $("login-tray").addEventListener("change", loginControls);
  $("login-startup-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    $("login-save").disabled = true;
    $("login-error").hidden = true;
    try {
      showLogin(await api("/api/login-startup", {
        method: "PUT", headers: {"content-type": "application/json"},
        body: JSON.stringify({enabled: $("login-enabled").checked, tray: $("login-tray").checked}),
      }));
      $("login-status").textContent = "Saved. Applies at next login.";
    } catch (failure) {
      $("login-error").textContent = failure.message;
      $("login-error").hidden = false;
    } finally {loginControls();}
  });
  async function refreshForwarding() {
    clearTimeout(forwardingTimer);
    try {
      const {s3_forwarding: report} = await api("/api/status");
      if (!report || typeof report.enabled !== "boolean") throw new Error("Missing forwarding status");
      let message = "Forwarding is disabled. Events remain on this workstation.";
      if (report.enabled) {
        const pending = `${report.pending_events.toLocaleString()} events pending.`;
        if (report.last_error) {
          const reason = report.last_error === "KeyringUnavailable" ? "System-keyring credentials are missing, locked, or unavailable." : report.last_error === "ProfileNotFound" ? "The configured AWS profile was not found." : `Upload error: ${report.last_error}.`;
          message = `Forwarding blocked: ${reason} ${pending} Local recording continues if enabled.`;
        } else {
          message = report.pending_events ? `Forwarding enabled: ${pending} No upload error reported.` : "Forwarding up to date: no pending events. No upload error reported.";
        }
      }
      $("forwarding-health").textContent = message;
    } catch {
      $("forwarding-health").textContent = "Forwarding status unavailable. Uploads cannot be confirmed.";
    } finally {
      if (!$("settings-section").hidden) forwardingTimer = setTimeout(refreshForwarding, 5000);
    }
  }
  const secretFields = ["s3-access-key-id", "s3-secret-access-key", "s3-session-token"];
  function clearSecrets() {
    for (const id of secretFields) $(id).value = "";
  }
  function credentialError(message) {
    showSettingsTab("forwarding");
    $("s3-credentials-error").textContent = message;
    $("s3-credentials-error").hidden = false;
    $("s3-credentials-error").scrollIntoView({block: "center"});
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
      $("purge-open").disabled = true;
      $("purge-availability").textContent = "Apply pending startup changes before purging local logs.";
      if (method === "PUT") {
        $("startup-s3_use_keyring").checked = true;
        $("startup-s3_profile").value = "";
      }
      $("startup-status").textContent = "Saved changes are pending a restart.";
      $("startup-restart").disabled = !state.restart_supported;
      return true;
    } catch {
      credentialError("Credential change failed. Check that the system keyring is unlocked and available.");
      return false;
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
  for (const id of secretFields) $(id).addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing) {
      event.preventDefault();
      $("s3-credentials-save").click();
    }
  });
  $("s3-credentials-remove").addEventListener("click", () => {
    clearSecrets();
    if (window.confirm("Remove stored S3 credentials? Restart the recorder to stop using credentials already loaded in memory.")) void updateCredentials("DELETE");
  });
  function close() {
    clearSecrets();
    clearTimeout(forwardingTimer);
  }
  function error(failure) {
    $("startup-error").textContent = failure.message; $("startup-error").hidden = false;
  }
  function load(report) {
    state = report;
    void loadLogin();
    credentialsChanged = credentialsChanged || Boolean(report.credentials_changed);
    for (const key of fields) {
      const input = $(`startup-${key}`);
      if (toggles.has(key)) input.checked = report.pending[key]; else input.value = report.pending[key];
      input.disabled = report.locked.includes(key);
      input.title = input.disabled ? "Restricted by explicit launch options" : "";
    }
    $("startup-status").textContent = report.purge_recovery_blocked ? "Purge recovery is incomplete. Restart to retry." : report.restart_required || credentialsChanged ? "Saved changes are pending a restart." : report.stage === "catching_up" ? "Recorder is catching up." : report.stage === "degraded" ? "Collector scan failed; retrying." : "No pending startup changes.";
    $("forwarding-status").textContent = report.active.s3_bucket ? `Set destination: s3://${report.active.s3_bucket}/${report.active.s3_prefix}` : "Forwarding is disabled.";
    $("startup-locks").textContent = report.locked.length ? `Launch restrictions: ${report.locked.join(", ")}. Relaunch without the corresponding disable flags to allow these options.` : "";
    $("startup-config-path").textContent = `Configuration: ${report.config_path}`;
    $("startup-restart").disabled = !report.restart_supported;
    $("startup-discard").disabled = !report.restart_required;
    $("startup-manual").hidden = report.restart_supported;
    $("startup-error").hidden = true;
    $("purge-open").disabled = report.purge_recovery_blocked || !report.restart_supported || report.restart_required || credentialsChanged;
    $("purge-storage").textContent = `Local data directory: ${report.active.home}`;
    $("purge-availability").textContent = !report.restart_supported ? "In-app purge requires launching with sitrails start. Otherwise stop the recorder and use sitrails purge --confirm." : report.restart_required || credentialsChanged ? "Apply pending startup changes before purging local logs." : "";
    $("purge-result").hidden = !report.purge_result;
    if (report.purge_result) {
      showPurgeResult(report.purge_result);
      if (["completed", "completed_with_warning", "failed_before_deletion"].includes(report.purge_result.status) && report.purge_result.operation_id === readPurgeOperationId()) removePurgeOperationId();
    }
    clearSecrets();
    void loadCredentials();
    $("forwarding-health").textContent = "Checking forwarding status...";
    void refreshForwarding();
  }
  async function saveSettings() {
    if (!$("startup-form").reportValidity()) return false;
    $("s3-credentials-error").hidden = true;
    $("startup-save").disabled = true; $("startup-restart").disabled = true; $("startup-error").hidden = true;
    try {
      const credentials = {access_key_id: $("s3-access-key-id").value, secret_access_key: $("s3-secret-access-key").value, session_token: $("s3-session-token").value};
      if (Object.values(credentials).some(Boolean)) {
        if (!credentials.access_key_id || !credentials.secret_access_key) {
          credentialError("Access key ID and secret access key are required.");
          return false;
        }
        if (!await updateCredentials("PUT", credentials)) return false;
      }
      const desired = {};
      for (const key of fields) {
        const input = $(`startup-${key}`);
        desired[key] = toggles.has(key) ? input.checked : numbers.has(key) ? Number(input.value) : input.value.trim();
      }
      const report = await api("/api/startup-settings", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify(desired)});
      load(report);
      return true;
    } catch (failure) {error(failure); return false;}
    finally {$("startup-save").disabled = false; $("startup-restart").disabled = !state.restart_supported;}
  }
  $("startup-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    await saveSettings();
  });
  $("startup-discard").addEventListener("click", async () => {
    $("startup-discard").disabled = true;
    try {load(await api("/api/startup-settings", {method: "PUT", headers: {"content-type": "application/json"}, body: JSON.stringify(state.active)}));}
    catch (failure) {error(failure); $("startup-discard").disabled = false;}
  });
  $("startup-restart").addEventListener("click", async () => {
    if (!await saveSettings()) return;
    const summary = $("restart-changes"); summary.replaceChildren();
    if (credentialsChanged) summary.append(node("li", "AWS credentials changed in system keyring."));
    for (const key of fields) if (state.active[key] !== state.pending[key]) summary.append(node("li", `${key}: ${String(state.active[key]) || "(automatic)"} -> ${String(state.pending[key]) || "(automatic)"}`));
    $("restart-next-url").textContent = state.next_url;
    $("restart-error").hidden = true; $("restart-confirm-dialog").showModal();
  });
  $("restart-cancel").addEventListener("click", () => $("restart-confirm-dialog").close());
  $("purge-open").addEventListener("click", () => {
    $("purge-error").hidden = true;
    $("purge-confirm-dialog").showModal();
  });
  $("purge-cancel").addEventListener("click", () => $("purge-confirm-dialog").close());
  async function restartRecorder(purge = false) {
    const action = purge ? "purge" : "restart";
    $(`${action}-confirm`).disabled = true;
    let operationId = null;
    try {
      if (purge) {
        operationId = readPurgeOperationId() || crypto.randomUUID();
        if (!savePurgeOperationId(operationId)) {
          throw new Error(
            "Browser storage is unavailable, so this window cannot safely retry a purge. " +
            "Use sitrails purge --confirm from a terminal."
          );
        }
      }
      const options = {method: "POST", ...(purge ? {headers: {"content-type": "application/json"}, body: JSON.stringify({confirm: "purge-local-events", operation_id: operationId})} : {})};
      const response = purge ? await apiWithin(`/api/${action}`, options, 15000) : await api(`/api/${action}`, options);
      if (purge && ["completed", "completed_with_warning", "failed_before_deletion"].includes(response.status)) {
        removePurgeOperationId();
        $(`${action}-confirm-dialog`).close();
        showPurgeResult(response);
        return;
      }
      $(`${action}-confirm-dialog`).close();
      $("startup-status").textContent = purge ? "Stopping recorder for local log purge..." : "Restarting recorder...";
      $("purge-open").disabled = true;
      if (purge) {
        $("purge-result").hidden = false;
        $("purge-result").textContent = "Stopping recorder for local log purge...";
      }
      $("startup-restart").disabled = true; $("startup-save").disabled = true;
      const nextUrl = `${response.url}/#settings`;
      const link = $("startup-reconnect"); link.href = nextUrl; link.hidden = false;
      if (response.url !== location.origin) {
        reconnectTimer = setTimeout(() => location.assign(nextUrl), 1500);
        return;
      }
      const deadline = performance.now() + (purge ? 120000 : 30000);
      let attempts = 0;
      async function reconnect() {
        const remaining = deadline - performance.now();
        if (remaining <= 0) {
          error(new Error("Automatic reconnect timed out. Use Open restarted recorder or restart from the terminal."));
          return;
        }
        const controller = new AbortController();
        const attemptTimer = setTimeout(() => controller.abort(), Math.min(2000, remaining));
        try {
          const report = await api("/api/settings", {signal: controller.signal});
          if (performance.now() >= deadline) throw new Error("Reconnect deadline elapsed");
          if (report.startup.restarting || report.startup.restart_required) throw new Error("Restart pending");
          if (location.href === nextUrl) location.reload(); else location.assign(nextUrl);
          return;
        } catch {
          const timeLeft = deadline - performance.now();
          if (timeLeft > 0) {
            const delay = Math.min(2000, 250 * 2 ** Math.min(attempts++, 3));
            reconnectTimer = setTimeout(reconnect, Math.min(timeLeft, delay * (0.8 + Math.random() * 0.4)));
          } else error(new Error("Automatic reconnect timed out. Use Open restarted recorder or restart from the terminal."));
        } finally {clearTimeout(attemptTimer);}
      }
      reconnectTimer = setTimeout(reconnect, 500);
    } catch (failure) {
      let message = failure.message;
      if (purge && (failure.name === "AbortError" || failure instanceof TypeError)) {
        message = "Purge acceptance is unknown. Check the recorder before retrying; the same operation ID will be reused.";
        try {
          const result = await apiWithin(`/api/purge/${operationId}`, {}, 2000);
          if (["completed", "completed_with_warning", "failed_before_deletion"].includes(result.status)) {
            removePurgeOperationId();
            $(`${action}-confirm-dialog`).close();
            showPurgeResult(result);
            return;
          }
          message = `Purge status: ${result.status}. Check the recorder before retrying.`;
        } catch {}
      }
      $(`${action}-error`).textContent = message; $(`${action}-error`).hidden = false;
    } finally {$(`${action}-confirm`).disabled = false;}
  }
  $("restart-confirm").addEventListener("click", () => restartRecorder());
  $("purge-confirm").addEventListener("click", () => restartRecorder(true));
  window.addEventListener("pagehide", () => {
    clearTimeout(reconnectTimer);
    clearTimeout(forwardingTimer);
  });
  return {load, close};
}