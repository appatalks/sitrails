export function createAgentGlass({api, node}) {
  const PAGE_SIZE = 6;
  const COMPLETED_LIMIT = 64;
  const ACTIVE_LIMIT = 64;
  const UNAVAILABLE_LIMIT = 64;
  const TURN_LIMIT = 20;
  const TRANSCRIPT_BYTE_LIMIT = 256 * 1024;
  const FIELD_LIMIT = 8192;
  const TOOL_LIMIT = 16384;
  const SYNC_INTERVAL = 10000;
  const ACTIVE_POLL_MS = 300;
  const IDLE_POLL_MS = 2000;
  const sessions = new Map();
  const scrollStates = new Map();
  const encoder = new TextEncoder();
  let cursor = 0;
  let page = 0;
  let timer = null;
  let running = false;
  let generation = 0;
  let lastSync = 0;
  let needsSync = true;
  let clearError = false;
  let browserRetired = false;
  const coverage = node("p");
  coverage.id = "glass-coverage";
  coverage.setAttribute("role", "status");
  coverage.hidden = true;
  document.getElementById("glass-policy").after(coverage);

  function isLive(session) {
    return !session.detached && (session.status === "active" || session.active_requests > 0);
  }

  function text(value) {
    if (typeof value === "string") return value;
    if (Array.isArray(value)) return value.map((part) => {
      if (typeof part === "string") return part;
      if (!part || typeof part !== "object") return "";
      if (typeof part.text === "string") return part.text;
      if (typeof part.content === "string") return part.content;
      return part.type ? `[${part.type}]` : "";
    }).filter(Boolean).join("\n");
    return "";
  }

  function transcript() {
    return {turns: [], truncated: false};
  }

  function turn() {
    return {context: [], input: [], descriptions: [], reasoning: "", response: "", tools: {}, errors: []};
  }

  function currentTurn(target) {
    if (!target.turns.length) target.turns.push(turn());
    return target.turns[target.turns.length - 1];
  }

  function appendTool(target, call, fallback, timestamp) {
    if (!call || typeof call !== "object") return;
    const key = String(call.index ?? call.id ?? fallback);
    const tool = target.tools[key] || {name: "", arguments: ""};
    if (!tool.timestamp && typeof timestamp === "string") {
      tool.timestamp = timestamp;
      tool.timestamp_precision = "model_response";
      tool.status = "requested";
    }
    const fn = call.function;
    if (call.id) tool.id = call.id;
    if (fn && typeof fn === "object") {
      if (typeof fn.name === "string") tool.name += fn.name;
      if (typeof fn.arguments === "string") tool.arguments += fn.arguments;
    }
    target.tools[key] = tool;
  }

  function consumePayload(target, payload, timestamp) {
    if (!payload || typeof payload !== "object") return;
    if (payload.error) target.errors.push(text(payload.error.message) || "Model request failed");
    const choices = Array.isArray(payload.choices) ? payload.choices : [];
    choices.forEach((choice, choiceIndex) => {
      if (!choice || typeof choice !== "object") return;
      if (typeof choice.text === "string") target.response += choice.text;
      const message = choice.delta || choice.message;
      if (!message || typeof message !== "object") return;
      target.response += text(message.content);
      for (const key of ["reasoning_content", "reasoning", "thinking", "analysis"]) {
        if (typeof message[key] === "string") target.reasoning += message[key];
      }
      if (Array.isArray(message.tool_calls)) {
        message.tool_calls.forEach((call, toolIndex) => appendTool(target, call, `${choiceIndex}:${toolIndex}`, timestamp));
      }
      if (message.function_call) appendTool(target, {index: `${choiceIndex}:legacy`, function: message.function_call}, `${choiceIndex}:legacy`, timestamp);
    });
  }

  function consumeItems(target, items) {
    if (!items.length) return;
    for (const item of items) {
      const payload = item.payload;
      if (item.kind === "request" && payload && typeof payload === "object") {
        const active = turn();
        target.turns.push(active);
        if (Array.isArray(payload.messages)) {
          const lastUser = payload.messages.findLastIndex((message) => message?.role === "user");
          payload.messages.forEach((message, index) => {
            const content = text(message?.content);
            if (!content) return;
            if (index === lastUser) active.input.push(content);
            else active.context.push(content);
          });
        } else {
          const input = text(payload.prompt) || text(payload.input);
          if (input) active.input = [input];
        }
        const context = text(payload.context) || text(payload.instructions);
        if (context) active.context.push(context);
        if (Array.isArray(payload.tools)) {
          for (const tool of payload.tools) {
            const definition = tool?.function && typeof tool.function === "object" ? tool.function : tool;
            if (!definition || typeof definition !== "object") continue;
            const name = typeof definition.name === "string" ? definition.name : "";
            const description = typeof definition.description === "string" ? definition.description : "";
            if (name || description) active.descriptions.push([name, description].filter(Boolean).join(" — "));
          }
        }
      } else if (item.kind === "stream" || item.kind === "complete") {
        consumePayload(currentTurn(target), payload, item.timestamp);
      } else if (["copilot_snapshot", "pi_snapshot", "cli_snapshot"].includes(item.kind) && payload && typeof payload === "object") {
        if (typeof payload.request_id !== "string") continue;
        const snapshot = turn();
        snapshot.request_id = payload.request_id.length <= 512 ? payload.request_id : null;
        if (snapshot.request_id === null) target.truncated = true;
        snapshot.context = typeof payload.context === "string" ? [payload.context] : [];
        snapshot.input = typeof payload.input === "string" ? [payload.input] : [];
        snapshot.response = text(payload.response);
        snapshot.reasoning = text(payload.reasoning);
        snapshot.tools = Array.isArray(payload.tools) ? payload.tools : [];
        if (typeof payload.error === "string") snapshot.errors.push(payload.error);
        if (Array.isArray(payload.errors)) snapshot.errors.push(...payload.errors.map(text).filter(Boolean));
        let index = snapshot.request_id === null ? -1 :
          target.turns.findIndex((item) => item.request_id === snapshot.request_id);
        if (typeof payload.replaces_request_id === "string") {
          const previous = target.turns.findIndex((item) => item.request_id === payload.replaces_request_id);
          if (previous !== -1 && previous !== index) {
            if (index === -1) index = previous;
            else {
              target.turns.splice(previous, 1);
              index = target.turns.findIndex((item) => item.request_id === snapshot.request_id);
            }
          }
        }
        if (index === -1) target.turns.push(snapshot);
        else target.turns[index] = snapshot;
      }
      if (target.turns.length > TURN_LIMIT) {
        target.turns.splice(0, target.turns.length - TURN_LIMIT);
        target.truncated = true;
      }
      for (let index = 0; index < target.turns.length; index += 1) {
        const active = target.turns[index];
        for (const key of ["context", "input", "descriptions", "reasoning", "response", "errors", "tools"]) {
          active[key] = bounded(
            active[key], {remaining: key === "tools" ? TOOL_LIMIT : FIELD_LIMIT}, target, 0,
            key === "response" || key === "reasoning",
          );
        }
      }
    }
    boundTranscriptBytes(target);
  }

  function boundTranscriptBytes(target) {
    const size = (value) => encoder.encode(JSON.stringify(value)).byteLength;
    const sizes = target.turns.map(size);
    let bytes = 2 + Math.max(0, sizes.length - 1) + sizes.reduce((total, item) => total + item, 0);
    while (bytes > TRANSCRIPT_BYTE_LIMIT && target.turns.length > 1) {
      target.turns.shift();
      bytes -= sizes.shift() + 1;
      target.truncated = true;
    }
    let fieldLimit = FIELD_LIMIT;
    let toolLimit = TOOL_LIMIT;
    while (bytes > TRANSCRIPT_BYTE_LIMIT && target.turns.length) {
      target.truncated = true;
      if (fieldLimit === 0 && toolLimit === 0) {
        target.turns.length = 0;
        break;
      }
      fieldLimit = Math.floor(fieldLimit / 2);
      toolLimit = Math.floor(toolLimit / 2);
      const active = target.turns[0];
      for (const key of ["context", "input", "descriptions", "reasoning", "response", "errors", "tools"]) {
        active[key] = bounded(
          active[key], {remaining: key === "tools" ? toolLimit : fieldLimit}, target, 0,
          key === "response" || key === "reasoning",
        );
      }
      bytes = size(target.turns);
    }
  }

  function bounded(value, budget, target, depth = 0, tail = false) {
    if (typeof value === "string") {
      const length = Math.max(0, budget.remaining);
      if (value.length > length) target.truncated = true;
      budget.remaining -= Math.min(value.length, length);
      return tail && length ? value.slice(-length) : value.slice(0, length);
    }
    if (value === null || typeof value !== "object") return value;
    if (depth >= 6) {
      target.truncated = true;
      return Array.isArray(value) ? [] : {};
    }
    const entries = Object.entries(value);
    const result = Array.isArray(value) ? [] : Object.create(null);
    for (const [key, child] of entries.slice(0, 100)) {
      if (budget.remaining <= 0 || key.length > 512) {
        target.truncated = true;
        break;
      }
      budget.remaining -= key.length + 1;
      if (budget.remaining < 0) {
        target.truncated = true;
        break;
      }
      if (Array.isArray(result)) result.push(bounded(child, budget, target, depth + 1));
      else result[key] = bounded(child, budget, target, depth + 1);
    }
    if (entries.length > 100) target.truncated = true;
    return result;
  }

  function save(session) {
    const link = document.createElement("a");
    link.href = `/api/agent-glass/${session.session_id}/log`;
    link.click();
  }

  function section(title, content, className) {
    const element = node("section", undefined, `glass-transcript-section ${className}`);
    element.append(node("h4", `> ${title}`), node("div", content, "glass-prose"));
    return element;
  }

  function toolText(value) {
    if (value === null || value === undefined || value === "") return "";
    return typeof value === "string" ? value : JSON.stringify(value, null, 2);
  }

  function toolContext(tool) {
    if (!tool || typeof tool !== "object") return "";
    const name = typeof tool.name === "string" ? tool.name : (typeof tool.id === "string" ? tool.id : "tool");
    const status = typeof tool.status === "string" ? `[${tool.status}]` : "";
    const lines = [[name, status].filter(Boolean).join(" ")];
    if (typeof tool.message === "string" && tool.message) lines.push(tool.message);
    if (typeof tool.started_at === "string") lines.push(`Started: ${tool.started_at}`);
    if (typeof tool.completed_at === "string") lines.push(`Completed: ${tool.completed_at}`);
    if (typeof tool.duration_ms === "number" && Number.isFinite(tool.duration_ms)) {
      lines.push(`Duration: ${Number(tool.duration_ms.toFixed(2))} ms`);
    }
    if (typeof tool.timestamp === "string") {
      const precision = {
        session_snapshot: "session snapshot; execution time unavailable",
        turn_completion: "turn completion; execution time unavailable",
        model_response: "model response; execution not confirmed",
        session_log: "session log; execution not independently verified",
        live_receipt: "extension receipt; execution not independently verified",
      }[tool.timestamp_precision];
      lines.push(`Reported: ${tool.timestamp}${precision ? ` (${precision})` : ""}`);
    }
    const callId = tool.call_id || tool.id;
    if (typeof callId === "string" && callId) lines.push(`Call: ${callId}`);
    for (const [key, label] of [["arguments", "Arguments"], ["result", "Result"], ["error", "Error"]]) {
      const content = toolText(tool[key]);
      if (content) lines.push(`${label}: ${content}`);
    }
    if (tool.details && typeof tool.details === "object") {
      for (const [key, value] of Object.entries(tool.details)) {
        if (["invocationMessage", "pastTenseMessage"].includes(key) && typeof value === "string") continue;
        const content = toolText(value);
        const label = {
          toolSpecificData: "Context", resultDetails: "Result", resultError: "Error",
          arguments: "Arguments", result: "Result", parameters: "Parameters",
          hook_input: "Hook input", hook_output: "Hook output",
        }[key] || key;
        if (content) lines.push(`${label}: ${content}`);
      }
    }
    return lines.join("\n");
  }

  function renderTranscript(session) {
    const live = node("div", undefined, "glass-stream");
    const output = session.transcript;
    output.turns.forEach((languageTurn) => {
      const turnElement = node("div", undefined, "glass-turn");
      if (languageTurn.context.length) turnElement.append(section("context", languageTurn.context.join("\n\n"), "glass-context"));
      if (languageTurn.input.length) turnElement.append(section("input", languageTurn.input.join("\n\n"), "glass-input"));
      if (languageTurn.descriptions.length) turnElement.append(section("descriptions", languageTurn.descriptions.join("\n"), "glass-descriptions"));
      if (languageTurn.reasoning) turnElement.append(section("visible reasoning", languageTurn.reasoning, "glass-thinking"));
      if (languageTurn.response) turnElement.append(section("output", languageTurn.response, "glass-response"));
      const tools = Array.isArray(languageTurn.tools) ? languageTurn.tools : Object.values(languageTurn.tools);
      const toolLines = tools.map(toolContext).filter(Boolean);
      if (toolLines.length) turnElement.append(section("tools", toolLines.join("\n\n"), "glass-tools"));
      languageTurn.errors.forEach((message) => turnElement.append(section("output", message, "glass-error-entry")));
      if (turnElement.children.length) live.append(turnElement);
    });
    if (!live.children.length) live.append(node("p", "> waiting for language stream_", "glass-waiting"));
    return live;
  }

  function rememberScrollPositions() {
    document.querySelectorAll(".glass-pane[data-session-id]").forEach((pane) => {
      if (!sessions.has(pane.dataset.sessionId)) return;
      const stream = pane.querySelector(".glass-stream");
      if (!stream) return;
      const previous = scrollStates.get(pane.dataset.sessionId);
      scrollStates.set(pane.dataset.sessionId, {
        top: stream.scrollTop,
        follow: previous?.follow !== false && stream.scrollHeight - stream.clientHeight - stream.scrollTop < 32,
      });
    });
  }

  function render() {
    const grid = document.getElementById("glass-grid");
    const empty = document.getElementById("glass-empty");
    const pagination = document.getElementById("glass-pagination");
    const previous = document.getElementById("glass-previous");
    const next = document.getElementById("glass-next");
    const ordered = [...sessions.values()];
    const pageCount = Math.max(1, Math.ceil(ordered.length / PAGE_SIZE));
    page = Math.min(page, pageCount - 1);
    const visible = ordered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
    rememberScrollPositions();
    empty.hidden = ordered.length > 0;
    pagination.hidden = ordered.length <= PAGE_SIZE;
    previous.disabled = page === 0;
    next.disabled = page + 1 >= pageCount;
    document.getElementById("glass-page-label").textContent = `Page ${page + 1} of ${pageCount}`;
    grid.replaceChildren();
    visible.forEach((session) => {
      const pane = node("section", undefined, "glass-pane");
      pane.dataset.status = session.detached ? "unavailable" : session.status;
      pane.dataset.sessionId = session.session_id;
      const header = node("header");
      const identity = node("div", undefined, "glass-identity");
      const fallback = session.agent === "Unidentified client" ? `Model client · ${session.session_id.slice(0, 6)}` :
        session.agent === "Copilot SDK" ? `Copilot session · ${session.session_id.slice(0, 6)}` : session.agent;
      const label = session.title || fallback;
      const titles = node("div", undefined, "glass-titles");
      const heading = node("h3", label);
      heading.title = label;
      titles.append(heading);
      if (session.title && session.title !== session.agent) {
        titles.append(node("span", fallback, "glass-source"));
      }
      identity.append(node("span", "●", "glass-terminal-dot"), titles);
      const controls = node("div", undefined, "glass-controls");
      const followButton = node("button", "follow output", "glass-follow");
      followButton.type = "button";
      const saveButton = node("button", "save log", "glass-save");
      saveButton.type = "button";
      saveButton.setAttribute("aria-label", "Save JSONL");
      saveButton.disabled = session.detached;
      if (session.detached) saveButton.title = "Session no longer available on the server";
      saveButton.addEventListener("click", () => save(session));
      controls.append(followButton, saveButton);
      header.append(identity, controls);
      const stream = renderTranscript(session);
      pane.append(header);
      if (session.path === "Pi saved session") {
        pane.append(node("p", "Saved Pi records; process activity and execution are not independently observed.", "glass-waiting"));
      } else if (session.path === "Pi live extension") {
        pane.append(node("p", "Pi-reported live activity; tool execution is not independently verified.", "glass-waiting"));
      }
      if (session.detached || session.snapshot_limit_reached === true ||
          session.transcript.truncated || session.viewer_truncated || session.truncated) {
        const notices = node("div", undefined, "glass-waiting");
        notices.style.padding = "0 10px";
        if (session.detached) {
          notices.append(node("p", "> Server no longer reports this previously live stream; retained until cleared."));
        }
        if (session.snapshot_limit_reached === true) {
          notices.append(node("p", "> Snapshot tracking limit reached. New snapshot keys are omitted; tracked keys can still update."));
        }
        if (session.transcript.truncated || session.viewer_truncated || session.truncated) {
          notices.append(node("p", "> Preview truncated or incomplete; save log is limited to the server's retained session."));
        }
        pane.append(notices);
      }
      pane.append(stream);
      grid.append(pane);
      const scrollState = scrollStates.get(session.session_id) || {top: 0, follow: true};
      followButton.hidden = scrollState.follow;
      stream.scrollTop = scrollState.follow ? stream.scrollHeight : scrollState.top;
      stream.addEventListener("scroll", () => {
        if (!stream.isConnected || !sessions.has(session.session_id)) return;
        scrollState.top = stream.scrollTop;
        scrollState.follow = stream.scrollHeight - stream.clientHeight - stream.scrollTop < 32;
        followButton.hidden = scrollState.follow;
        scrollStates.set(session.session_id, scrollState);
      });
      followButton.addEventListener("click", () => {
        scrollState.follow = true;
        stream.scrollTop = stream.scrollHeight;
        scrollState.top = stream.scrollTop;
        followButton.hidden = true;
        scrollStates.set(session.session_id, scrollState);
      });
    });
    document.getElementById("glass-count").textContent =
      `${ordered.filter(isLive).length} live · ${ordered.length} streams`;
  }

  function removeSession(id) {
    sessions.delete(id);
    scrollStates.delete(id);
  }

  function trimCompleted() {
    let excess = [...sessions.values()].filter((session) => !isLive(session) && !session.detached).length - COMPLETED_LIMIT;
    for (const session of sessions.values()) {
      if (excess <= 0) break;
      if (!isLive(session) && !session.detached) {
        removeSession(session.session_id);
        excess -= 1;
      }
    }
  }

  function trimUnavailable() {
    let excess = [...sessions.values()].filter((session) => session.detached).length - UNAVAILABLE_LIMIT;
    for (const session of sessions.values()) {
      if (excess <= 0) break;
      if (session.detached) {
        removeSession(session.session_id);
        browserRetired = true;
        excess -= 1;
      }
    }
  }

  function applySnapshot(result, full) {
    let changed = full || result.sessions.length > 0;
    const previousCursor = result.cursor < cursor ? 0 : cursor;
    const allowed = full
      ? new Set(result.sessions.filter((session) => !isLive(session)).slice(-COMPLETED_LIMIT).map((session) => session.session_id))
      : null;
    const active = full ? result.sessions.filter(isLive) : [];
    const allowedActive = full ? new Set(active.slice(-ACTIVE_LIMIT).map((session) => session.session_id)) : null;
    if (full && active.length > ACTIVE_LIMIT) browserRetired = true;
    if (full) {
      const present = new Map(result.sessions.map((session) => [session.session_id, session]));
      for (const session of sessions.values()) {
        const update = present.get(session.session_id);
        if (!update) {
          if (isLive(session) || session.detached) session.detached = true;
          else removeSession(session.session_id);
        } else if (isLive(update) && !allowedActive.has(session.session_id)) {
          removeSession(session.session_id);
          browserRetired = true;
        } else if (!isLive(update) && !allowed.has(session.session_id)) {
          removeSession(session.session_id);
        }
      }
    } else if (Array.isArray(result.retained_sessions)) {
      const present = new Set(result.retained_sessions.map((session) => session.session_id));
      for (const session of sessions.values()) {
        if (!present.has(session.session_id)) {
          if (isLive(session)) {
            session.detached = true;
            changed = true;
          } else if (!session.detached) {
            removeSession(session.session_id);
            changed = true;
          }
        }
      }
    }
    for (const update of result.sessions) {
      if (full && !isLive(update) && !allowed.has(update.session_id)) continue;
      if (full && isLive(update) && !allowedActive.has(update.session_id)) continue;
      let current = sessions.get(update.session_id);
      const replaced = current?.preview_id && update.preview_id && current.preview_id !== update.preview_id;
      if (replaced) {
        removeSession(update.session_id);
        browserRetired = true;
        current = undefined;
      }
      const liveTranscript = current?.transcript || transcript();
      const items = current ? update.items.filter((item) => item.seq > previousCursor) : update.items;
      consumeItems(liveTranscript, items);
      const {items: _items, ...metadata} = update;
      sessions.set(update.session_id, {
        ...current,
        ...metadata,
        detached: false,
        transcript: liveTranscript,
        viewer_truncated: update.viewer_truncated || current?.viewer_truncated || result.cursor < cursor ||
          replaced || (!current && !full && cursor > 0),
      });
    }
    cursor = result.cursor;
    trimCompleted();
    trimUnavailable();
    return changed;
  }

  function updateCoverage(result) {
    const messages = [];
    if (browserRetired) {
      messages.push("Browser retired or replaced previews; live preview coverage is incomplete.");
    }
    if (result.preview_coverage_incomplete || result.retired_session_count > 0) {
      const total = result.retired_session_count;
      const active = result.retired_active_session_count;
      messages.push(`Server preview coverage is incomplete${Number.isInteger(total) ? `: ${total} retired${Number.isInteger(active) ? `, including ${active} active` : ""}` : ""}.`);
    }
    coverage.textContent = messages.join(" ");
    coverage.hidden = messages.length === 0;
  }

  async function poll() {
    if (!running) return;
    const currentGeneration = generation;
    try {
      const full = needsSync || Date.now() - lastSync >= SYNC_INTERVAL;
      let result = await api(`/api/agent-glass?since=${full ? 0 : cursor}`);
      if (currentGeneration !== generation) return;
      let authoritative = full;
      const liveCount = [...sessions.values()].filter(isLive).length;
      const additions = result.sessions.filter((update) => isLive(update) && !isLive(sessions.get(update.session_id) || {})).length;
      // Incremental updates alone cannot distinguish an old retired stream from a new one.
      if (!full && (result.cursor < cursor || liveCount + additions > ACTIVE_LIMIT)) {
        result = await api("/api/agent-glass?since=0");
        if (currentGeneration !== generation) return;
        authoritative = true;
      }
      const changed = applySnapshot(result, authoritative);
      updateCoverage(result);
      if (authoritative) {
        lastSync = Date.now();
        needsSync = false;
      }
      document.getElementById("glass-policy").textContent = result.capture_content
        ? `Sanitized proxy streams and supported Copilot and Pi updates are visible. Reported Copilot reasoning capture is ${result.capture_copilot_reasoning ? "enabled for supported native, SDK, and explicitly typed OpenTelemetry parts" : "off"}; OpenTelemetry labels do not prove editor visibility, and hidden internal reasoning is never inferred.`
        : "Metadata-only mode is active. Enable payload capture in Settings to view live content.";
      document.getElementById("glass-policy").textContent +=
        ` Pi provider-reported thinking is ${result.capture_pi_reasoning ? "enabled and may not be visible in Pi" : "off"}.` +
        ` Browser preview retains up to ${COMPLETED_LIMIT} completed, ${ACTIVE_LIMIT} live and ${UNAVAILABLE_LIMIT} unavailable streams, with up to ${TURN_LIMIT} turns and 256 KiB of serialized UTF-8 turn data per preview. Oldest live previews are retired when full; counts describe previews, not total activity. Fields are limited to ${FIELD_LIMIT} code units and tools to ${TOOL_LIMIT}; long output and reasoning show their latest text. Server snapshots and logs may also be truncated; server restarts can leave previews incomplete or duplicated. Trail records are separate.`;
      if (changed) render();
      if (!clearError) document.getElementById("glass-error").hidden = true;
    } catch (error) {
      if (currentGeneration !== generation) return;
      document.getElementById("glass-error").textContent = error.message;
      document.getElementById("glass-error").hidden = false;
    }
    if (running && currentGeneration === generation) {
      timer = setTimeout(poll, [...sessions.values()].some(isLive) ? ACTIVE_POLL_MS : IDLE_POLL_MS);
    }
  }

  function start() {
    if (running || document.hidden || document.getElementById("glass-clear").disabled) return;
    running = true;
    needsSync = true;
    poll();
  }

  function stop() {
    running = false;
    generation += 1;
    if (timer) clearTimeout(timer);
    timer = null;
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stop();
    else if (document.body.dataset.section === "agent-glass") start();
  });

  document.getElementById("glass-clear").addEventListener("click", async () => {
    const button = document.getElementById("glass-clear");
    button.disabled = true;
    stop();
    let cleared = false;
    try {
      const result = await api("/api/agent-glass/clear-completed", {method: "POST"});
      cleared = true;
      for (const id of result.cleared) {
        removeSession(id);
      }
      for (const session of sessions.values()) {
        if (session.detached) removeSession(session.session_id);
      }
      render();
      const snapshot = await api("/api/agent-glass?since=0");
      applySnapshot(snapshot, true);
      updateCoverage(snapshot);
      lastSync = Date.now();
      needsSync = false;
      render();
      clearError = false;
      document.getElementById("glass-error").hidden = true;
    } catch (error) {
      clearError = true;
      document.getElementById("glass-error").textContent = cleared
        ? `Completed streams were cleared, but synchronization failed: ${error.message}`
        : `Could not clear completed streams: ${error.message}`;
      document.getElementById("glass-error").hidden = false;
    } finally {
      button.disabled = false;
      if (document.body.dataset.section === "agent-glass") start();
    }
  });
  document.getElementById("glass-previous").addEventListener("click", () => {
    page = Math.max(0, page - 1);
    render();
  });
  document.getElementById("glass-next").addEventListener("click", () => {
    page += 1;
    render();
  });

  return {start, stop};
}
