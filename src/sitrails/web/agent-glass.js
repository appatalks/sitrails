export function createAgentGlass({api, node}) {
  const PAGE_SIZE = 6;
  const sessions = new Map();
  const scrollStates = new Map();
  let cursor = 0;
  let page = 0;
  let timer = null;
  let running = false;
  let generation = 0;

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
    return {turns: []};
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
      } else if (item.kind === "copilot_snapshot" && payload && typeof payload === "object") {
        if (typeof payload.request_id !== "string") continue;
        const snapshot = turn();
        snapshot.request_id = payload.request_id;
        snapshot.input = typeof payload.input === "string" ? [payload.input] : [];
        snapshot.response = text(payload.response);
        snapshot.reasoning = text(payload.reasoning);
        snapshot.tools = Array.isArray(payload.tools) ? payload.tools : [];
        if (typeof payload.error === "string") snapshot.errors.push(payload.error);
        if (Array.isArray(payload.errors)) snapshot.errors.push(...payload.errors.map(text).filter(Boolean));
        const index = target.turns.findIndex((item) => item.request_id === payload.request_id);
        if (index === -1) target.turns.push(snapshot);
        else target.turns[index] = snapshot;
      }
    }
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
    output.turns.slice(-20).forEach((languageTurn) => {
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
    const isLive = (session) => session.status === "active" || session.active_requests > 0;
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
      pane.dataset.status = session.status;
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
      saveButton.addEventListener("click", () => save(session));
      controls.append(followButton, saveButton);
      header.append(identity, controls);
      const stream = renderTranscript(session);
      pane.append(header);
      pane.append(stream);
      grid.append(pane);
      const scrollState = scrollStates.get(session.session_id) || {top: 0, follow: true};
      followButton.hidden = scrollState.follow;
      stream.scrollTop = scrollState.follow ? stream.scrollHeight : scrollState.top;
      stream.addEventListener("scroll", () => {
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

  async function poll() {
    if (!running) return;
    const currentGeneration = generation;
    try {
      const result = await api(`/api/agent-glass?since=${cursor}`);
      if (currentGeneration !== generation) return;
      cursor = result.cursor;
      for (const update of result.sessions) {
        const current = sessions.get(update.session_id);
        const liveTranscript = current?.transcript || transcript();
        consumeItems(liveTranscript, update.items);
        sessions.set(update.session_id, {
          ...current,
          ...update,
          items: [...(current?.items || []), ...update.items].slice(-300),
          transcript: liveTranscript,
          viewer_truncated: update.viewer_truncated || current?.viewer_truncated || (current?.items || []).length + update.items.length > 300,
        });
      }
      document.getElementById("glass-policy").textContent = result.capture_content
        ? `Sanitized proxy streams and persisted Copilot updates are visible. Reported reasoning capture is ${result.capture_copilot_reasoning ? "enabled for supported native, SDK, and explicitly typed OpenTelemetry parts" : "off"}; OpenTelemetry labels do not prove editor visibility, and hidden internal reasoning is never inferred.`
        : "Metadata-only mode is active. Enable payload capture in Settings to view live content.";
      if (result.sessions.length) render();
      document.getElementById("glass-error").hidden = true;
    } catch (error) {
      if (currentGeneration !== generation) return;
      document.getElementById("glass-error").textContent = error.message;
      document.getElementById("glass-error").hidden = false;
    }
    if (running && currentGeneration === generation) timer = setTimeout(poll, 300);
  }

  function start() {
    if (running) return;
    running = true;
    poll();
  }

  function stop() {
    running = false;
    generation += 1;
    if (timer) clearTimeout(timer);
    timer = null;
  }

  document.getElementById("glass-clear").addEventListener("click", async () => {
    const button = document.getElementById("glass-clear");
    button.disabled = true;
    stop();
    try {
      const result = await api("/api/agent-glass/clear-completed", {method: "POST"});
      for (const id of result.cleared) {
        sessions.delete(id);
        scrollStates.delete(id);
      }
      render();
      document.getElementById("glass-error").hidden = true;
    } catch (error) {
      document.getElementById("glass-error").textContent = `Could not clear completed streams: ${error.message}`;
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
