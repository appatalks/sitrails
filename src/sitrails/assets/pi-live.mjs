// Managed by Sitrails Pi live integration.
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

const MAX_QUEUE = 6000;
const MAX_QUEUE_BYTES = 256 * 1024 * 1024;
const MAX_FRAME_BYTES = 2 * 1024 * 1024;

function messageText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.filter((part) => part?.type === "text" && typeof part.text === "string")
    .map((part) => part.text).join("\n");
}

function textContent(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return [];
  return content.filter((part) => part?.type === "text" && typeof part.text === "string")
    .map((part) => ({type: "text", text: part.text}));
}

function thinkingText(content) {
  if (!Array.isArray(content)) return "";
  return content.filter((part) => part?.type === "thinking" && typeof part.thinking === "string")
    .map((part) => part.thinking).join("\n");
}

function savedMessage(message) {
  if (message.role === "system") {
    return {role: "system", content: message.content || "", sections: message.sections || {},
      toolsAdded: message.toolsAdded || [], toolsRemoved: message.toolsRemoved || []};
  }
  if (message.role === "user") {
    return {role: "user", content: textContent(message.content)};
  }
  if (message.role === "assistant") {
    const content = [];
    for (const part of Array.isArray(message.content) ? message.content : []) {
      if (part?.type === "text" && typeof part.text === "string") {
        content.push({type: "text", text: part.text});
      } else if (part?.type === "toolCall") {
        content.push({type: "toolCall", id: part.id, name: part.name, arguments: part.arguments});
      }
    }
    const usage = message.usage && typeof message.usage === "object" ? {
      input: message.usage.input, output: message.usage.output,
      cacheRead: message.usage.cacheRead, cacheWrite: message.usage.cacheWrite,
      totalTokens: message.usage.totalTokens, reasoning: message.usage.reasoning,
    } : undefined;
    return {role: "assistant", content, model: message.model, provider: message.provider,
      stopReason: message.stopReason, errorMessage: message.errorMessage, usage};
  }
  if (message.role === "toolResult") {
    return {role: "toolResult", toolCallId: message.toolCallId, toolName: message.toolName,
      content: textContent(message.content), isError: message.isError};
  }
  if (message.role === "custom") {
    return {role: "custom", customType: message.customType,
      content: textContent(message.content)};
  }
  if (message.role === "bashExecution") {
    return {role: "bashExecution", command: message.command, output: message.output,
      exitCode: message.exitCode, cancelled: message.cancelled === true,
      truncated: message.truncated === true};
  }
  return null;
}

export default function sitrailsPiLive(pi) {
  let queue = [];
  let queueBytes = 0;
  let sending = false;
  let warned = false;
  let streamId = randomUUID();
  let sequence = 0;
  let identity = "";
  let current = null;
  let run = {running: false};
  let captureReasoning = false;
  let heartbeat = null;
  const pendingEntries = new Set();
  const messageStarts = new WeakMap();

  function warn(ctx, message) {
    if (warned || process.env.SITRAILS_PI_LIVE_WARNINGS === "false") return;
    warned = true;
    try {
      if (ctx?.hasUI && ctx.ui?.notify) ctx.ui.notify(message, "warning");
      else console.error(message);
    } catch {
      console.error(message);
    }
  }

  function failureReason(error, stage) {
    const code = error?.code || error?.cause?.code;
    if (stage === "connection") {
      if (code === "ENOENT") {
        return "connection file is missing; start Sitrails with Pi capture enabled and check SITRAILS_HOME";
      }
      if (code === "EACCES" || code === "EPERM") {
        return "connection file cannot be read; check its permissions";
      }
      return "connection file is invalid or unreadable; check SITRAILS_HOME and restart Sitrails";
    }
    if (error?.status === 401) {
      return "recorder rejected its connection token (HTTP 401); restart Sitrails and Pi";
    }
    if (error?.status === 409) {
      return "recorder is not accepting Pi capture (HTTP 409); check that Pi capture is enabled and Sitrails is ready";
    }
    if (Number.isInteger(error?.status)) {
      return `recorder rejected an event (HTTP ${error.status})`;
    }
    if (error?.name === "TimeoutError" || code === "ETIMEDOUT") {
      return "recorder request timed out; check that Sitrails is ready";
    }
    if (["ECONNREFUSED", "ECONNRESET", "EHOSTUNREACH"].includes(code)) {
      return "recorder loopback endpoint is unreachable; check that Sitrails is running";
    }
    return "recorder request failed; check that Sitrails is running and ready";
  }

  async function connection() {
    const home = process.env.SITRAILS_HOME || join(homedir(), ".sitrails");
    const handle = await open(join(home, "pi-live.json"),
      constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
    let raw;
    try {
      const info = await handle.stat();
      if (!info.isFile() || info.size > 4096) throw new Error("Invalid Sitrails connection file");
      const buffer = Buffer.alloc(4097);
      const {bytesRead} = await handle.read(buffer, 0, buffer.length, 0);
      if (bytesRead > 4096) throw new Error("Invalid Sitrails connection file");
      raw = buffer.subarray(0, bytesRead).toString("utf8");
    } finally {
      await handle.close();
    }
    const config = JSON.parse(raw);
    if (config.version !== 1 || !Number.isInteger(config.port) || config.port < 1 ||
        config.port > 65535 || !/^[0-9a-f]{64}$/.test(config.token)) {
      throw new Error("Invalid Sitrails connection file");
    }
    return config;
  }

  async function drain(ctx) {
    if (sending) return;
    sending = true;
    try {
      while (queue.length) {
        const item = queue.shift();
        queueBytes -= item.bytes;
        let stage = "connection";
        try {
          const config = await connection();
          captureReasoning = config.capture_content === true && config.capture_pi_reasoning === true;
          const frame = JSON.parse(item.body);
          if (!captureReasoning) delete frame.thinking;
          if (config.capture_content !== true) frame.text = "";
          stage = "delivery";
          const response = await fetch(`http://127.0.0.1:${config.port}/api/pi/live`, {
            method: "POST",
            headers: {"content-type": "application/json", "x-sitrails-pi-token": config.token},
            body: JSON.stringify(frame),
            signal: AbortSignal.timeout(2000),
            redirect: "error",
          });
          if (!response.ok) {
            const error = new Error("Sitrails rejected a live event");
            error.status = response.status;
            if (frame.type === "entry" && current && current.id === frame.message_id &&
                current.entryId === frame.entry?.id) {
              // The saved entry was not accepted, so later frames cannot reference it.
              current.entryId = null;
            }
            throw error;
          }
          warned = false;
        } catch (error) {
          warn(ctx, `Sitrails Pi live capture is unavailable: ${failureReason(error, stage)}; live events may be missing.`);
        }
      }
    } finally {
      sending = false;
    }
  }

  function enqueue(ctx, frame) {
    let body;
    try {
      body = JSON.stringify(frame);
    } catch {
      warn(ctx, "Sitrails could not serialize a Pi live event; it was omitted.");
      return;
    }
    const bytes = Buffer.byteLength(body);
    if (bytes > MAX_FRAME_BYTES || queue.length >= MAX_QUEUE || queueBytes + bytes > MAX_QUEUE_BYTES) {
      warn(ctx, "Sitrails Pi live capture queue is full; live events may be missing.");
      return;
    }
    queue.push({body, bytes});
    queueBytes += bytes;
    void drain(ctx);
  }

  function describe(ctx) {
    const header = ctx.sessionManager.getHeader();
    const savedPath = ctx.sessionManager.getSessionFile();
    if (!header || typeof header.id !== "string" ||
        typeof header.timestamp !== "string") {
      warn(ctx, "Sitrails could not identify this Pi session.");
      return null;
    }
    const ephemeral = !savedPath;
    const home = process.env.SITRAILS_HOME || join(homedir(), ".sitrails");
    const path = savedPath || join(home, "pi-memory", encodeURIComponent(header.id));
    return {path, ephemeral, id: header.id, timestamp: header.timestamp,
      version: header.version, model: ctx.model?.id || "Not reported"};
  }

  function makeFrame(info, messageId, type, text, running, messageStartedAt = null) {
    const key = `${info.path}\0${info.id}\0${info.timestamp}`;
    if (key !== identity) {
      identity = key;
      streamId = randomUUID();
      sequence = 0;
    }
    sequence += 1;
    const frame = {
      version: 1, type, stream_id: streamId, sequence, session_id: info.id,
      session_path: info.path, session_started_at: info.timestamp, message_id: messageId,
      model: info.model, text, running, ephemeral: info.ephemeral,
    };
    if (messageStartedAt) frame.message_started_at = messageStartedAt;
    return frame;
  }

  function base(ctx, messageId, type, text, running) {
    try {
      const info = describe(ctx);
      const started = current?.id === messageId ? current.startedAt : null;
      return info ? makeFrame(info, messageId, type, text, running, started) : null;
    } catch {
      warn(ctx, "Sitrails could not read Pi session metadata.");
      return null;
    }
  }

  pi.on("agent_start", async (_event, ctx) => {
    run = {running: true};
    try {
      const config = await connection();
      captureReasoning = config.capture_content === true && config.capture_pi_reasoning === true;
    } catch (error) {
      captureReasoning = false;
      warn(ctx, `Sitrails Pi live capture is unavailable: ${failureReason(error, "connection")}; live events may be missing.`);
    }
    current = {id: randomUUID(), text: "", thinking: "", entryId: null, run,
      startedAt: new Date().toISOString()};
    const frame = base(ctx, current.id, "snapshot", "", true);
    if (frame) enqueue(ctx, frame);
    if (heartbeat) clearInterval(heartbeat);
    heartbeat = setInterval(() => {
      try {
        if (!current || !current.run.running) return;
        const update = base(ctx, current.id, "snapshot", current.text, true);
        if (update) {
          if (current.entryId) update.entry_id = current.entryId;
          if (captureReasoning && current.thinking) update.thinking = current.thinking;
          enqueue(ctx, update);
        }
      } catch {
        clearInterval(heartbeat);
        heartbeat = null;
        warn(ctx, "Sitrails Pi live heartbeat stopped after the session changed.");
      }
    }, 5000);
    heartbeat.unref?.();
  });
  pi.on("message_start", async (event) => {
    if (event.message && typeof event.message === "object") {
      messageStarts.set(event.message, new Date().toISOString());
    }
    if (event.message?.role === "assistant") {
      current = {id: randomUUID(), text: "", thinking: "", entryId: null, run,
        startedAt: messageStarts.get(event.message)};
    }
  });
  pi.on("message_update", async (event, ctx) => {
    if (!current || !["text_delta", "thinking_delta"].includes(event.assistantMessageEvent?.type)) return;
    if (event.assistantMessageEvent.type === "thinking_delta" && !captureReasoning) return;
    current.text = messageText(event.message?.content);
    current.thinking = captureReasoning ? thinkingText(event.message?.content) : "";
    const frame = base(ctx, current.id, "snapshot", current.text, current.run.running);
    if (frame) {
      if (captureReasoning && current.thinking) frame.thinking = current.thinking;
      enqueue(ctx, frame);
    }
  });
  pi.on("message_end", async (event, ctx) => {
    const message = event.message;
    if (!message || typeof message !== "object") {
      warn(ctx, "Sitrails received an invalid Pi message; it was omitted.");
      return;
    }
    const saved = savedMessage(message);
    if (!saved) {
      const frame = base(ctx, current?.id || randomUUID(), "gap", "", run.running);
      if (frame) enqueue(ctx, frame);
      warn(ctx, "Sitrails omitted an unsupported Pi message.");
      return;
    }
    let startedAt = messageStarts.get(message);
    if (!startedAt && Number.isFinite(message.timestamp)) {
      const reported = new Date(message.timestamp);
      if (Number.isFinite(reported.getTime())) startedAt = reported.toISOString();
    }
    const item = message.role === "assistant" && current
      ? current : {id: randomUUID(), text: "", thinking: "", entryId: null, run,
        startedAt: startedAt || null};
    let manager, info;
    try {
      manager = ctx.sessionManager;
      info = describe(ctx);
    } catch {
      warn(ctx, "Sitrails could not read Pi session metadata.");
      return;
    }
    if (!info) return;
    if (message.role === "assistant") {
      item.text = messageText(message.content);
      item.thinking = captureReasoning ? thinkingText(message.content) : "";
    }
    const pending = new Promise((resolve) => setImmediate(() => {
      try {
        const entries = manager.getEntries();
        const found = entries.findLast((entry) =>
          (entry.type === "message" && entry.message === message) ||
          (entry.type === "custom_message" && entry.customType === message.customType &&
            entry.content === message.content));
        if (!found) {
          enqueue(ctx, makeFrame(info, item.id, "gap", "", item.run.running, item.startedAt));
          warn(ctx, "Sitrails could not correlate a Pi message with its saved entry.");
          return;
        }
        const frame = makeFrame(info, item.id, "entry", item.text, item.run.running, item.startedAt);
        item.entryId = found.id;
        frame.header = {type: "session", version: info.version, id: info.id,
          timestamp: info.timestamp};
        frame.entry = {type: "message", id: found.id, parentId: found.parentId,
          timestamp: found.timestamp, message: saved};
        if (captureReasoning && item.thinking) frame.thinking = item.thinking;
        enqueue(ctx, frame);
      } catch {
        enqueue(ctx, makeFrame(info, item.id, "gap", "", item.run.running, item.startedAt));
        warn(ctx, "Sitrails could not correlate a Pi message after its session changed.");
      } finally {
        resolve();
      }
    }));
    pendingEntries.add(pending);
    void pending.then(() => pendingEntries.delete(pending));
  });
  for (const [eventName, kind] of [
    ["tool_execution_start", "tool_start"],
    ["tool_execution_update", "tool_progress"],
    ["tool_execution_end", "tool_end"],
  ]) {
    pi.on(eventName, async (event, ctx) => {
      if (!current) current = {id: randomUUID(), text: "", thinking: "", entryId: null, run,
        startedAt: new Date().toISOString()};
      const frame = base(ctx, current.id, kind, current.text, current.run.running);
      if (!frame) return;
      frame.tool_call_id = event.toolCallId;
      frame.tool_name = event.toolName;
      if (event.parentToolCallId) frame.tool_parent_id = event.parentToolCallId;
      if (event.args && typeof event.args === "object") frame.tool_arguments = event.args;
      const result = kind === "tool_progress" ? event.partialResult : event.result;
      if (result?.content) frame.tool_result = messageText(result.content);
      if (kind === "tool_end") frame.tool_error = event.isError === true;
      if (kind === "tool_end" && Number.isFinite(event.durationMs) && event.durationMs >= 0) {
        frame.tool_duration_ms = event.durationMs;
      }
      if (current.entryId) frame.entry_id = current.entryId;
      if (captureReasoning && current.thinking) frame.thinking = current.thinking;
      enqueue(ctx, frame);
    });
  }
  pi.on("agent_end", async (_event, ctx) => {
    run.running = false;
    if (heartbeat) clearInterval(heartbeat);
    heartbeat = null;
    if (!current) return;
    const frame = base(ctx, current.id, "end", current.text, false);
    if (frame) {
      if (current.entryId) frame.entry_id = current.entryId;
      if (captureReasoning && current.thinking) frame.thinking = current.thinking;
      enqueue(ctx, frame);
    }
  });
  pi.on("session_shutdown", async (_event, ctx) => {
    if (heartbeat) clearInterval(heartbeat);
    heartbeat = null;
    const deadline = Date.now() + 3000;
    while ((pendingEntries.size || sending || queue.length) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    if (pendingEntries.size || sending || queue.length) {
      warn(ctx, "Sitrails Pi live capture did not finish before shutdown.");
    }
  });
}
