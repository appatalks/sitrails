import { setImmediate as immediate } from "node:timers/promises";
import extension from "../src/sitrails/assets/pi-live.mjs";

const callbacks = new Map();
const pi = {on: (name, callback) => {
  const handlers = callbacks.get(name) || [];
  handlers.push(callback);
  callbacks.set(name, handlers);
}};
async function emit(name, event, ctx) {
  for (const callback of [...(callbacks.get(name) || [])]) await callback(event, ctx);
}
const header = {type: "session", version: 3, id: "synthetic-session",
  timestamp: "2026-01-01T00:00:00Z"};
const entries = [];
const sessionManager = {getHeader: () => header,
  getSessionFile: () => process.env.TEST_SESSION_PATH || "/synthetic/session.jsonl",
  getEntries: () => {
    if (process.env.TEST_STALE === "1") throw new Error("synthetic stale context");
    return entries;
  }};
const ctx = {sessionManager, model: {id: "synthetic-model"}, hasUI: false};
const frames = [];
const warnings = [];
const queueMode = process.env.TEST_QUEUE_MODE;
let fetchStarted;
const started = new Promise((resolve) => { fetchStarted = resolve; });
if (queueMode) {
  ctx.hasUI = true;
  ctx.ui = {notify: (message) => warnings.push(message)};
}
globalThis.fetch = async (_url, options) => {
  frames.push(JSON.parse(options.body));
  if (queueMode) {
    fetchStarted();
    return new Promise(() => {});
  }
  const status = Number(process.env.TEST_HTTP_STATUS || 200);
  return {ok: status >= 200 && status < 300, status};
};
extension(pi);
await emit("agent_start", {}, ctx);
if (queueMode) {
  await started;
  const template = frames[0];
  let sequence = template.sequence;
  const snapshot = async (size) => {
    sequence += 1;
    const overhead = Buffer.byteLength(JSON.stringify({...template, sequence, text: ""}));
    const text = "x".repeat(size - overhead);
    await emit("message_update", {message: {content: text}, assistantMessageEvent: {
      type: "text_delta", delta: text,
    }}, ctx);
  };
  if (queueMode === "count") {
    for (let index = 0; index < 6000; index += 1) await snapshot(512);
  } else if (queueMode === "bytes") {
    for (let index = 0; index < 256; index += 1) await snapshot(1024 * 1024);
  } else if (queueMode === "frame") {
    await snapshot(2 * 1024 * 1024);
  } else {
    throw new Error("Unknown queue test mode");
  }
  const beforeOverflow = warnings.length;
  await snapshot(queueMode === "frame" ? 2 * 1024 * 1024 + 1 : 512);
  process.stdout.write(JSON.stringify({beforeOverflow, warnings}));
} else {
if (process.env.TEST_EARLY_TOOL === "1") {
  await emit("tool_execution_start", {toolCallId: "early-call", toolName: "bash",
    args: {command: "echo synthetic"}}, ctx);
  await emit("tool_execution_end", {toolCallId: "early-call", toolName: "bash",
    result: {content: [{type: "text", text: "Synthetic early result"}]}, isError: false}, ctx);
}
const user = {role: "user", content: [{type: "text", text: "Synthetic request"},
  {type: "image", data: "synthetic-image"}, {type: "text", text: "More text"}]};
await emit("message_end", {message: user}, ctx);
entries.push({type: "message", id: "user-1", parentId: null,
  timestamp: "2026-01-01T00:00:01Z", message: user});
await immediate();
const assistant = {role: "assistant", model: "synthetic-model", provider: "fixture",
  stopReason: "stop", content: [{type: "text", text: "Synthetic response "},
    {type: "thinking", thinking: "synthetic private thinking"}]};
await emit("message_start", {message: assistant}, ctx);
await emit("message_update", {message: assistant, assistantMessageEvent: {
  type: "text_delta", delta: "Synthetic response ",
}}, ctx);
await emit("message_end", {message: assistant}, ctx);
entries.push({type: "message", id: "assistant-1", parentId: "user-1",
  timestamp: "2026-01-01T00:00:02Z", message: assistant});
await immediate();
if (process.env.TEST_ROLES === "1") {
  const custom = {role: "custom", customType: "synthetic-extension",
    content: [{type: "text", text: "Synthetic context"}], display: true,
    timestamp: 1798000003000};
  await emit("message_start", {message: custom}, ctx);
  await emit("message_end", {message: custom}, ctx);
  entries.push({type: "custom_message", id: "custom-1", parentId: "assistant-1",
    timestamp: "2026-01-01T00:00:04Z", customType: "synthetic-extension",
    content: custom.content, display: true});
  await immediate();
  const bash = {role: "bashExecution", command: "echo synthetic",
    output: "Synthetic shell output", exitCode: 0, cancelled: false, truncated: false,
    timestamp: 1798000004000};
  await emit("message_end", {message: bash}, ctx);
  entries.push({type: "message", id: "bash-1", parentId: "custom-1",
    timestamp: "2026-01-01T00:00:05Z", message: bash});
  await immediate();
}
for (let index = 0; index < Number(process.env.TEST_EXTRA_MESSAGES || 0); index += 1) {
  const message = {role: "user", content: "Synthetic follow-up"};
  await emit("message_end", {message}, ctx);
  entries.push({type: "message", id: `extra-${index}`, parentId: "assistant-1",
    timestamp: "2026-01-01T00:00:03Z", message});
  await immediate();
}
await emit("tool_execution_start", {toolCallId: "call-1", toolName: "bash",
  args: {command: "echo synthetic"}}, ctx);
await emit("tool_execution_update", {toolCallId: "call-1", toolName: "bash",
  args: {command: "echo synthetic"}, partialResult: {
    content: [{type: "text", text: "Synthetic progress "}],
  }}, ctx);
await emit("tool_execution_end", {toolCallId: "call-1", toolName: "bash",
  result: {content: [{type: "text", text: "Synthetic result"}]}, isError: false,
  durationMs: 37}, ctx);
await emit("agent_end", {}, ctx);
await emit("session_shutdown", {}, ctx);
process.stdout.write(JSON.stringify(frames));
}
