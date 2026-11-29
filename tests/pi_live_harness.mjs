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
globalThis.fetch = async (_url, options) => {
  frames.push(JSON.parse(options.body));
  return {ok: true};
};
extension(pi);
await emit("agent_start", {}, ctx);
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
