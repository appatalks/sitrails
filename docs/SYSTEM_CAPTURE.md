# System-level capture investigation

Status: investigation completed; **system interception is not implemented or enabled**.
This is a design and host-capability assessment, not a claim of universal capture.

## What was verified on this workstation (2026-10-04)

- Linux kernel `6.12.86+deb13-amd64`, current UID 1000.
- Current effective capabilities: none.
- `tcpdump` 4.99.5 / libpcap 1.10.5 is installed, with no assigned file capabilities.
- `bpftrace`, `bpftool`, and `strace` were not found on PATH.
- `kernel.unprivileged_bpf_disabled=2`: an ordinary process cannot load the required
  eBPF probes. Elevated authorization/tooling would be needed.
- `kernel.yama.ptrace_scope=0`: same-UID tracing may be possible for dumpable
  processes, but is not guaranteed and was not attempted.
- Kernel lockdown reports `none` as the active mode.
- The local OpenAI-compatible service on port 8080 runs a Strata Python server.
  It is **not** LM Studio, whose default daemon/server is currently stopped.

No traffic was intercepted, no process was attached, and no firewall, kernel
policy, application settings, trust store, certificate, or file capabilities
were modified. Existing model streams were not disrupted.

## Capture mechanisms and limits

| Mechanism | Payloads obtainable | Principal limitations |
|---|---|---|
| Saved agent/store evidence | Whatever the harness persists | Incomplete context, save delay, changing schemas |
| LM Studio diagnostics | Formatted model input and completed output from its clients | No prediction IDs; no per-token output; no other inference server coverage |
| Explicit HTTP proxy | Routed request/response JSON and SSE | Client/upstream configuration; on the execution path |
| Loopback packet observation | Plaintext HTTP payloads, potentially including local port 8080 | Capture privilege, loss, TCP reassembly, chunking, multiplexing |
| TLS library/runtime probes | Application plaintext near encryption/decryption boundaries | Privilege/attach permission, supported runtimes, library versions, static binaries, HTTP/2 framing |
| TLS interception proxy | Traffic from clients that explicitly trust and use it | Routing/trust changes, certificate pinning, security risk; not seamless |

Packet capture alone **cannot reveal HTTPS bodies**. Kernel networking probes
usually see the same encrypted bytes. Reading a process name or socket address
is not evidence that its prompts, responses, or memory were captured.

No technique can honestly guarantee every AI stream: remote machines, unsupported
TLS/runtime libraries, opaque binary protocols, encrypted application payloads,
unsaved context, and inaccessible processes remain boundaries. Hidden internal
model reasoning is not observable behavior and is not a capture target.

## Recommended next implementation: scoped local HTTP helper

The first privileged experiment should target **only an explicitly approved
local inference endpoint**, initially port 8080, not all workstation traffic.
Keep the GUI, database, object store, and ordinary collectors unprivileged.

1. A separately authorized helper observes only approved process/socket/port
   scopes; it must not read arbitrary browser, mail, or credential traffic.
2. Bound packet buffers and reassembly by connection, byte count, and timeout.
   Handle out-of-order delivery, retransmission, IPv4/IPv6, cancellation,
   chunked HTTP, SSE, connection reuse, and dropped packets.
3. Emit framed evidence over an owner-restricted local IPC channel. Authenticate
   the helper and recorder; validate frame types/sizes before consumption.
4. Normalize complete protocol units and redact **before** any persistence.
   Never write raw PCAP, debug buffers, or credentials to disk.
5. Label direct socket observations separately from PID/model/session
   correlations. Emit explicit capture gaps for lost or incomplete evidence.
6. Expose scopes, privilege state, dropped-data counts, payload mode, and a stop
   control. The helper must stop when the recorder disconnects.

Before shipping, require isolated network-namespace tests and failure injection
for packet loss, overlapping requests, restarts, oversize content, and secret
fragments crossing packets/SSE boundaries. Measure overhead against direct
requests. An untested packet parser is worse than an honest coverage gap.

## HTTPS phase

Evaluate scoped OpenSSL/BoringSSL/runtime plaintext probes only after the
HTTP helper is verified. Hook support must be explicit and version-tested.
Buffers may contain HTTP/2 or WebSocket frames, not ready-made JSON; stream
reassembly and decoding remain necessary. Capturing one SSL function does not
prove complete coverage. Attaching may affect process stability and latency.

Do not globally install a root certificate, disable HTTPS verification, change
firewall routing, or attach to arbitrary processes as an automatic fallback.
Any privileged scope is a separate, visible authorization decision.

## Present product behavior

Sitrails records redacted Copilot payloads, EVA ordinary conversations/memory
lineage, and LM Studio model diagnostics when available. It probes a small list
of known local model endpoints and displays **detected but NOT CAPTURED** gaps.
Detection is metadata only; it does not turn port-8080 traffic into a recorded
stream. This visibility is deliberately preferable to a false "recording all AI"
indicator.
