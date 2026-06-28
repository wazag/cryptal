import type { ServerEvent } from './types';

/**
 * Pure SSE frame parser — no I/O, fully unit-testable.
 *
 * Mirrors the daemon's framing: `\n\n`-separated frames, each frame may
 * contain `event:`, `data:`, or comment (`:`) lines. We JSON-parse only the
 * `data:` lines and ignore everything else. Normalises `\r\n` → `\n`.
 */
export function parseSSEChunk(
  buffer: string,
): { events: ServerEvent[]; rest: string } {
  const normalised = buffer.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const frames = normalised.split('\n\n');
  // The last element may be an incomplete frame — keep it as `rest`.
  const rest = frames.pop() ?? '';
  const events: ServerEvent[] = [];

  for (const frame of frames) {
    if (frame.trim() === '') continue;
    const lines = frame.split('\n');
    const dataLines: string[] = [];
    for (const line of lines) {
      if (line.startsWith(':')) continue; // keep-alive comment
      if (line.startsWith('data:')) {
        dataLines.push(line.slice('data:'.length).trimStart());
      }
      // Ignore `event:`, `id:`, `retry:` lines — kind is in the JSON payload.
    }
    if (dataLines.length === 0) continue;
    const raw = dataLines.join('\n');
    try {
      const parsed = JSON.parse(raw) as ServerEvent;
      events.push(parsed);
    } catch {
      // Malformed frame — skip.
    }
  }

  return { events, rest };
}

const MIN_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 10_000;

/**
 * Opens a fetch-based SSE stream to `/v1/events`.
 *
 * - Uses `fetch` + `ReadableStream` so the `Authorization` header can be set
 *   (native `EventSource` cannot set headers).
 * - Calls `onOpen` once the stream is established (HTTP 200 + body), so callers
 *   can show a "connected" state. This is the correct liveness signal — the
 *   server's keep-alive heartbeats are comment frames that produce no `onEvent`,
 *   so a healthy-but-idle stream would otherwise never appear connected.
 * - Reconnects with exponential backoff on stream end or non-abort errors.
 * - On 401 calls `onError` and stops reconnecting.
 * - Respects `opts.signal` for cancellation.
 */
export function openEventStream(
  token: string,
  onEvent: (e: ServerEvent) => void,
  opts?: { signal?: AbortSignal; onError?: (e: unknown) => void; onOpen?: () => void },
): void {
  const signal = opts?.signal;
  const onError = opts?.onError;
  const onOpen = opts?.onOpen;
  let backoffMs = MIN_BACKOFF_MS;

  async function connect(): Promise<void> {
    if (signal?.aborted) return;
    let res: Response;
    try {
      res = await fetch('/v1/events', {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'text/event-stream',
        },
        signal,
      });
    } catch (err) {
      if (signal?.aborted) return;
      onError?.(err);
      scheduleReconnect();
      return;
    }

    if (!res.ok) {
      const err = new Error(`SSE stream error: HTTP ${res.status}`);
      onError?.(err);
      // Do not reconnect on 401 — token is invalid.
      if (res.status === 401) return;
      scheduleReconnect();
      return;
    }

    if (!res.body) {
      onError?.(new Error('SSE response has no body'));
      scheduleReconnect();
      return;
    }

    // Stream established — signal "connected". Heartbeats are comment frames
    // that yield no onEvent, so this (not the first business event) is the
    // correct moment to report a live connection.
    onOpen?.();

    // NOTE: we do NOT reset the backoff merely on a successful handshake. A
    // server (or proxy) that completes the handshake and then immediately
    // closes the body would otherwise trap us in a ~1s reconnect storm. We
    // only reset the backoff once we have actually received at least one
    // parsed event — proof the stream is genuinely live.
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const { events, rest } = parseSSEChunk(buffer);
        buffer = rest;
        if (events.length > 0) {
          // Genuine data flowed — safe to reset the backoff.
          backoffMs = MIN_BACKOFF_MS;
        }
        for (const ev of events) {
          onEvent(ev);
        }
      }
    } catch (err) {
      if (signal?.aborted) return;
      onError?.(err);
      scheduleReconnect();
      return;
    }

    // Stream ended cleanly — reconnect.
    scheduleReconnect();
  }

  function scheduleReconnect(): void {
    if (signal?.aborted) return;
    const delay = backoffMs;
    backoffMs = Math.min(backoffMs * 2, MAX_BACKOFF_MS);
    setTimeout(() => {
      void connect();
    }, delay);
  }

  void connect();
}
