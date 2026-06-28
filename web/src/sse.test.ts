import { describe, it, expect, vi, afterEach } from 'vitest';
import { parseSSEChunk, openEventStream } from './sse';
import type { ServerEvent } from './types';

/** A Response whose body is a ReadableStream that closes immediately with no data. */
function emptyBodyResponse(): Response {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.close();
    },
  });
  return new Response(body, {
    status: 200,
    headers: { 'Content-Type': 'text/event-stream' },
  });
}

function makeEvent(overrides: Partial<ServerEvent> = {}): ServerEvent {
  return {
    kind: 'secret.put',
    project: 'myproject',
    env: 'production',
    path: '/db',
    name: 'password',
    ts: 1700000000000,
    ...overrides,
  };
}

describe('parseSSEChunk', () => {
  it('parses a single event+data frame', () => {
    const ev = makeEvent();
    const chunk = `event: secret.put\ndata: ${JSON.stringify(ev)}\n\n`;
    const { events, rest } = parseSSEChunk(chunk);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ kind: 'secret.put', project: 'myproject' });
    expect(rest).toBe('');
  });

  it('parses multiple frames in one buffer', () => {
    const ev1 = makeEvent({ kind: 'secret.put' });
    const ev2 = makeEvent({ kind: 'secret.delete', name: 'other' });
    const chunk =
      `event: secret.put\ndata: ${JSON.stringify(ev1)}\n\n` +
      `event: secret.delete\ndata: ${JSON.stringify(ev2)}\n\n`;
    const { events } = parseSSEChunk(chunk);
    expect(events).toHaveLength(2);
    expect(events[0].kind).toBe('secret.put');
    expect(events[1].kind).toBe('secret.delete');
  });

  it('carries incomplete frame as rest', () => {
    const ev = makeEvent();
    const full = `event: secret.put\ndata: ${JSON.stringify(ev)}\n\n`;
    const half = `event: secret.put\ndata: ${JSON.stringify(ev).slice(0, 20)}`;
    const chunk = full + half;
    const { events, rest } = parseSSEChunk(chunk);
    expect(events).toHaveLength(1);
    expect(rest).toBe(half);
  });

  it('ignores keep-alive comment lines', () => {
    const ev = makeEvent();
    const chunk = `: keep-alive\n\ndata: ${JSON.stringify(ev)}\n\n`;
    const { events } = parseSSEChunk(chunk);
    // First frame is pure comment → no event; second frame has data → one event
    expect(events).toHaveLength(1);
  });

  it('normalises CRLF to LF', () => {
    const ev = makeEvent();
    const chunk = `data: ${JSON.stringify(ev)}\r\n\r\n`;
    const { events, rest } = parseSSEChunk(chunk);
    expect(events).toHaveLength(1);
    expect(rest).toBe('');
  });

  it('handles split read across two calls using rest', () => {
    const ev = makeEvent();
    const full = `data: ${JSON.stringify(ev)}\n\n`;
    // Split at arbitrary position
    const split = 15;
    const part1 = full.slice(0, split);
    const part2 = full.slice(split);

    const first = parseSSEChunk(part1);
    expect(first.events).toHaveLength(0);

    const second = parseSSEChunk(first.rest + part2);
    expect(second.events).toHaveLength(1);
    expect(second.events[0].kind).toBe('secret.put');
  });

  it('skips malformed JSON data lines', () => {
    const chunk = `data: not-valid-json\n\n`;
    const { events } = parseSSEChunk(chunk);
    expect(events).toHaveLength(0);
  });

  it('returns empty events and empty rest for empty input', () => {
    const { events, rest } = parseSSEChunk('');
    expect(events).toHaveLength(0);
    expect(rest).toBe('');
  });
});

describe('openEventStream backoff', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('does NOT reset the backoff when a handshake succeeds but yields no data', async () => {
    vi.useFakeTimers();

    // Every connect() resolves the handshake but the body closes immediately
    // with zero parsed events — a graceful-close / proxy-timeout storm.
    const fetchMock = vi.fn(() => Promise.resolve(emptyBodyResponse()));
    vi.stubGlobal('fetch', fetchMock);

    const ctrl = new AbortController();
    openEventStream('tok', () => {}, { signal: ctrl.signal });

    // 1st connect happens synchronously-ish; flush the microtasks for the
    // handshake + immediate body close.
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Reconnect #1 must wait the MIN backoff (1s). Advancing 999ms must NOT
    // trigger it; advancing the final 1ms must.
    await vi.advanceTimersByTimeAsync(999);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Reconnect #2 must wait the GROWN backoff (2s) — proving the backoff did
    // not reset on the (data-less) successful handshake. 1.999s is not enough.
    await vi.advanceTimersByTimeAsync(1_999);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);

    // Reconnect #3 must wait 4s — backoff keeps growing across reconnects.
    await vi.advanceTimersByTimeAsync(3_999);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetchMock).toHaveBeenCalledTimes(4);

    // Abort stops further reconnects.
    ctrl.abort();
    await vi.advanceTimersByTimeAsync(20_000);
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('calls onOpen when the stream is established, even with no events (heartbeat-only)', async () => {
    vi.useFakeTimers();
    // 200 + body but zero parsed events — a healthy idle stream.
    const fetchMock = vi.fn(() => Promise.resolve(emptyBodyResponse()));
    vi.stubGlobal('fetch', fetchMock);

    const onOpen = vi.fn();
    const ctrl = new AbortController();
    openEventStream('tok', () => {}, { signal: ctrl.signal, onOpen });

    await vi.advanceTimersByTimeAsync(0);
    expect(onOpen).toHaveBeenCalled();
    ctrl.abort();
  });

  it('does NOT call onOpen when the handshake fails (non-2xx)', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn(() =>
      Promise.resolve(new Response('', { status: 401 })),
    );
    vi.stubGlobal('fetch', fetchMock);

    const onOpen = vi.fn();
    const onError = vi.fn();
    const ctrl = new AbortController();
    openEventStream('tok', () => {}, { signal: ctrl.signal, onOpen, onError });

    await vi.advanceTimersByTimeAsync(0);
    expect(onOpen).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalled();
    ctrl.abort();
  });
});
