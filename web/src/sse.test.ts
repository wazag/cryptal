import { describe, it, expect } from 'vitest';
import { parseSSEChunk } from './sse';
import type { ServerEvent } from './types';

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
