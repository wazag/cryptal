import { describe, it, expect } from 'vitest';
import { addToRing, FEED_MAX } from './feedRing';
import type { ServerEvent } from './types';

function makeEvent(ts: number): ServerEvent {
  return { kind: 'secret.put', project: 'p', env: 'e', path: '/x', name: 'n', ts };
}

describe('addToRing', () => {
  it('prepends new event', () => {
    const ring = addToRing([], makeEvent(1));
    expect(ring).toHaveLength(1);
    expect(ring[0].ts).toBe(1);
  });

  it('newest event is first', () => {
    let ring: ReturnType<typeof addToRing> = [];
    ring = addToRing(ring, makeEvent(1));
    ring = addToRing(ring, makeEvent(2));
    expect(ring[0].ts).toBe(2);
    expect(ring[1].ts).toBe(1);
  });

  it('caps at FEED_MAX entries', () => {
    let ring: ReturnType<typeof addToRing> = [];
    for (let i = 0; i < FEED_MAX + 10; i++) {
      ring = addToRing(ring, makeEvent(i));
    }
    expect(ring).toHaveLength(FEED_MAX);
    // Newest entries are retained
    expect(ring[0].ts).toBe(FEED_MAX + 9);
  });

  it('does not mutate input array', () => {
    const original: ServerEvent[] = [makeEvent(1)];
    const next = addToRing(original, makeEvent(2));
    expect(original).toHaveLength(1);
    expect(next).toHaveLength(2);
  });
});
