import type { ServerEvent } from './types';

export const FEED_MAX = 200;

export function addToRing(events: ServerEvent[], newEvent: ServerEvent): ServerEvent[] {
  const next = [newEvent, ...events];
  return next.length > FEED_MAX ? next.slice(0, FEED_MAX) : next;
}
