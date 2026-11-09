import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render, validate } from './render.ts';
import type { Input } from './render.ts';

export const fixture = (): Input => ({ generated_ms: 1794190000000, panel: {
  panel_id: 'test', name: 'پنل آزمایشی — AEX-CDN', total_bytes: 83123456789012,
  billed_bytes: 83100000000000, charged: '103.875000',
  daily: Array.from({ length: 7 }, (_, i) => ({ label: `0${i + 1} Nov`, bytes: i === 1 ? null : i * 1e11, partial: i === 6 })),
  live: { rx: 1250000, tx: 250000, sample_ms: 1794190000000 },
} });

test('fresh PNG has exact dimensions and changes with new values', () => {
  const first = render(validate(fixture()));
  assert.equal(first.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
  assert.equal(first.readUInt32BE(16), 960); assert.equal(first.readUInt32BE(20), 620);
  const second = fixture(); second.panel.total_bytes! += 1e12;
  assert.notDeepEqual(first, render(validate(second)));
});
test('missing history stays distinct from measured zero', () => {
  const missing = fixture(), zero = fixture(); zero.panel.daily[1]!.bytes = 0;
  assert.notDeepEqual(render(validate(missing)), render(validate(zero)));
});
test('reject malformed, unsafe and unbounded inputs', () => {
  for (const change of [
    (i: Input) => { i.panel.daily = []; },
    (i: Input) => { i.panel.total_bytes = -1; },
    (i: Input) => { i.panel.total_bytes = Number.MAX_SAFE_INTEGER + 1; },
    (i: Input) => { i.panel.name = 'x'.repeat(161); },
    (i: Input) => { i.panel.charged = 'NaN'; },
    (i: Input) => { i.panel.live!.rx = Infinity; },
  ]) { const input = fixture(); change(input); assert.throws(() => validate(input)); }
});
