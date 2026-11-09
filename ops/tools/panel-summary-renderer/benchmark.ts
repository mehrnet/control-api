import { performance } from 'node:perf_hooks';
import { writeFileSync } from 'node:fs';
import { render, validate } from './render.ts';
import type { Input } from './render.ts';

const count = Number(process.env.SAMPLES ?? 100);
const input: Input = { generated_ms: Date.now(), panel: {
  panel_id: 'benchmark', name: 'AEX-CDN · پنل آزمایشی', total_bytes: 83000000000000,
  billed_bytes: 82000000000000, charged: '102.500000',
  daily: Array.from({length:7},(_,i)=>({label:`0${i+1} Nov`,bytes:i===0?null:(i+1)*123456789000,partial:i===6})),
  live: {rx:1234567,tx:7654321,sample_ms:Date.now()},
} };
const times: number[] = [];
for (let i = 0; i < count; i++) {
  input.generated_ms += 1000; input.panel.total_bytes! += 123456789;
  input.panel.daily[6]!.bytes! += 1234567;
  const start = performance.now(); const png = render(validate(input));
  times.push(performance.now()-start);
  if (i === count-1 && process.env.PREVIEW) writeFileSync(process.env.PREVIEW, png);
}
const cold = times[0];
const sorted = times.slice(1).sort((a,b)=>a-b);
const percentile = (p:number) => Math.round(sorted[Math.min(sorted.length-1,Math.floor(sorted.length*p))]!*100)/100;
console.log(JSON.stringify({samples:count,image_cache:false,changed_input_every_render:true,cold_ms:cold,
  p50_ms:percentile(.5),p95_ms:percentile(.95),max_ms:sorted.at(-1)}));
