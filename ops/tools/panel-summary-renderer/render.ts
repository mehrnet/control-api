import { createCanvas, GlobalFonts } from '@napi-rs/canvas';

export interface Day { label: string; bytes: number | null; partial: boolean }
export interface Panel {
  panel_id: string; name: string; total_bytes: number | null;
  billed_bytes: number | null; charged: string | null; daily: Day[];
  live?: { rx: number; tx: number; sample_ms: number } | null;
}
export interface Input { panel: Panel; generated_ms: number }

const font = process.env.FONT_PATH ?? '/assets/Vazirmatn-Regular.ttf';
if (!GlobalFonts.registerFromPath(font, 'Vazirmatn')) throw new Error('Vazirmatn registration failed');
const decimal = new Intl.NumberFormat('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const colors = { bg: '#10141f', line: '#2b3042', text: '#f4f4fc', muted: '#acb1c5', indigo: '#9290ff', pink: '#e080bc' };

function bytes(value: unknown): value is number | null {
  return value === null || (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0);
}
export function validate(value: unknown): Input {
  if (!value || typeof value !== 'object') throw new Error('object required');
  const input = value as Input;
  const p = input.panel;
  if (!Number.isSafeInteger(input.generated_ms) || input.generated_ms <= 0 || !p ||
      typeof p.panel_id !== 'string' || !/^[a-z0-9_-]{1,64}$/.test(p.panel_id) ||
      typeof p.name !== 'string' || p.name.length > 160 || !p.name.trim() ||
      !bytes(p.total_bytes) || !bytes(p.billed_bytes) ||
      !(p.charged === null || (typeof p.charged === 'string' && /^\d{1,12}(\.\d{1,6})?$/.test(p.charged))) ||
      !Array.isArray(p.daily) || p.daily.length !== 7) throw new Error('invalid panel input');
  for (const day of p.daily) {
    if (!day || typeof day.label !== 'string' || day.label.length > 20 ||
        !bytes(day.bytes) || typeof day.partial !== 'boolean') throw new Error('invalid daily input');
  }
  if (p.live && (!Number.isSafeInteger(p.live.sample_ms) ||
      ![p.live.rx, p.live.tx].every(v => typeof v === 'number' && Number.isFinite(v) && v >= 0))) {
    throw new Error('invalid live input');
  }
  return input;
}

export function render(input: Input): Buffer {
  const { panel: p, generated_ms: now } = input;
  const canvas = createCanvas(960, 620);
  const ctx = canvas.getContext('2d');
  const line = (x1: number, y1: number, x2: number, y2: number) => {
    ctx.strokeStyle = colors.line; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
  };
  const text = (value: string, x: number, y: number, size = 20, color = colors.text,
                align: 'left' | 'center' | 'right' = 'left', maxWidth = 884, weight = 400) => {
    ctx.font = `${weight} ${size}px Vazirmatn`; ctx.fillStyle = color;
    ctx.textAlign = align; ctx.textBaseline = 'alphabetic';
    ctx.direction = /[\u0600-\u06ff]/.test(value) ? 'rtl' : 'ltr';
    while (ctx.measureText(value).width > maxWidth && value.length > 1) value = value.slice(0, -2) + '…';
    ctx.fillText(value, x, y);
  };
  const quota = (value: number | null) => value === null ? 'Unavailable' : decimal.format(value / 1e12) + ' TB';
  ctx.fillStyle = colors.bg; ctx.fillRect(0, 0, 960, 620);
  const background = ctx.createRadialGradient(960, 0, 0, 960, 0, 600);
  background.addColorStop(0, '#24213b'); background.addColorStop(1, '#10141f');
  ctx.fillStyle = background; ctx.fillRect(0, 0, 960, 620);
  ctx.strokeStyle = colors.line; ctx.strokeRect(.5, .5, 959, 619);
  text('Mehr', 39, 52, 20, colors.text, 'left', 500, 700);
  text('Control', 84, 52, 20, colors.indigo, 'left', 500, 700);
  text('PANEL SUMMARY', 921, 52, 18, colors.muted, 'right');
  text(p.name, 39, 112, 34, colors.text, 'left', 884, 650);
  text('Total usage · TB', 39, 157, 20, colors.muted);
  text(quota(p.total_bytes), 39, 216, 56, colors.text, 'left', 470, 650);
  line(535, 145, 535, 229);
  text('Billed cost', 564, 169, 20, colors.muted);
  text(p.charged === null ? 'Unavailable' : '$' + decimal.format(Number(p.charged)), 921, 169, 22, colors.text, 'right');
  text('Billed quota', 564, 215, 20, colors.muted);
  text(quota(p.billed_bytes), 921, 215, 22, colors.text, 'right', 230);
  line(39, 256, 921, 256);
  text('Daily usage', 39, 292, 18, colors.text, 'left', 500, 600);
  text('7 days', 921, 292, 18, colors.muted, 'right');
  const maximum = Math.max(1, ...p.daily.map(d => d.bytes ?? 0));
  const gap = 12, width = (882 - 6 * gap) / 7, baseline = 445, height = 104;
  p.daily.forEach((day, index) => {
    const x = 39 + index * (width + gap), center = x + width / 2;
    text(day.bytes === null ? 'No data' : decimal.format(day.bytes / 1e9) + ' GB', center, 324, 20,
         day.bytes === null ? colors.muted : colors.text, 'center', width + 8);
    line(x, baseline, x + width, baseline);
    if (day.bytes === null) {
      text('—', center, baseline - height / 2 + 7, 28, colors.muted, 'center');
    } else {
      const barHeight = day.bytes === 0 ? 0 : Math.max(3, day.bytes / maximum * height);
      const gradient = ctx.createLinearGradient(0, baseline - barHeight, 0, baseline);
      gradient.addColorStop(0, index === 6 ? '#dc8ac4' : '#a29aff');
      gradient.addColorStop(1, index === 6 ? '#9a4f8a' : '#625ac9');
      ctx.fillStyle = gradient;
      if (barHeight) { ctx.beginPath(); ctx.roundRect(x, baseline - barHeight, width, barHeight, [4, 4, 0, 0]); ctx.fill(); }
    }
    text(day.label + (day.partial && day.bytes !== null ? '*' : ''), center, 470, 18, colors.muted, 'center', width);
  });
  const notes = ['Recorded traffic only'];
  if (p.daily.some(d => d.partial && d.bytes !== null)) notes.push('* Partial day');
  if (p.daily.some((d, i) => d.bytes === null || (d.partial && i < 6))) notes.push('Gaps in retained history');
  text(notes.join(' · '), 39, 506, 18, colors.muted);
  line(39, 548, 921, 548);
  const fresh = p.live && now >= p.live.sample_ms && now - p.live.sample_ms < 90000;
  text('LIVE', 39, 582, 18, colors.muted);
  text('↓ DL ' + (fresh ? decimal.format(p.live!.tx * 8 / 1e6) + ' Mbps' : 'Unavailable'), 91, 582, 20, colors.indigo, 'left', 220);
  text('↑ UP ' + (fresh ? decimal.format(p.live!.rx * 8 / 1e6) + ' Mbps' : 'Unavailable'), 306, 582, 20, colors.pink, 'left', 220);
  const date = new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Tehran', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(now);
  text('Updated ' + date + ' Tehran', 921, 582, 18, colors.muted, 'right', 380);
  return canvas.toBuffer('image/png');
}
