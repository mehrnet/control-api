"""Bounded HTML-to-PNG panel export using the deployed monitoring renderer."""
import base64
import hashlib
import html
import json
import subprocess
import threading
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path
from string import Template
from zoneinfo import ZoneInfo
from views import number, tb, billed_cost

LOCK = threading.Lock()


def document(panel, generated_ms):
    font = Path('/opt/o3-controller/panelowners/Vazirmatn.woff2').read_bytes()
    css = "@font-face{font-family:Vazirmatn;src:url(data:font/woff2;base64," + base64.b64encode(font).decode() + ") format('woff2');font-weight:100 900;}"
    days = panel.get('daily') or []
    if len(days) != 7:
        raise ValueError('seven-day summary data unavailable')
    maximum = max((int(day['bytes']) for day in days if day.get('bytes') is not None), default=1) or 1
    bars = []
    for day in days:
        value = day.get('bytes')
        height = 0 if value is None else max(2, round(int(value) / maximum * 100))
        amount = 'No data' if value is None else number(int(value) / 10**9) + ' GB'
        label = day['label'] + ('*' if day.get('partial') and value is not None else '')
        bars.append('<div class="day ' + ('missing' if value is None else '') + '"><div class="bar-value">' + html.escape(amount) +
                    '</div><div class="bar-track">' + ('<span class="no-data-marker">—</span>' if value is None else '<div class="bar" style="height:' + str(height) + '%"></div>') + '</div><div class="day-label">' + html.escape(label) + '</div></div>')
    live = panel.get('live')
    fresh = live and 0 <= generated_ms - live['sample_ms'] < 90_000
    values = {'font_css': css, 'panel_name': html.escape(panel['name']),
              'total_usage': html.escape(tb(panel.get('total_bytes'))),
              'billed_usage': html.escape(tb(panel.get('billed_bytes'))),
              'billed_cost': html.escape(billed_cost(panel)), 'bars': ''.join(bars),
              'rx': number(live['rx']*8/1e6)+' Mbps' if fresh else 'Unavailable',
              'tx': number(live['tx']*8/1e6)+' Mbps' if fresh else 'Unavailable',
              'coverage_notes': 'Recorded traffic only' + (' · * Partial day' if any(d.get('partial') and d.get('bytes') is not None for d in days) else '') + (' · Gaps in retained history' if any(d.get('bytes') is None or (d.get('partial') and i<6) for i,d in enumerate(days)) else ''),
              'updated': datetime.fromtimestamp(generated_ms/1000,ZoneInfo('Asia/Tehran')).strftime('%d %b %Y · %H:%M Tehran')}
    return Template(Path(__file__).with_name('summary.html').read_text()).substitute(values)


def render(panel, generated_ms):
    doc = document(panel, generated_ms)
    key = hashlib.sha256((panel['panel_id'] + str(generated_ms//60000) + doc).encode()).hexdigest()
    root = Path('/var/lib/panel-telegram-bot/summary-images')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = root / (key + '.png')
    with LOCK:
        if path.exists():
            return path.read_bytes()
        state = json.loads(Path('/opt/o3-controller/data/deployment-state.json').read_text())
        slot = state['active_slot']
        if slot not in ('blue','green'):
            raise ValueError('invalid active API slot')
        code = "import sys;from o3_controller.monitoring_image import screenshot_monitoring_html;sys.stdout.buffer.write(screenshot_monitoring_html(sys.stdin.read(),width=960,height=620))"
        result = subprocess.run(['docker','exec','-i','o3-web-'+slot,'python','-c',code],
                                input=doc.encode(), capture_output=True, timeout=35, check=True)
        png = result.stdout
        if not png.startswith(b'\x89PNG\r\n\x1a\n') or len(png)>8_000_000:
            raise ValueError('invalid PNG render')
        path.write_bytes(png)
        path.chmod(0o600)
        for old in sorted(root.glob('*.png'),key=lambda p:p.stat().st_mtime)[:-32]:
            old.unlink(missing_ok=True)
        return png


def send(bot, chat_id, panel, generated_ms):
    png = render(panel, generated_ms)
    boundary = 'o3-' + uuid.uuid4().hex
    body = bytearray()
    fields = {'chat_id': str(chat_id), 'caption': panel['name'] + ' · 7-day usage summary'}
    for key,value in fields.items():
        body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; filename="panel-summary.png"\r\nContent-Type: image/png\r\n\r\n'.encode())
    body.extend(png)
    body.extend(f'\r\n--{boundary}--\r\n'.encode())
    request = urllib.request.Request(bot.API_URL+'sendPhoto', data=bytes(body),
        headers={'Content-Type':'multipart/form-data; boundary='+boundary})
    with urllib.request.urlopen(request,timeout=20) as response:
        value = json.load(response)
    if not value.get('ok'):
        raise RuntimeError('Telegram image delivery failed')
    return value['result']
