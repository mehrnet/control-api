"""Fresh panel PNG rendering through the controller-local TypeScript/Skia worker."""
import json
import urllib.request
import uuid

RENDER_URL = 'http://127.0.0.1:48902/render'


def render(panel, generated_ms):
    payload = json.dumps({'panel': panel, 'generated_ms': generated_ms}, allow_nan=False).encode()
    if len(payload) > 65536:
        raise ValueError('render request too large')
    request = urllib.request.Request(RENDER_URL, data=payload,
        headers={'Content-Type': 'application/json'}, method='POST')
    # Local native renderer only; never send financial data via an inherited proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=5) as response:
        png = response.read(8_000_001)
    if (not png.startswith(b'\x89PNG\r\n\x1a\n') or len(png) < 24 or len(png) > 8_000_000
            or int.from_bytes(png[16:20], 'big') != 960 or int.from_bytes(png[20:24], 'big') != 620):
        raise ValueError('invalid native PNG response')
    return png


def _upload(bot, method, fields, png):
    boundary = 'o3-' + uuid.uuid4().hex
    body = bytearray()
    for key, value in fields.items():
        body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; filename="panel-summary.png"\r\nContent-Type: image/png\r\n\r\n'.encode())
    body.extend(png)
    body.extend(f'\r\n--{boundary}--\r\n'.encode())
    request = urllib.request.Request(bot.API_URL + method, data=bytes(body),
        headers={'Content-Type': 'multipart/form-data; boundary=' + boundary})
    with urllib.request.urlopen(request, timeout=20) as response:
        value = json.load(response)
    if not value.get('ok'):
        raise RuntimeError('Telegram image delivery failed')
    return value['result']


def send(bot, chat_id, panel, generated_ms):
    return _upload(bot, 'sendPhoto', {'chat_id': str(chat_id),
        'caption': panel['name'] + ' · 7-day usage summary'}, render(panel, generated_ms))


def replace_media(bot, receipt, png):
    return _upload(bot, 'editMessageMedia', {
        'chat_id': str(receipt['chat_id']), 'message_id': str(receipt['message_id']),
        'media': json.dumps({'type': 'photo', 'media': 'attach://photo',
                             'caption': receipt['caption']}, ensure_ascii=False),
        'reply_markup': json.dumps(receipt['markup'], ensure_ascii=False)}, png)
