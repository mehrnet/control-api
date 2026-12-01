"""TLS transport for the isolated PasarGuard protobuf adapter."""

import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pasarguard_rest import MAX_BODY


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(15)
        super().setup()

    def log_message(self, *_):
        pass

    def read_chunks(self):
        parts, size = [], 0
        while True:
            line = self.rfile.readline(128)
            if not line.endswith(b'\r\n'):
                raise ValueError('invalid chunk header')
            raw = line[:-2].split(b';', 1)[0]
            if not raw or any(c not in b'0123456789abcdefABCDEF' for c in raw):
                raise ValueError('invalid chunk size')
            length = int(raw, 16)
            if length > MAX_BODY - size:
                raise ValueError('request too large')
            if not length:
                if self.rfile.readline(128) != b'\r\n':
                    raise ValueError('trailers are not supported')
                return b''.join(parts)
            part = self.rfile.read(length)
            if len(part) != length or self.rfile.read(2) != b'\r\n':
                raise ValueError('truncated chunk')
            parts.append(part)
            size += length

    def dispatch(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if length < 0 or length > MAX_BODY:
                self.send_error(413)
                return
            encoding = self.headers.get('Transfer-Encoding', '').lower()
            if encoding:
                if encoding != 'chunked' or self.headers.get('Content-Length'):
                    self.send_error(400)
                    return
                body = self.read_chunks()
            else:
                body = self.rfile.read(length)
                if len(body) != length:
                    self.send_error(400)
                    return
            status, data, content_type = self.server.adapter.request(
                self.headers.get('x-api-key', ''), self.command, self.path, body)
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (ValueError, OSError):
            self.close_connection = True

    do_GET = dispatch
    do_POST = dispatch
    do_PUT = dispatch


def create_server(address, *, adapter, certificate, private_key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, private_key)
    server = ThreadingHTTPServer(address, Handler)
    server.adapter = adapter
    try:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    except Exception:
        server.server_close()
        raise
    return server
