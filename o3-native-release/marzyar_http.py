"""mTLS transport for the isolated Marzyar lifecycle adapter."""

import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 16 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(15)
        super().setup()

    def log_message(self, *_):
        pass

    def reply(self, status, value):
        body = json.dumps(value, separators=(',', ':')).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= MAX_BODY:
                return self.reply(413, {'detail': 'Invalid request size'})
            peer = self.connection.getpeercert(binary_form=True)
            if not peer:
                return self.reply(401, {'detail': 'Client certificate required'})
            payload = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeError, OSError):
            return self.reply(400, {'detail': 'Invalid request'})
        status, response = self.server.adapter.request(peer, self.path, payload)
        self.reply(status, response)


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def create_server(address, *, adapter, certificate, private_key, client_ca):
    """Create a server; caller owns its lifecycle and must restrict exposure."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, private_key)
    context.load_verify_locations(cafile=client_ca)
    # Marzyar fetches the server certificate before presenting its own.
    # The request handler still requires a validated client certificate.
    context.verify_mode = ssl.CERT_OPTIONAL
    server = Server(address, Handler)
    server.adapter = adapter
    try:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    except Exception:
        server.server_close()
        raise
    return server
