#!/usr/bin/env python3
"""
HTTP Digest Authentication Lab Server (with debug)
"""

import hashlib
import http.server
import socketserver
import urllib.parse
import secrets
import time

HOST = '127.0.0.1'
PORT = 8080
REALM = "Admin Area"
USERNAME = "admin"
PASSWORD = "password123"
ALGORITHM = "MD5"
QOP = "auth"

nonce_store = {}

def generate_nonce():
    timestamp = str(int(time.time()))
    random_part = secrets.token_hex(16)
    nonce = f"{timestamp}:{random_part}"
    nonce_store[nonce] = int(timestamp)
    return nonce

def is_nonce_valid(nonce):
    if nonce not in nonce_store:
        return False
    timestamp = nonce_store[nonce]
    if time.time() - timestamp > 300:  # 5 minutes
        del nonce_store[nonce]
        return False
    return True

def compute_ha1(username, realm, password):
    return hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()

def compute_ha2(method, uri):
    return hashlib.md5(f"{method}:{uri}".encode()).hexdigest()

def compute_response(ha1, nonce, nc, cnonce, qop, ha2):
    return hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()

def parse_auth_header(auth_header):
    parts = auth_header.split(' ', 1)
    if len(parts) != 2 or parts[0].lower() != 'digest':
        return None
    params = {}
    for item in parts[1].split(','):
        item = item.strip()
        if '=' in item:
            key, value = item.split('=', 1)
            value = value.strip('"')
            params[key.strip()] = value
    return params

class DigestAuthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed_path = urllib.parse.urlparse(self.path)
        if parsed_path.path == '/admin':
            self.handle_admin()
        elif parsed_path.path == '/':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body><h1>Digest Auth Lab</h1><p>Try <a href='/admin'>/admin</a></p></body></html>")
        else:
            self.send_response(404)
            self.end_headers()

    def handle_admin(self):
        auth_header = self.headers.get('Authorization')
        if not auth_header:
            self.send_auth_challenge()
            return

        params = parse_auth_header(auth_header)
        if not params:
            self.send_auth_challenge()
            return

        required = ['username', 'realm', 'nonce', 'uri', 'response']
        if not all(k in params for k in required):
            self.send_auth_challenge()
            return

        username = params['username']
        realm = params['realm']
        nonce = params['nonce']
        uri = params['uri']
        response = params['response']
        algorithm = params.get('algorithm', 'MD5').upper()
        qop = params.get('qop', QOP)
        nc = params.get('nc', '00000001')
        cnonce = params.get('cnonce', '')

        # Validate
        if realm != REALM:
            self.send_auth_challenge()
            return
        if algorithm != ALGORITHM:
            self.send_auth_challenge()
            return
        if qop != QOP:
            self.send_auth_challenge()
            return
        if not is_nonce_valid(nonce):
            self.send_auth_challenge(stale=True)
            return
        if username != USERNAME:
            self.send_auth_challenge()
            return

        # Compute expected
        ha1 = compute_ha1(username, realm, PASSWORD)
        ha2 = compute_ha2('GET', uri)
        expected_response = compute_response(ha1, nonce, nc, cnonce, qop, ha2)

        # Debug output
        print("\n[DEBUG] Digest verification:")
        print(f"  username: {username}")
        print(f"  realm: {realm}")
        print(f"  nonce: {nonce}")
        print(f"  uri: {uri}")
        print(f"  algorithm: {algorithm}")
        print(f"  qop: {qop}")
        print(f"  nc: {nc}")
        print(f"  cnonce: {cnonce}")
        print(f"  received response: {response}")
        print(f"  expected response: {expected_response}")

        if response != expected_response:
            self.send_auth_challenge()
            return

        # Success
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b"""
        <html>
        <body>
        <h1>Admin Panel</h1>
        <p>You have successfully authenticated using Digest Authentication!</p>
        <p>Username: admin</p>
        <p>Realm: Admin Area</p>
        </body>
        </html>
        """)

    def send_auth_challenge(self, stale=False):
        nonce = generate_nonce()
        auth_header = f'Digest realm="{REALM}", nonce="{nonce}", algorithm={ALGORITHM}, qop="{QOP}"'
        if stale:
            auth_header += ', stale=true'
        self.send_response(401)
        self.send_header('WWW-Authenticate', auth_header)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b"<html><body><h1>401 Unauthorized</h1><p>Digest authentication required.</p></body></html>")

    def log_message(self, format, *args):
        return

def run_server():
    with socketserver.TCPServer((HOST, PORT), DigestAuthHandler) as httpd:
        print(f"[+] HTTP Digest Auth Lab running at http://{HOST}:{PORT}")
        print(f"[+] Protected endpoint: http://{HOST}:{PORT}/admin")
        print(f"[+] Username: {USERNAME}")
        print(f"[+] Password: {PASSWORD}")
        print(f"[+] Realm: {REALM}")
        print("[+] Server started. Press Ctrl+C to stop.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[+] Server stopped.")

if __name__ == '__main__':
    run_server()
