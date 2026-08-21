#!/usr/bin/env python3
"""
Digest Authentication client – demonstrates manual computation.
Usage: python3 client_digest.py
"""

import hashlib
import requests
import sys

USERNAME = "admin"
PASSWORD = "password123"
REALM = "Admin Area"
URL = "http://127.0.0.1:8080/admin"
METHOD = "GET"
QOP = "auth"

def compute_ha1(username, realm, password):
    return hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()

def compute_ha2(method, uri):
    return hashlib.md5(f"{method}:{uri}".encode()).hexdigest()

def compute_response(ha1, nonce, nc, cnonce, qop, ha2):
    return hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()

def main():
    # Step 1: Unauthenticated request to get challenge
    print("[*] Sending initial request to get challenge...")
    resp = requests.get(URL, auth=None)
    if resp.status_code != 401:
        print(f"[!] Expected 401, got {resp.status_code}")
        return

    # Extract WWW-Authenticate header
    auth_header = resp.headers.get('WWW-Authenticate', '')
    if not auth_header.startswith('Digest'):
        print("[!] Not a Digest challenge")
        return

    # Parse parameters
    params = {}
    for part in auth_header.split(' ')[1].split(','):
        if '=' in part:
            k, v = part.strip().split('=', 1)
            params[k] = v.strip('"')

    realm = params.get('realm', REALM)
    nonce = params.get('nonce')
    algorithm = params.get('algorithm', 'MD5')
    qop = params.get('qop', QOP)

    if not nonce:
        print("[!] No nonce found")
        return

    print(f"[+] Received nonce: {nonce}")

    # Step 2: Compute digest
    ha1 = compute_ha1(USERNAME, realm, PASSWORD)
    ha2 = compute_ha2(METHOD, "/admin")
    cnonce = "12345678"
    nc = "00000001"
    response = compute_response(ha1, nonce, nc, cnonce, qop, ha2)

    print("[*] Computed values:")
    print(f"  HA1: {ha1}")
    print(f"  HA2: {ha2}")
    print(f"  response: {response}")

    # Step 3: Send authenticated request
    auth_value = f'Digest username="{USERNAME}", realm="{realm}", nonce="{nonce}", uri="/admin", algorithm={algorithm}, qop={qop}, nc={nc}, cnonce="{cnonce}", response="{response}"'
    headers = {'Authorization': auth_value}
    print("[*] Sending authenticated request...")
    resp2 = requests.get(URL, headers=headers)
    print(f"[+] Status code: {resp2.status_code}")
    if resp2.status_code == 200:
        print("[+] Authentication successful!")
        print(resp2.text[:200] + "...")
    else:
        print("[!] Authentication failed.")
        print(resp2.headers.get('WWW-Authenticate', ''))

if __name__ == '__main__':
    main()
