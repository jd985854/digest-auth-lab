#!/usr/bin/env python3
"""
HTTP Digest Authentication Lab – Interactive UI + Manual Practice + Challenge
with debug logging for troubleshooting
"""

import hashlib
import http.server
import socketserver
import urllib.parse
import secrets
import time
import json
import re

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
    if time.time() - timestamp > 300:
        del nonce_store[nonce]
        return False
    return True

def compute_ha1(username, realm, password):
    return hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()

def compute_ha2(method, uri):
    return hashlib.md5(f"{method}:{uri}".encode()).hexdigest()

def compute_response(ha1, nonce, nc, cnonce, qop, ha2):
    return hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()

def parse_digest_header(auth_header):
    pattern = r'(\w+)="([^"]*)"'
    matches = re.findall(pattern, auth_header)
    params = dict(matches)
    pattern_unquoted = r'(\w+)=([^",\s]+)'
    matches_unquoted = re.findall(pattern_unquoted, auth_header)
    for key, value in matches_unquoted:
        if key not in params:
            params[key] = value
    return params

class DigestAuthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed_path = urllib.parse.urlparse(self.path)
        if parsed_path.path == '/':
            self.serve_html()
        elif parsed_path.path == '/api/challenge':
            self.handle_api_challenge()
        elif parsed_path.path == '/api/compute':
            self.handle_api_compute()
        elif parsed_path.path == '/admin':
            self.handle_admin()
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed_path = urllib.parse.urlparse(self.path)
        if parsed_path.path == '/api/verify':
            self.handle_api_verify()
        elif parsed_path.path == '/api/verify_manual':
            self.handle_api_verify_manual()
        else:
            self.send_response(404)
            self.end_headers()

    def serve_html(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(HTML_PAGE.encode())

    def handle_api_challenge(self):
        nonce = generate_nonce()
        challenge = {'realm': REALM, 'nonce': nonce, 'algorithm': ALGORITHM, 'qop': QOP}
        self.send_json(200, challenge)
        print(f"[DEBUG] Generated challenge nonce: {nonce}")

    def handle_api_compute(self):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        username = qs.get('username', [USERNAME])[0]
        realm = qs.get('realm', [REALM])[0]
        nonce = qs.get('nonce', [''])[0]
        uri = qs.get('uri', ['/admin'])[0]
        method = qs.get('method', ['GET'])[0]
        qop = qs.get('qop', [QOP])[0]
        algorithm = qs.get('algorithm', [ALGORITHM])[0]
        cnonce = qs.get('cnonce', ['12345678'])[0]
        nc = qs.get('nc', ['00000001'])[0]

        if not nonce:
            self.send_json(200, {'success': False, 'message': 'Missing nonce'})
            return
        ha1 = compute_ha1(username, realm, PASSWORD)
        ha2 = compute_ha2(method, uri)
        response = compute_response(ha1, nonce, nc, cnonce, qop, ha2)
        self.send_json(200, {'success': True, 'ha1': ha1, 'ha2': ha2, 'response': response})
        print(f"[DEBUG] Auto-compute for nonce {nonce[:12]}... -> response {response[:8]}...")

    def handle_api_verify(self):
        length = int(self.headers.get('Content-Length', 0))
        data = json.loads(self.rfile.read(length))
        username = data.get('username')
        realm = data.get('realm')
        nonce = data.get('nonce')
        uri = data.get('uri')
        response = data.get('response')
        algorithm = data.get('algorithm', 'MD5').upper()
        qop = data.get('qop', QOP)
        nc = data.get('nc', '00000001')
        cnonce = data.get('cnonce', '12345678')

        if username != USERNAME or realm != REALM or algorithm != ALGORITHM or qop != QOP:
            self.send_json(200, {'success': False, 'message': 'Invalid params'})
            return
        if not is_nonce_valid(nonce):
            self.send_json(200, {'success': False, 'message': 'Nonce expired'})
            return

        ha1 = compute_ha1(username, realm, PASSWORD)
        ha2 = compute_ha2('GET', uri)
        expected = compute_response(ha1, nonce, nc, cnonce, qop, ha2)
        ok = (response == expected)
        self.send_json(200, {'success': ok, 'expected': expected, 'received': response})

    def handle_api_verify_manual(self):
        # Debug: log that we received a manual verification request
        print("[DEBUG] Received manual verification request")

        length = int(self.headers.get('Content-Length', 0))
        raw = self.rfile.read(length)
        print(f"[DEBUG] Raw POST data: {raw}")

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            print(f"[ERROR] JSON decode failed: {e}")
            self.send_json(200, {'success': False, 'message': 'Invalid JSON'})
            return

        username = data.get('username', USERNAME)
        realm = data.get('realm', REALM)
        nonce = data.get('nonce')
        uri = data.get('uri', '/admin')
        method = data.get('method', 'GET')
        qop = data.get('qop', QOP)
        algorithm = data.get('algorithm', ALGORITHM)
        cnonce = data.get('cnonce', '12345678')
        nc = data.get('nc', '00000001')
        user_ha1 = data.get('ha1')
        user_ha2 = data.get('ha2')
        user_response = data.get('response')

        print(f"[DEBUG] Manual check: nonce={nonce}, ha1={user_ha1}, ha2={user_ha2}, response={user_response}")

        if not nonce:
            self.send_json(200, {'success': False, 'message': 'Missing nonce'})
            return
        if not is_nonce_valid(nonce):
            self.send_json(200, {'success': False, 'message': 'Nonce expired or invalid'})
            return

        # Compute expected
        ha1_expected = compute_ha1(username, realm, PASSWORD)
        ha2_expected = compute_ha2(method, uri)
        response_expected = compute_response(ha1_expected, nonce, nc, cnonce, qop, ha2_expected)

        results = {
            'ha1_correct': user_ha1 == ha1_expected,
            'ha2_correct': user_ha2 == ha2_expected,
            'response_correct': user_response == response_expected,
            'ha1_expected': ha1_expected,
            'ha2_expected': ha2_expected,
            'response_expected': response_expected,
            'all_correct': (user_ha1 == ha1_expected and user_ha2 == ha2_expected and user_response == response_expected)
        }
        self.send_json(200, results)
        print(f"[DEBUG] Verification result: all_correct={results['all_correct']}")

    def send_json(self, code, obj):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode())

    def handle_admin(self):
        try:
            auth_header = self.headers.get('Authorization')
            if not auth_header:
                self.send_auth_challenge()
                return
            params = parse_digest_header(auth_header)
            if not params or not all(k in params for k in ('username','realm','nonce','uri','response')):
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

            print(f"[DEBUG] Admin: user={username}, nonce={nonce[:12]}..., resp={response[:8]}...")

            if realm != REALM or algorithm != ALGORITHM or qop != QOP:
                self.send_auth_challenge()
                return
            if not is_nonce_valid(nonce):
                self.send_auth_challenge(stale=True)
                return
            if username != USERNAME:
                self.send_auth_challenge()
                return

            ha1 = compute_ha1(username, realm, PASSWORD)
            ha2 = compute_ha2('GET', uri)
            expected = compute_response(ha1, nonce, nc, cnonce, qop, ha2)

            if response != expected:
                print(f"[DEBUG] Expected: {expected}  Received: {response}")
                self.send_auth_challenge()
                return

            # Success
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"""
            <html><body><h1>Admin Panel</h1>
            <p>You have successfully authenticated using Digest Authentication!</p>
            <p>Username: admin</p><p>Realm: Admin Area</p>
            </body></html>
            """)
        except Exception as e:
            print(f"[ERROR] {e}")
            import traceback; traceback.print_exc()
            self.send_response(500)
            self.end_headers()

    def send_auth_challenge(self, stale=False):
        nonce = generate_nonce()
        auth = f'Digest realm="{REALM}", nonce="{nonce}", algorithm={ALGORITHM}, qop="{QOP}"'
        if stale:
            auth += ', stale=true'
        self.send_response(401)
        self.send_header('WWW-Authenticate', auth)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b"<html><body><h1>401 Unauthorized</h1><p>Digest authentication required.</p></body></html>")

    def log_message(self, fmt, *args):
        return

# ---------- HTML PAGE (unchanged, but included for completeness) ----------
HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>🔐 Digest Authentication Lab</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0d1117; color: #c9d1d9; padding: 1.5rem; margin:0; }
        .container { max-width: 1000px; margin: 0 auto; }
        h1 { color: #58a6ff; border-bottom: 2px solid #30363d; padding-bottom: 0.5rem; display: flex; align-items: center; gap: 0.5rem; }
        .badge { background: #1f6feb; padding: 0.2rem 0.6rem; border-radius: 12px; font-size: 0.8rem; }
        .step { background: #161b22; border-radius: 8px; padding: 1.5rem; margin: 1.5rem 0; border: 1px solid #30363d; }
        .step h2 { color: #f0883e; margin-top: 0; display: flex; align-items: center; gap: 0.5rem; }
        .step h2 .num { background: #30363d; border-radius: 50%; width: 28px; height: 28px; display: inline-flex; align-items: center; justify-content: center; font-size: 0.9rem; color: #f0f6fc; }
        .code { background: #0d1117; padding: 0.8rem; border-radius: 5px; font-family: 'Courier New', monospace; overflow-x: auto; white-space: pre-wrap; border: 1px solid #30363d; font-size: 0.9rem; }
        .btn { background: #238636; color: white; border: none; padding: 0.6rem 1.2rem; border-radius: 6px; cursor: pointer; font-size: 0.95rem; }
        .btn:hover { background: #2ea043; }
        .btn-secondary { background: #1f6feb; }
        .btn-secondary:hover { background: #388bfd; }
        .btn:disabled { opacity: 0.5; cursor: not-allowed; }
        .response-box { margin-top: 1rem; background: #0d1117; border: 1px solid #30363d; border-radius: 5px; padding: 0.8rem; }
        .response-box .label { color: #8b949e; font-size: 0.85rem; font-weight: bold; }
        .success { color: #3fb950; }
        .error { color: #f85149; }
        .param-grid { display: grid; grid-template-columns: 120px 1fr; gap: 0.3rem 1rem; margin: 0.5rem 0; }
        .param-grid .key { color: #8b949e; }
        .param-grid .val { font-weight: bold; color: #f0f6fc; word-break: break-all; }
        .flex { display: flex; gap: 1rem; flex-wrap: wrap; align-items: center; }
        .mt-1 { margin-top: 1rem; }
        .hidden { display: none; }
        .tip { background: #1c2333; padding: 0.8rem; border-radius: 5px; border-left: 4px solid #d29922; margin: 1rem 0; }
        input, textarea { background: #0d1117; color: #c9d1d9; border: 1px solid #30363d; padding: 0.4rem 0.6rem; border-radius: 4px; font-family: monospace; width: 100%; }
        input:focus { outline: 2px solid #1f6feb; }
        .inline-code { background: #0d1117; padding: 0.1rem 0.4rem; border-radius: 3px; font-family: monospace; font-size: 0.9rem; }
        .flag { background: #1f6feb; color: white; padding: 0.5rem 1rem; border-radius: 6px; display: inline-block; font-weight: bold; }
    </style>
</head>
<body>
<div class="container">
    <h1>🔐 HTTP Digest Authentication Lab <span class="badge">Interactive + Challenge</span></h1>
    <p>Follow the steps below to learn Digest Authentication hands‑on.</p>

    <!-- Step 1 -->
    <div class="step" id="step1">
        <h2><span class="num">1</span> Request Protected Resource (No Credentials)</h2>
        <button class="btn" id="step1Btn">🚀 Send Request</button>
        <div id="step1Response" class="response-box hidden"></div>
        <div class="flex mt-1">
            <span class="label">curl command:</span>
            <span class="code" style="display:inline-block; padding:0.2rem 0.8rem; background:#0d1117; border:1px solid #30363d; border-radius:4px; font-size:0.8rem;">curl -i http://127.0.0.1:8080/admin</span>
        </div>
    </div>

    <!-- Step 2 -->
    <div class="step" id="step2">
        <h2><span class="num">2</span> Server Challenges (401 + Digest Params)</h2>
        <div id="challengeParams" class="param-grid hidden"></div>
        <div class="code" id="challengeRaw"></div>
        <button class="btn btn-secondary" id="step2Btn" disabled>✅ Got it – Continue</button>
    </div>

    <!-- Step 3: Auto compute -->
    <div class="step" id="step3">
        <h2><span class="num">3</span> Compute Digest Response (Auto)</h2>
        <p>Let the server compute the hashes for you.</p>
        <button class="btn btn-secondary" id="step3Btn" disabled>🧮 Compute Hashes</button>
        <div id="hashResults" class="response-box hidden">
            <div class="param-grid">
                <span class="key">HA1 = MD5(username:realm:password)</span>
                <span class="val" id="ha1Val"></span>
                <span class="key">HA2 = MD5(method:uri)</span>
                <span class="val" id="ha2Val"></span>
                <span class="key">response = MD5(HA1:nonce:nc:cnonce:qop:HA2)</span>
                <span class="val" id="responseVal"></span>
            </div>
        </div>
        <div id="computeStatus" class="response-box hidden"></div>
    </div>

    <!-- Manual practice section (Step 3.5) -->
    <div class="step" id="manualSection">
        <h2><span class="num">🧪</span> Try It Yourself – Manual Computation</h2>
        <p>Now <strong>you</strong> compute <code>HA1</code>, <code>HA2</code>, and <code>response</code> using the formulas below.</p>
        <div class="code" style="background:#0d1117; padding:0.8rem; border-radius:5px; margin:0.5rem 0;">
            HA1 = MD5(username + ":" + realm + ":" + password)<br>
            HA2 = MD5(method + ":" + uri)<br>
            response = MD5(HA1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + HA2)
        </div>
        <p><strong>Use these values:</strong></p>
        <div class="param-grid" style="margin:0.5rem 0;">
            <span class="key">Username</span><span class="val">admin</span>
            <span class="key">Password</span><span class="val">password123</span>
            <span class="key">Realm</span><span class="val" id="manualRealm"></span>
            <span class="key">Nonce</span><span class="val" id="manualNonce"></span>
            <span class="key">Method</span><span class="val">GET</span>
            <span class="key">URI</span><span class="val">/admin</span>
            <span class="key">qop</span><span class="val" id="manualQop"></span>
            <span class="key">cnonce</span><span class="val">12345678</span>
            <span class="key">nc</span><span class="val">00000001</span>
        </div>
        <p>Enter your computed values below:</p>
        <div style="display:grid; grid-template-columns:100px 1fr; gap:0.5rem 1rem; margin:0.5rem 0;">
            <label for="userHa1">HA1:</label>
            <input type="text" id="userHa1" placeholder="32-char hex" style="font-family:monospace;">
            <label for="userHa2">HA2:</label>
            <input type="text" id="userHa2" placeholder="32-char hex" style="font-family:monospace;">
            <label for="userResponse">response:</label>
            <input type="text" id="userResponse" placeholder="32-char hex" style="font-family:monospace;">
        </div>
        <button class="btn" id="manualCheckBtn">🔍 Check Answers</button>
        <div id="manualResult" class="response-box hidden"></div>
        <div class="mt-1">
            <button class="btn btn-secondary" id="manualContinueBtn" disabled>✅ Proceed to Step 4</button>
        </div>
    </div>

    <!-- Step 4: Send authenticated request -->
    <div class="step" id="step4">
        <h2><span class="num">4</span> Send Authenticated Request</h2>
        <button class="btn" id="step4Btn" disabled>🔐 Send Authenticated Request</button>
        <div id="step4Response" class="response-box hidden"></div>
        <div class="flex mt-1 hidden" id="step4Curl">
            <span class="label">curl command:</span>
            <span class="code" id="curlCommand" style="display:inline-block; padding:0.2rem 0.8rem; background:#0d1117; border:1px solid #30363d; border-radius:4px; font-size:0.8rem;"></span>
        </div>
    </div>

    <!-- Step 5: Challenge -->
    <div class="step" id="challengeStep">
        <h2><span class="num">5</span> 🎯 Challenge: Prove Your Skills</h2>
        <p>Now it's time to test your understanding. Generate a fresh challenge, compute the digest manually, and submit your answer.</p>
        <button class="btn" id="challengeGenBtn">🎲 Generate Challenge</button>
        <div id="challengeParamsBox" class="param-grid hidden"></div>
        <div id="challengeInputs" class="hidden">
            <p>Use the formulas above and enter your computed values:</p>
            <div style="display:grid; grid-template-columns:100px 1fr; gap:0.5rem 1rem; margin:0.5rem 0;">
                <label for="challengeHa1">HA1:</label>
                <input type="text" id="challengeHa1" placeholder="32-char hex" style="font-family:monospace;">
                <label for="challengeHa2">HA2:</label>
                <input type="text" id="challengeHa2" placeholder="32-char hex" style="font-family:monospace;">
                <label for="challengeResponse">response:</label>
                <input type="text" id="challengeResponse" placeholder="32-char hex" style="font-family:monospace;">
            </div>
            <button class="btn" id="challengeSubmitBtn">🔍 Submit Challenge</button>
            <div id="challengeResult" class="response-box hidden"></div>
        </div>
    </div>

    <!-- Final -->
    <div class="step hidden" id="finalStatus">
        <h2>✅ Authentication Complete!</h2>
        <p id="finalMessage"></p>
    </div>

    <div class="tip"><strong>💡 Tip:</strong> Use <code>echo -n "string" | md5sum</code> in your terminal to compute MD5 hashes manually.</div>
</div>

<script>
    // Global state
    let challenge = null, ha1='', ha2='', responseVal='', nonce, realm, algorithm, qop;
    const cnonce='12345678', nc='00000001';
    let manualVerified = false;
    let challengeNonce = '';

    async function fetchJSON(url, opts={}) { const r=await fetch(url,opts); return r.json(); }

    // Step 1
    document.getElementById('step1Btn').addEventListener('click', async ()=>{
        const div=document.getElementById('step1Response');
        div.classList.remove('hidden');
        try {
            const res=await fetch('/admin');
            const status=res.status, headers=res.headers, body=await res.text();
            div.innerHTML = `
                <div class="label">📤 Request:</div><pre>GET /admin HTTP/1.1\\nHost: ${window.location.host}</pre>
                <div class="label">📥 Response:</div><pre>HTTP/1.1 ${status}\\n${Array.from(headers.entries()).map(([k,v])=>`${k}: ${v}`).join('\\n')}\\n\\n${body}</pre>
                <div class="label">Status: <span class="${status===401?'error':'success'}">${status}</span></div>
                ${status===401?'<p>✅ Correct 401 challenge received.</p>':'<p>❌ Expected 401.</p>'}
            `;
            const ah=headers.get('www-authenticate');
            if(ah && ah.startsWith('Digest')){
                challenge={};
                ah.substring(7).split(',').map(s=>s.trim()).forEach(p=>{
                    const [k,v]=p.split('=');
                    if(k&&v) challenge[k.trim()]=v.trim().replace(/^"|"$/g,'');
                });
                document.getElementById('challengeParams').classList.remove('hidden');
                document.getElementById('challengeParams').innerHTML=Object.entries(challenge).map(([k,v])=>`<span class="key">${k}:</span><span class="val">${v}</span>`).join('');
                document.getElementById('challengeRaw').textContent=ah;
                document.getElementById('step2Btn').disabled=false;
                // Update manual section
                if(challenge.nonce) {
                    document.getElementById('manualRealm').textContent = challenge.realm || 'Admin Area';
                    document.getElementById('manualNonce').textContent = challenge.nonce;
                    document.getElementById('manualQop').textContent = challenge.qop || 'auth';
                }
            }
        } catch(e){ div.innerHTML=`<p class="error">❌ ${e.message}</p>`; }
    });

    document.getElementById('step2Btn').addEventListener('click', ()=>{
        if(!challenge) return;
        nonce=challenge.nonce; realm=challenge.realm||'Admin Area';
        algorithm=challenge.algorithm||'MD5'; qop=challenge.qop||'auth';
        document.getElementById('step3Btn').disabled=false;
        document.getElementById('step2Btn').disabled=true;
        document.getElementById('step3').scrollIntoView({behavior:'smooth'});
    });

    // Step 3: Auto compute
    document.getElementById('step3Btn').addEventListener('click', async ()=>{
        const btn=document.getElementById('step3Btn');
        btn.disabled=true;
        const div=document.getElementById('computeStatus');
        div.classList.remove('hidden');
        div.innerHTML='<p>⏳ Computing...</p>';
        try {
            const url=`/api/compute?username=admin&realm=${encodeURIComponent(realm)}&nonce=${encodeURIComponent(nonce)}&uri=/admin&method=GET&qop=${encodeURIComponent(qop)}&algorithm=${encodeURIComponent(algorithm)}&cnonce=${cnonce}&nc=${nc}`;
            const data=await fetchJSON(url);
            if(data.success){
                ha1=data.ha1; ha2=data.ha2; responseVal=data.response;
                document.getElementById('ha1Val').textContent=ha1;
                document.getElementById('ha2Val').textContent=ha2;
                document.getElementById('responseVal').textContent=responseVal;
                document.getElementById('hashResults').classList.remove('hidden');
                div.innerHTML='<p class="success">✅ Hashes computed.</p>';
                document.getElementById('manualSection').scrollIntoView({behavior:'smooth'});
            } else div.innerHTML=`<p class="error">❌ ${data.message}</p>`;
        } catch(e){ div.innerHTML=`<p class="error">❌ ${e.message}</p>`; }
        btn.disabled=false;
    });

    // Manual check
    document.getElementById('manualCheckBtn').addEventListener('click', async ()=>{
        const ha1Input = document.getElementById('userHa1').value.trim();
        const ha2Input = document.getElementById('userHa2').value.trim();
        const responseInput = document.getElementById('userResponse').value.trim();
        if(!ha1Input || !ha2Input || !responseInput) {
            document.getElementById('manualResult').classList.remove('hidden');
            document.getElementById('manualResult').innerHTML = '<p class="error">Please fill in all three fields.</p>';
            return;
        }
        const payload = {
            username: 'admin',
            realm: realm,
            nonce: nonce,
            uri: '/admin',
            method: 'GET',
            qop: qop,
            algorithm: algorithm,
            cnonce: cnonce,
            nc: nc,
            ha1: ha1Input,
            ha2: ha2Input,
            response: responseInput
        };
        const div = document.getElementById('manualResult');
        div.classList.remove('hidden');
        div.innerHTML = '<p>⏳ Checking...</p>';
        try {
            const res = await fetch('/api/verify_manual', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(payload)
            });
            if (!res.ok) throw new Error(`HTTP error ${res.status}`);
            const data = await res.json();
            let msg = '';
            if (data.all_correct) {
                msg = '<p class="success">✅ All values are correct! You have mastered the computation.</p>';
                document.getElementById('manualContinueBtn').disabled = false;
                manualVerified = true;
            } else {
                msg = '<p class="error">❌ Some values are incorrect. Check the expected values:</p>';
                msg += `<div class="param-grid">
                    <span class="key">Expected HA1</span><span class="val">${data.ha1_expected}</span>
                    <span class="key">Expected HA2</span><span class="val">${data.ha2_expected}</span>
                    <span class="key">Expected response</span><span class="val">${data.response_expected}</span>
                </div>`;
                if (!data.ha1_correct) msg += '<p class="error">HA1 is wrong.</p>';
                if (!data.ha2_correct) msg += '<p class="error">HA2 is wrong.</p>';
                if (!data.response_correct) msg += '<p class="error">response is wrong.</p>';
                document.getElementById('manualContinueBtn').disabled = true;
            }
            div.innerHTML = msg;
        } catch(e) {
            div.innerHTML = `<p class="error">❌ ${e.message}</p>`;
        }
    });

    document.getElementById('manualContinueBtn').addEventListener('click', ()=>{
        if (!manualVerified) return;
        document.getElementById('step4Btn').disabled = false;
        document.getElementById('step4').scrollIntoView({behavior:'smooth'});
    });

    // Step 4: Send authenticated request
    document.getElementById('step4Btn').addEventListener('click', async ()=>{
        const btn = document.getElementById('step4Btn');
        btn.disabled = true;
        const div = document.getElementById('step4Response');
        div.classList.remove('hidden');
        div.innerHTML = '<p>⏳ Sending...</p>';
        const authHeader = `Digest username="admin", realm="${realm}", nonce="${nonce}", uri="/admin", algorithm=${algorithm}, qop=${qop}, nc=${nc}, cnonce="${cnonce}", response="${responseVal}"`;
        document.getElementById('step4Curl').classList.remove('hidden');
        document.getElementById('curlCommand').textContent = `curl -i -H "Authorization: ${authHeader}" http://127.0.0.1:8080/admin`;
        try {
            const res = await fetch('/admin', {headers: {'Authorization': authHeader}});
            const status = res.status, headers = res.headers, body = await res.text();
            div.innerHTML = `
                <div class="label">📤 Request:</div><pre>GET /admin HTTP/1.1\\nHost: ${window.location.host}\\nAuthorization: ${authHeader}</pre>
                <div class="label">📥 Response:</div><pre>HTTP/1.1 ${status}\\n${Array.from(headers.entries()).map(([k,v])=>`${k}: ${v}`).join('\\n')}\\n\\n${body}</pre>
                <div class="label">Status: <span class="${status===200?'success':'error'}">${status}</span></div>
                ${status===200?'<p class="success">✅ Authentication successful!</p>':'<p class="error">❌ Authentication failed.</p>'}
            `;
            // Scroll to challenge
            document.getElementById('challengeStep').scrollIntoView({behavior:'smooth'});
        } catch(e){ div.innerHTML = `<p class="error">❌ ${e.message}</p>`; }
        btn.disabled = false;
    });

    // ========== CHALLENGE SECTION ==========
    document.getElementById('challengeGenBtn').addEventListener('click', async ()=>{
        const btn = document.getElementById('challengeGenBtn');
        btn.disabled = true;
        const div = document.getElementById('challengeResult');
        div.classList.add('hidden');
        try {
            const data = await fetchJSON('/api/challenge');
            if (data.realm && data.nonce) {
                challengeNonce = data.nonce;
                document.getElementById('challengeParamsBox').classList.remove('hidden');
                document.getElementById('challengeParamsBox').innerHTML = `
                    <span class="key">realm</span><span class="val">${data.realm}</span>
                    <span class="key">nonce</span><span class="val">${data.nonce}</span>
                    <span class="key">algorithm</span><span class="val">${data.algorithm}</span>
                    <span class="key">qop</span><span class="val">${data.qop}</span>
                    <span class="key">username</span><span class="val">admin</span>
                    <span class="key">password</span><span class="val">password123</span>
                    <span class="key">method</span><span class="val">GET</span>
                    <span class="key">uri</span><span class="val">/admin</span>
                    <span class="key">cnonce</span><span class="val">12345678</span>
                    <span class="key">nc</span><span class="val">00000001</span>
                `;
                document.getElementById('challengeInputs').classList.remove('hidden');
                // Clear inputs and result
                document.getElementById('challengeHa1').value = '';
                document.getElementById('challengeHa2').value = '';
                document.getElementById('challengeResponse').value = '';
                div.innerHTML = '';
                div.classList.add('hidden');
            }
        } catch(e) {
            div.classList.remove('hidden');
            div.innerHTML = `<p class="error">❌ Failed to generate challenge: ${e.message}</p>`;
        }
        btn.disabled = false;
    });

    document.getElementById('challengeSubmitBtn').addEventListener('click', async ()=>{
        const ha1Input = document.getElementById('challengeHa1').value.trim();
        const ha2Input = document.getElementById('challengeHa2').value.trim();
        const responseInput = document.getElementById('challengeResponse').value.trim();
        const div = document.getElementById('challengeResult');
        if(!ha1Input || !ha2Input || !responseInput) {
            div.classList.remove('hidden');
            div.innerHTML = '<p class="error">Please fill in all three fields.</p>';
            return;
        }
        if(!challengeNonce) {
            div.classList.remove('hidden');
            div.innerHTML = '<p class="error">Please generate a challenge first.</p>';
            return;
        }
        const payload = {
            username: 'admin',
            realm: 'Admin Area',
            nonce: challengeNonce,
            uri: '/admin',
            method: 'GET',
            qop: 'auth',
            algorithm: 'MD5',
            cnonce: '12345678',
            nc: '00000001',
            ha1: ha1Input,
            ha2: ha2Input,
            response: responseInput
        };
        div.classList.remove('hidden');
        div.innerHTML = '<p>⏳ Checking...</p>';
        try {
            const res = await fetch('/api/verify_manual', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(payload)
            });
            if (!res.ok) throw new Error(`HTTP error ${res.status}`);
            const data = await res.json();
            let msg = '';
            if (data.all_correct) {
                msg = `<p class="success">🎉 Challenge complete! You are now a Digest Authentication expert!</p>
                       <div class="flag">🏆 FLAG{you_mastered_digest_auth}</div>`;
                // Also show final message in the final status box
                const final = document.getElementById('finalStatus');
                final.classList.remove('hidden');
                document.getElementById('finalMessage').innerHTML = `<span class="success">🎉 Challenge solved! You have proven your skills.</span>`;
            } else {
                msg = '<p class="error">❌ Some values are incorrect. Check the expected values:</p>';
                msg += `<div class="param-grid">
                    <span class="key">Expected HA1</span><span class="val">${data.ha1_expected}</span>
                    <span class="key">Expected HA2</span><span class="val">${data.ha2_expected}</span>
                    <span class="key">Expected response</span><span class="val">${data.response_expected}</span>
                </div>`;
                if (!data.ha1_correct) msg += '<p class="error">HA1 is wrong.</p>';
                if (!data.ha2_correct) msg += '<p class="error">HA2 is wrong.</p>';
                if (!data.response_correct) msg += '<p class="error">response is wrong.</p>';
            }
            div.innerHTML = msg;
        } catch(e) {
            div.innerHTML = `<p class="error">❌ ${e.message}</p>`;
        }
    });
</script>
</body>
</html>"""

if __name__ == '__main__':
    with socketserver.TCPServer((HOST, PORT), DigestAuthHandler) as httpd:
        print(f"[+] Server: http://{HOST}:{PORT}")
        print(f"[+] UI: http://{HOST}:{PORT}/")
        print(f"[+] Protected: http://{HOST}:{PORT}/admin")
        print(f"[+] Credentials: {USERNAME}:{PASSWORD}")
        print("[+] Press Ctrl+C to stop.")
        print("\n[INFO] Debug logs enabled – check terminal for verification details.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[+] Stopped.")
