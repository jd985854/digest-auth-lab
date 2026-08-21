

```
## 🧪 Lab Steps – Quick Start

### 1. Start the Server

```bash
python3 server.py
```

Or, if you made `run.sh` executable:

```bash
./run.sh
```

You should see:

```
[+] HTTP Digest Auth Lab running at http://127.0.0.1:8080
[+] Protected endpoint: http://127.0.0.1:8080/admin
[+] Username: admin
[+] Password: password123
[+] Realm: Admin Area
```

---

### 2. Test Without Credentials

```bash
curl -i http://127.0.0.1:8080/admin
```

**Expected:** `401 Unauthorized` with a `WWW-Authenticate: Digest ...` header.

---

### 3. Test With Credentials (curl handles Digest automatically)

```bash
curl -i --digest -u admin:password123 http://127.0.0.1:8080/admin
```

**Expected:** `200 OK` and the admin page.

---

### 4. Use the Python Client (Recommended for manual learning)

```bash
python3 client_digest.py
```

It will:
- Fetch the latest nonce
- Compute HA1, HA2, and the response
- Send the authenticated request
- Show success (200) or failure with debug info

This eliminates copy‑paste errors and shows the exact computed values.

---

### 5. (Optional) Manually Construct the Authorization Header

If you still want to practice with `curl`:

**a) Capture the challenge:**

```bash
curl -i http://127.0.0.1:8080/admin 2>/dev/null | grep -i "www-authenticate"
```

Copy the **nonce** value.

**b) Compute the digest response:**

```bash
# Replace <NONCE> with the actual nonce
NONCE="<copy-paste-nonce-here>"
HA1=$(echo -n "admin:Admin Area:password123" | md5sum | cut -d' ' -f1)
HA2=$(echo -n "GET:/admin" | md5sum | cut -d' ' -f1)
CNONCE="12345678"
NC="00000001"
RESPONSE=$(echo -n "$HA1:$NONCE:$NC:$CNONCE:auth:$HA2" | md5sum | cut -d' ' -f1)
echo "Response: $RESPONSE"
```

**c) Send the manual request:**

```bash
curl -i -H 'Authorization: Digest username="admin", realm="Admin Area", nonce="<NONCE>", uri="/admin", algorithm=MD5, qop=auth, nc=00000001, cnonce="12345678", response="<RESPONSE>"' http://127.0.0.1:8080/admin
```

Replace `<NONCE>` and `<RESPONSE>` with the actual values.

If you get `stale=true`, you waited too long – re‑capture a fresh nonce and try again.

---

### 6. (Optional) Burp Suite Inspection

1. Configure your browser to use Burp as a proxy.
2. Access `http://127.0.0.1:8080/admin`.
3. In Burp, observe:
   - The first `401` response with `WWW-Authenticate: Digest`.
   - The second request with `Authorization: Digest` header.
4. Use Burp’s **Inspector** to view each digest parameter separately.

---

### 7. (Optional) Compare with Basic Authentication

If you have the Basic Auth lab running, compare the two:

- Basic sends `Authorization: Basic <base64>` (credentials in clear).
- Digest sends only a hash and uses a nonce to prevent replay attacks.

---

**Congratulations!** You’ve now explored the complete Digest Authentication flow.

