# 🔐 HTTP Digest Authentication Lab – Interactive + Challenge

> A hands‑on lab to learn HTTP Digest Authentication through an interactive UI and a final challenge task.

---

## 🎯 Learning Objectives

- Understand the Digest Authentication workflow (challenge‑response)
- See `401 Unauthorized` and `WWW-Authenticate` headers in action
- Compute `HA1`, `HA2`, and the final `response` hash using MD5
- Learn about `nonce`, `realm`, `qop`, and other parameters
- **Practice manually** by entering your own computed hashes and getting instant feedback
- **Solve a final challenge** – generate a fresh nonce and compute the digest on your own to earn a flag
- Compare Digest vs Basic Authentication
- Test with `curl` in the terminal

---

## 🛠️ Requirements

- Linux / Kali / macOS / Windows (with Python 3)
- Python 3.6+
- `curl` (optional, for terminal testing)
- A modern web browser

> No external Python packages required – only the standard library.

---

## 🚀 Quick Start

1. **Clone or download** this repository.
2. **Start the server:**
   ```bash
   python3 server.py ``` 
3. **Open your browser at: http://127.0.0.1:8080
4. **Follow the 4-step interactive guide – it walks you through the entire handshake.
5. **Complete the challenge – generate a fresh nonce, compute HA1, HA2, and response manually, and submit to get your flag.

🧪 Features
Interactive UI

    Step 1: Send a request without credentials – see the 401 challenge.

    Step 2: Inspect the WWW-Authenticate header and its parameters.

    Step 3: Auto‑compute the hashes with one click.

    Step 4: Send the authenticated request and get the protected admin page.

Manual Practice Section

    After the auto‑compute, a “Try It Yourself” section appears.

    It shows the challenge parameters and formulas.

    You manually compute HA1, HA2, and response using your own tools.

    Enter your results and get instant feedback – correct values let you proceed.

Challenge (Step 5)

    Final test – generate a fresh, unique nonce.

    Using the formulas, compute HA1, HA2, and response on your own.

    Submit your answers – if correct, you earn a FLAG{you_mastered_digest_auth}.

    This turns the lab into a practical, hands‑on exercise.

🔐 Credentials

    Username: admin

    Password: password123

💻 Terminal Testing

You can also test with curl directly:
bash

# Automatic digest handling
curl -i --digest -u admin:password123 http://127.0.0.1:8080/admin

# Manually constructed header (use the nonce from the UI)
curl -i -H "Authorization: Digest username=\"admin\", realm=\"Admin Area\", nonce=\"<NONCE>\", uri=\"/admin\", algorithm=MD5, qop=auth, nc=00000001, cnonce=\"12345678\", response=\"<RESPONSE>\"" http://127.0.0.1:8080/admin

📚 What I Learned

    How Digest Authentication avoids sending passwords in plaintext.

    How nonces prevent replay attacks.

    How the response is computed from HA1, HA2, and other parameters.

    How to inspect HTTP headers and use curl with --digest.

    How to manually compute and verify the hashes.

    How to apply that knowledge to solve a challenge.

⚠️ Disclaimer

This project is strictly for educational and authorised security testing purposes.
The server runs locally on 127.0.0.1 with dummy credentials.
Do not use these techniques against systems without explicit permission.
👨💻 Author

John Daniel – Cybersecurity Student, eJPT Certified
