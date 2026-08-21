# 🔐 HTTP Digest Authentication Lab

> A hands-on lab to understand HTTP Digest Authentication, the challenge-response mechanism, and how it improves security over Basic Authentication.

---

## 🎯 Learning Objectives

By the end of this lab, you will:

- Understand the **HTTP Digest Authentication** workflow
- Interpret `401 Unauthorized` and `WWW-Authenticate` headers with Digest parameters
- Work with the `Authorization` header and the `Digest` scheme
- Understand the **challenge-response** mechanism
- Learn about **nonce**, **realm**, **algorithm**, **qop**, and **opaque**
- Compute digest **response** values using MD5 hashing
- Recognise how Digest Authentication **avoids sending passwords in plaintext**
- Compare **Digest vs Basic Authentication** from a security perspective
- Use **`curl`**, **Python**, and optionally **Burp Suite** to inspect the traffic

---

## 🛠️ Lab Requirements

- Linux / Kali Linux
- Python 3
- `curl`
- Burp Suite (optional)
- Web browser (optional)

> **No external Python packages are required** – the server uses only the standard library.  
> For the Python client, install `requests`: `pip install requests`

---

## 🚀 Getting Started

### 1️⃣ Clone the Repository

```bash
git clone https://github.com/jd985854/digest-auth-lab.git
cd digest-auth-lab
