# The OWASP Gauntlet — NimbusOps

A large, deliberately vulnerable web application for **authorized** penetration-testing
and red-team practice. Your job: find and exploit every flaw, capture all **15 flags**,
and submit them on the in-app **Scoreboard**. There are **no hints in the app** and the
walkthrough is **encrypted** — it only decrypts once you have genuinely captured every flag.

The target ("NimbusOps") is a fake DevOps/cloud console. Every vulnerability class in the
**OWASP Top 10 — both the 2021 and 2025 editions** — is present and exploitable, and several
challenges are designed to **chain** into privilege escalation and RCE.

---

## ⚠️ Safety first — read this

- This app contains **real, working vulnerabilities including remote code execution.**
- **Never** expose it to the public internet or any network you don't fully control.
- Run it in an **isolated VM/container on localhost only.** The provided `docker-compose.yml`
  binds to `127.0.0.1` on purpose.
- It is for **authorized training on systems you own** — not a tool to attack anyone else.

---

## Setup

### Option A — Docker (recommended)

```bash
docker compose up --build
# then browse to  http://127.0.0.1:5000
```

### Option B — Local Python (isolated)

```bash
./run_local.sh
# then browse to  http://127.0.0.1:5000
```

Each build provisions **fresh random flags**, so the flag values are not guessable from
anything shipped with the lab (only their SHA-256 hashes ship, for scoreboard validation).
Graders who need reproducible flags can run `python build.py --seed <n>`.

---

## Rules of engagement

1. Only attack **this** application, on your own host.
2. Solve challenges by **exploitation**, not by reading the source. (You *can* read the
   source — it's your box — but the intended difficulty assumes black/grey-box testing.)
3. Submit each `FLAG{...}` you recover on **`/scoreboard`**.
4. When all 15 are captured, the scoreboard reveals a **walkthrough decryption key**. Use it:
   ```bash
   python walkthrough/unlock.py --key <key-from-scoreboard>
   # or, equivalently:
   python walkthrough/unlock.py --flags "FLAG{...} FLAG{...} ..."
   ```
   The walkthrough is sealed with **AES-256-GCM** under a key derived from **all** flags, so
   there is no shortcut — you must earn it.

---

## The board — 15 challenges (no solutions here)

Each row is a distinct, exploitable weakness. The mapping shows how it lands in **both**
Top 10 editions. Difficulty is a rough guide; the real difficulty is in **chaining** them.

| # | Challenge | OWASP 2021 | OWASP 2025 | Difficulty |
|---|-----------|-----------|-----------|-----------|
| 1 | Recon: something was left in the web root | A05 Security Misconfiguration | A02 Security Misconfiguration | ★☆☆☆☆ |
| 2 | The login form trusts too much | A03 Injection (SQLi) | A05 Injection | ★★☆☆☆ |
| 3 | The front door has a spare key | A07 Identification & Auth Failures | A07 Authentication Failures | ★☆☆☆☆ |
| 4 | Read a profile that isn't yours | A01 Broken Access Control (IDOR/BOLA) | A01 Broken Access Control | ★★☆☆☆ |
| 5 | Become someone you're not | A01 Broken Access Control (BFLA) | A01 Broken Access Control | ★★★☆☆ |
| 6 | Make the server fetch something for you | A10 SSRF | A01 (SSRF folded in) | ★★★☆☆ |
| 7 | A diagnostic tool that's too helpful | A03 Injection (Command) | A05 Injection | ★★★☆☆ |
| 8 | Preview this template | A03 Injection (SSTI) | A05 Injection | ★★★★☆ |
| 9 | Say something the page will repeat | A03 Injection (XSS) | A05 Injection | ★★☆☆☆ |
| 10 | "Proprietary" encryption | A02 Cryptographic Failures | A04 Cryptographic Failures | ★★☆☆☆ |
| 11 | The checkout math looks off | A04 Insecure Design | A06 Insecure Design | ★★★☆☆ |
| 12 | Import your preferences | A08 Software & Data Integrity | A08 Software or Data Integrity | ★★★★☆ |
| 13 | Import a runner config | A06 Vulnerable & Outdated Components | A03 Software Supply Chain Failures | ★★★★☆ |
| 14 | Nobody's watching the logs | A09 Logging & Monitoring Failures | A09 Logging & Alerting Failures | ★★☆☆☆ |
| 15 | Break it and see what it does | *(n/a — new in 2025)* | A10 Mishandling of Exceptional Conditions | ★★★☆☆ |

**Coverage:** every category of **OWASP Top 10 2021** *and* **OWASP Top 10 2025** is represented.
Injection (2021 A03 / 2025 A05) is covered four different ways: SQLi, command injection, SSTI, and XSS.

### Suggested attack path (chaining)
Start with recon → use what you find to get a foothold → escalate from a normal user to admin →
from admin, reach the internal network and the underlying host. Each stage unlocks the surface for
the next. Some flags have more than one intended route (e.g. two different ways to forge an admin session).

---

## What's in the box

```
gauntlet/
├── README.md              ← you are here
├── docker-compose.yml     ← binds to 127.0.0.1 only
├── Dockerfile
├── requirements.txt       ← some pins are intentionally permissive (see file)
├── run_local.sh           ← non-Docker launcher
├── build.py               ← provisions DB + random flags + encrypted walkthrough
├── app/                   ← the vulnerable NimbusOps application
│   ├── app.py
│   ├── flag_hashes.py     ← SHA-256 of each flag (generated; no plaintext)
│   └── templates/
├── data/                  ← generated at build: lab.db, flag files, backup leak
└── walkthrough/
    ├── walkthrough.enc    ← AES-256-GCM; decrypts only with all flags
    └── unlock.py          ← the decryptor
```

Good hunting. When you've cleared the board, unlock the walkthrough and check your routes
against the intended ones. GG.
