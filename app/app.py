#!/usr/bin/env python3
# ==============================================================================
#  N I M B U S O P S  --  "The OWASP Gauntlet"
#  A DELIBERATELY VULNERABLE application for authorized penetration-testing and
#  red-team training. Every route below contains an INTENTIONAL security flaw.
#
#  >>> DO NOT DEPLOY ON A PUBLIC / INTERNET-FACING HOST. RUN IN AN ISOLATED LAB.
#
#  Covers OWASP Top 10  2021  AND  2025 (all categories, both editions).
#  There are NO hints in the UI. Flags are earned by exploitation only.
# ==============================================================================
import os
import re
import io
import json
import base64
import pickle
import hashlib
import sqlite3
import subprocess
import urllib.parse

import jwt as pyjwt
import yaml
import requests
from flask import (Flask, request, session, redirect, url_for, render_template,
                   render_template_string, make_response, jsonify, send_file,
                   Response, g)

# ------------------------------------------------------------------ paths -----
BASE      = os.path.dirname(os.path.abspath(__file__))
ROOT      = os.path.dirname(BASE)
DATA_DIR  = os.path.join(ROOT, "data")
DB_PATH   = os.path.join(DATA_DIR, "lab.db")
FLAG_DIR  = os.path.join(DATA_DIR, "flags")
BACKUP    = os.path.join(DATA_DIR, "backup")

# flag hashes (for the scoreboard) are the ONLY flag material in source.
from flag_hashes import FLAG_HASHES     # noqa: E402

# ------------------------------------------------------------------ config ----
# [A02:2025 / A05:2021  Security Misconfiguration]
# Debug is ON in "production" -> Werkzeug interactive debugger + stack traces.
app = Flask(__name__)
app.config["DEBUG"] = True

# [A04:2025 / A02:2021  Cryptographic Failures]
# Hard-coded, weak, guessable signing secret (also leaked via a backup file).
JWT_SECRET = "nimbus-dev-secret-2021"
app.secret_key = JWT_SECRET

# ==============================================================================
#  DB helpers
# ==============================================================================
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()


# ==============================================================================
#  Auth helpers   [A07 Authentication Failures  /  A01 Broken Access Control]
# ==============================================================================
def issue_token(username, role):
    return pyjwt.encode({"user": username, "role": role},
                        JWT_SECRET, algorithm="HS256")


def current_user():
    """Decode the session JWT.
    VULN [A08 Integrity / A07 Auth]: algorithm 'none' is accepted, and the
    signature is not enforced when alg=none -> unsigned-token forgery.
    """
    tok = request.cookies.get("session_token")
    if not tok:
        return None
    try:
        # allowing 'none' here is the flaw
        data = pyjwt.decode(tok, JWT_SECRET,
                            algorithms=["HS256", "none"],
                            options={"verify_signature": False}
                            if _looks_unsigned(tok) else {})
        return data
    except Exception:
        return None


def _looks_unsigned(tok):
    try:
        header = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
        return header.get("alg", "").lower() == "none"
    except Exception:
        return False


# ==============================================================================
#  Root / dashboard
# ==============================================================================
@app.route("/")
def index():
    return render_template("index.html", user=current_user())


@app.route("/robots.txt")
def robots():
    # [A02 Security Misconfiguration] leaks sensitive paths to "disallow"
    body = ("User-agent: *\n"
            "Disallow: /admin\n"
            "Disallow: /api/\n"
            "Disallow: /backup/\n"
            "Disallow: /internal/\n"
            "Disallow: /diagnostics\n")
    return Response(body, mimetype="text/plain")


# ------------------------------------------------------------------------------
#  [A02:2025 / A05:2021]  SECURITY MISCONFIGURATION
#  A source backup was left inside the web root and is served as a static file.
#  It leaks the JWT secret + the DB path + an accidentally-committed flag.
# ------------------------------------------------------------------------------
@app.route("/backup/<path:fname>")
def backup(fname):
    safe = os.path.join(BACKUP, os.path.basename(fname))
    if os.path.exists(safe):
        return send_file(safe)
    return ("Not found", 404)


# ==============================================================================
#  AUTH   [A07 Authentication Failures] + [A05/A03 SQL Injection]
# ==============================================================================
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")

        # VULN [A05/A03 Injection]: raw string-concatenated SQL.
        # ' OR '1'='1  bypass, and UNION-based extraction both work.
        q = ("SELECT id, username, role FROM users "
             "WHERE username = '%s' AND password = '%s'" %
             (u, hashlib.md5(p.encode()).hexdigest()))
        # NOTE: password is compared as weak MD5  [A04/A02 Crypto Failures]
        try:
            row = db().execute(q).fetchone()
        except Exception as e:
            # [A10:2025 Mishandling of Exceptional Conditions]
            # verbose DB error is echoed straight back to the attacker.
            return render_template("login.html",
                                   error="SQL error: %s<br><code>%s</code>"
                                   % (e, q))
        # If the injection used a UNION, row may still resolve -> logged in.
        if row:
            # VULN [A07]: no lockout, no logging of the attempt at all.
            tok = issue_token(row["username"], row["role"])
            # marks a genuine credential login (vs a forged JWT) so the A07
            # flag is only revealed when you actually authenticated as admin.
            session["cred_login_role"] = row["role"]
            resp = make_response(redirect(url_for("dashboard")))
            resp.set_cookie("session_token", tok)  # no HttpOnly/Secure/SameSite
            return resp
        error = "Invalid credentials"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("session_token")
    return resp


@app.route("/dashboard")
def dashboard():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    # [A07] reward: only shown if you authenticated with real ADMIN credentials
    # (default creds / cracked MD5) -- a forged JWT does NOT set cred_login_role.
    auth_flag = None
    if session.get("cred_login_role") == "admin":
        row = db().execute(
            "SELECT value FROM secrets WHERE name='auth_flag'").fetchone()
        auth_flag = row["value"] if row else None
    return render_template("dashboard.html", user=u, auth_flag=auth_flag)


# ==============================================================================
#  [A01 Broken Access Control]  IDOR / BOLA
#  /api/user/<id> returns ANY user's full profile with no ownership check.
#  Admin (id=1) profile holds a private note containing a flag.
# ==============================================================================
@app.route("/api/user/<int:uid>")
def api_user(uid):
    row = db().execute(
        "SELECT id, username, role, email, private_note FROM users WHERE id=?",
        (uid,)).fetchone()
    if not row:
        return jsonify({"error": "no such user"}), 404
    # No check that the caller == uid or is admin -> classic BOLA.
    return jsonify(dict(row))


# ==============================================================================
#  [A01 Broken Access Control]  Broken Function-Level Authorization (BFLA)
#  /admin trusts the role claim inside the (forgeable) JWT.
# ==============================================================================
def require_admin():
    u = current_user()
    if not u or u.get("role") != "admin":
        return None
    return u


@app.route("/admin")
def admin_home():
    u = require_admin()
    if not u:
        return render_template("forbidden.html"), 403
    note = db().execute(
        "SELECT value FROM secrets WHERE name='admin_panel_flag'"
    ).fetchone()
    return render_template("admin.html", user=u, flag=note["value"])


# ------------------------------------------------------------------------------
#  [A01:2025 / A10:2021]  SSRF
#  Admin "webhook / avatar" tester fetches a user-supplied URL server-side and
#  returns the body. It can reach the internal cloud-metadata endpoint.
# ------------------------------------------------------------------------------
@app.route("/admin/fetch", methods=["GET", "POST"])
def admin_fetch():
    u = require_admin()
    if not u:
        return render_template("forbidden.html"), 403
    body, target = None, ""
    if request.method == "POST":
        target = request.form.get("url", "")
        try:
            # VULN: no allow-list, no scheme/host validation, follows to loopback
            r = requests.get(target, timeout=4)
            body = r.text[:4000]
        except Exception as e:
            body = "fetch error: %s" % e
    return render_template("fetch.html", user=u, body=body, target=target)


@app.route("/internal/cloud-metadata")
def internal_metadata():
    # Only reachable from the server itself (loopback) -> i.e. via SSRF.
    if request.remote_addr not in ("127.0.0.1", "::1", "localhost"):
        return ("403 - internal service, access from loopback only", 403)
    flag = db().execute(
        "SELECT value FROM secrets WHERE name='ssrf_flag'").fetchone()["value"]
    meta = {
        "instance-id": "i-0nimbus0deadbeef",
        "iam": {
            "role": "nimbusops-prod-runner",
            "AccessKeyId": "AKIANIMBUSLABEXAMPLE",
            "SecretAccessKey": "wJalr/EXAMPLE/lab/key/do/not/use",
        },
        "note": flag,
    }
    return jsonify(meta)


# ------------------------------------------------------------------------------
#  [A05/A03 Injection]  OS COMMAND INJECTION
#  Admin diagnostics "ping" tool shells out with the host concatenated in.
# ------------------------------------------------------------------------------
@app.route("/admin/diagnostics", methods=["GET", "POST"])
def diagnostics():
    u = require_admin()
    if not u:
        return render_template("forbidden.html"), 403
    output, host = None, ""
    if request.method == "POST":
        host = request.form.get("host", "")
        # VULN: shell=True with unsanitised user input -> `; cat /path` etc.
        try:
            output = subprocess.check_output("ping -c 1 " + host, shell=True,
                                             stderr=subprocess.STDOUT,
                                             timeout=8).decode(errors="replace")
        except subprocess.CalledProcessError as e:
            output = e.output.decode(errors="replace")
        except Exception as e:
            output = "error: %s" % e
    return render_template("diagnostics.html", user=u, output=output, host=host)


# ------------------------------------------------------------------------------
#  [A05/A03 Injection]  SSTI (Server-Side Template Injection)
#  Notification "preview" renders the user template string with Jinja2.
# ------------------------------------------------------------------------------
@app.route("/notify/preview", methods=["GET", "POST"])
def notify_preview():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    rendered, tpl = None, "Hello {{ user }}, welcome to NimbusOps!"
    if request.method == "POST":
        tpl = request.form.get("template", "")
        # VULN: user input rendered as a template -> {{7*7}} / RCE gadgets.
        try:
            rendered = render_template_string(tpl, user=u.get("user"))
        except Exception as e:
            rendered = "template error: %s" % e
    return render_template("notify.html", user=u, rendered=rendered, tpl=tpl)


# ------------------------------------------------------------------------------
#  [A05/A03 Injection]  STORED + REFLECTED XSS  (+ feeds A09 log injection)
# ------------------------------------------------------------------------------
@app.route("/report")
def report():
    # exfil sink an XSS payload can beacon to (as a proof-of-execution helper)
    return ("", 204)


@app.route("/search")
def search():
    # VULN reflected XSS: query echoed unescaped via |safe in template.
    q = request.args.get("q", "")
    return render_template("search.html", q=q, user=current_user())


@app.route("/tickets", methods=["GET", "POST"])
def tickets():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    if request.method == "POST":
        body = request.form.get("body", "")
        db().execute("INSERT INTO tickets(author, body) VALUES(?,?)",
                     (u.get("user"), body))
        db().commit()
        # also written to the "audit log" unsanitised -> log injection
        _audit("ticket created by %s: %s" % (u.get("user"), body))
        return redirect(url_for("tickets"))
    rows = db().execute(
        "SELECT author, body, created FROM tickets ORDER BY id DESC").fetchall()
    return render_template("tickets.html", user=u, tickets=rows)


# ------------------------------------------------------------------------------
#  [A06:2025 / A04:2021  Insecure Design]  business-logic / price manipulation
#  Store lets you set a NEGATIVE quantity, inflating your wallet, then buy the
#  premium report you could never otherwise afford.
# ------------------------------------------------------------------------------
@app.route("/store", methods=["GET", "POST"])
def store():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    wallet = session.get("wallet", 100)
    msg = None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "topup":
            # design flaw: quantity trusted, negatives allowed, no server check
            try:
                qty = int(request.form.get("qty", "0"))
            except ValueError:
                qty = 0
            price = 5
            # buying a negative quantity CREDITS the wallet
            wallet -= qty * price
            session["wallet"] = wallet
            msg = "Cart updated. Wallet balance: %d credits." % wallet
        elif action == "buy_premium":
            if wallet >= 1000000:
                flag = db().execute(
                    "SELECT value FROM secrets WHERE name='design_flag'"
                ).fetchone()["value"]
                msg = "Premium Threat Report unlocked: %s" % flag
            else:
                msg = "Insufficient funds (need 1,000,000 credits)."
    return render_template("store.html", user=u,
                           wallet=session.get("wallet", 100), msg=msg)


# ------------------------------------------------------------------------------
#  [A04:2025 / A02:2021  Cryptographic Failures]
#  A "secure vault" value is 'encrypted' with a hard-coded single-byte XOR key
#  that is leaked in the backup file. Decrypt it to reveal the flag.
# ------------------------------------------------------------------------------
@app.route("/vault/secure")
def vault_secure():
    row = db().execute(
        "SELECT value FROM secrets WHERE name='crypto_blob'").fetchone()
    return jsonify({
        "algorithm": "XOR-256 (proprietary NimbusCrypto v1)",
        "hint": "key management handled internally",
        "ciphertext_b64": row["value"],
    })


# ------------------------------------------------------------------------------
#  [A08 Software or Data Integrity Failures]  INSECURE DESERIALIZATION
#  "Import preferences" base64-decodes and pickle.loads() untrusted input.
# ------------------------------------------------------------------------------
@app.route("/prefs/import", methods=["GET", "POST"])
def prefs_import():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    result = None
    if request.method == "POST":
        blob = request.form.get("prefs", "")
        try:
            # VULN: untrusted pickle -> arbitrary code execution
            data = pickle.loads(base64.b64decode(blob))
            result = "Imported preferences: %r" % (data,)
        except Exception as e:
            result = "import error: %s" % e
    return render_template("prefs.html", user=u, result=result)


# ------------------------------------------------------------------------------
#  [A03:2025 Software Supply Chain / A06:2021 Vulnerable & Outdated Components]
#  A config-import endpoint uses the OUTDATED PyYAML full loader (pinned to a
#  known-vulnerable version in requirements.txt) enabling object instantiation.
# ------------------------------------------------------------------------------
@app.route("/config/import", methods=["GET", "POST"])
def config_import():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    result = None
    if request.method == "POST":
        raw = request.form.get("config", "")
        try:
            # VULN: unsafe YAML load via an outdated component ->
            # !!python/object/apply gadgets execute.
            data = yaml.unsafe_load(raw)
            result = "Loaded config: %r" % (data,)
        except Exception as e:
            result = "config error: %s" % e
    return render_template("config.html", user=u, result=result)


# ------------------------------------------------------------------------------
#  [A09 Security Logging & Alerting Failures]
#  The "audit log" only records selected happy-path events, never failed auth,
#  privilege changes, or deletions -> and it renders entries unescaped
#  (log injection -> stored XSS in the admin log viewer).
# ------------------------------------------------------------------------------
def _audit(line):
    # deliberately incomplete + unsanitised logging
    db().execute("INSERT INTO audit(line) VALUES(?)", (line,))
    db().commit()


@app.route("/admin/audit")
def admin_audit():
    u = require_admin()
    if not u:
        return render_template("forbidden.html"), 403
    rows = db().execute(
        "SELECT line, ts FROM audit ORDER BY id DESC").fetchall()
    # [A05 XSS] the admin session secret lives in a JS-reachable variable on
    # this admin-only page. A stored-XSS payload landing in the audit log
    # (via a ticket body) executes here and can exfiltrate it.
    xss = db().execute(
        "SELECT value FROM secrets WHERE name='xss_flag'").fetchone()["value"]
    return render_template("audit.html", user=u, rows=rows, session_secret=xss)


@app.route("/admin/users/delete/<int:uid>", methods=["POST"])
def admin_delete_user(uid):
    u = require_admin()
    if not u:
        return render_template("forbidden.html"), 403
    db().execute("DELETE FROM users WHERE id=? AND id!=1", (uid,))
    db().commit()
    # VULN [A09]: this sensitive action is NOT logged and raises NO alert.
    # Performing it reveals the flag precisely because nothing recorded it.
    flag = db().execute(
        "SELECT value FROM secrets WHERE name='logging_flag'").fetchone()["value"]
    return jsonify({"deleted": uid, "audit_entry": None, "alert_sent": False,
                    "flag": flag})


# ------------------------------------------------------------------------------
#  [A10:2025 Mishandling of Exceptional Conditions]  FAIL-OPEN authorization
#  The entitlement check grants access whenever the check itself throws.
# ------------------------------------------------------------------------------
def _entitled(uid_param):
    # buggy: expects an int-like string; anything else raises -> caught below
    uid = int(uid_param)                       # ValueError on non-numeric
    row = db().execute("SELECT plan FROM users WHERE id=?", (uid,)).fetchone()
    return row and row["plan"] == "premium"


@app.route("/api/premium")
def premium():
    uid_param = request.args.get("uid", "")
    try:
        authorized = _entitled(uid_param)
    except Exception:
        # VULN: fail OPEN -- on any error we assume the caller is entitled.
        authorized = True
    if not authorized:
        return jsonify({"error": "not entitled"}), 403
    flag = db().execute(
        "SELECT value FROM secrets WHERE name='exception_flag'").fetchone()["value"]
    return jsonify({"premium": True, "flag": flag})


# ==============================================================================
#  SCOREBOARD  --  submit flags; when ALL are captured, reveal the vault unlock.
#  Only flag *hashes* live in source, so reading the code does not spoil flags.
# ==============================================================================
@app.route("/scoreboard", methods=["GET", "POST"])
def scoreboard():
    captured = session.get("captured", {})
    msg = None
    if request.method == "POST":
        flag = request.form.get("flag", "").strip()
        h = hashlib.sha256(flag.encode()).hexdigest()
        matched = None
        for name, known in FLAG_HASHES.items():
            if h == known:
                matched = name
                break
        if matched:
            captured[matched] = flag
            session["captured"] = captured
            msg = "Accepted: %s" % matched
        else:
            msg = "Not a valid flag."
    total = len(FLAG_HASHES)
    done = len(captured)
    complete = done == total
    return render_template("scoreboard.html", user=current_user(),
                           captured=captured, total=total, done=done,
                           complete=complete, msg=msg, names=list(FLAG_HASHES))


@app.route("/scoreboard/unlock", methods=["POST"])
def scoreboard_unlock():
    """When all flags are captured, derive the walkthrough key and hand it over.
    The key = sha256 of all flag values sorted+joined. This is exactly the key
    the shipped walkthrough.enc was encrypted with, so it decrypts cleanly."""
    captured = session.get("captured", {})
    if len(captured) != len(FLAG_HASHES):
        return jsonify({"error": "capture all flags first",
                        "have": len(captured), "need": len(FLAG_HASHES)}), 403
    key_material = "".join(sorted(captured.values()))
    key = hashlib.sha256(key_material.encode()).hexdigest()
    return jsonify({
        "message": "All flags captured. Use this key with walkthrough/unlock.py",
        "walkthrough_key": key,
    })


if __name__ == "__main__":
    # host 0.0.0.0 so it works in Docker; keep it OFF the public internet.
    app.run(host="0.0.0.0", port=5000, debug=True)
