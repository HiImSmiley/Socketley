# Upstream identity providers for a test, all on one port: lib_upstream_mock.py <port> [<apple public key pem>]
#
#   /oidc/...     an OpenID provider as Google's or any oidc:<name> is: discovery, JWK Set, authorize, token
#   /apple/...    the same as Apple answers: response_mode=form_post (a page posting the code back), its client
#                 secret an ES256 JWT of the team checked against the public key given, the name posted as `user`
#   /github/...   GitHub's OAuth app: /login/oauth/authorize|access_token, /api/v3/user and /user/emails
#   /discord/...  Discord's: /oauth2/authorize|token, /users/@me
#   /steam/...    Steam's OpenID 2.0: /openid/login (checkid_setup and check_authentication)
#
# Who signs in next, and what goes wrong, is set by POST /control with a JSON object (merged into what is set):
#   sub, email, email_verified, name, username   the person
#   fault        one of: nonce, aud, iss, expired, sig, kid, iat_old, auth_time_old, no_auth_time, state, code_twice
#   rotate       true: a new signing key, under a new kid, from now on
# GET /control answers the last authorize request each provider saw, and counts, as JSON.
import base64, hashlib, html, json, os, secrets, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

PORT = int(sys.argv[1])
APPLE_PUB = None
if len(sys.argv) > 2:
    APPLE_PUB = serialization.load_pem_public_key(open(sys.argv[2], "rb").read())
BASE = "http://127.0.0.1:%d" % PORT
LOCK = threading.Lock()

STATE = {"sub": "u-1", "email": "", "email_verified": True, "name": "", "username": "", "fault": ""}
SEEN = {}          # provider -> the last authorize query
CODES = {}         # code -> what it was given for
COUNTS = {"token": 0, "jwks": 0, "discovery": 0, "check": 0}
STEAM_NONCES = set()


def new_key():
    k = ec.generate_private_key(ec.SECP256R1())
    return k, "kid-" + secrets.token_hex(4)


KEY, KID = new_key()
OLD_KEYS = []


def jwk(k, kid):
    n = k.public_key().public_numbers()
    b = lambda i: base64.urlsafe_b64encode(i.to_bytes(32, "big")).rstrip(b"=").decode()
    return {"kty": "EC", "crv": "P-256", "x": b(n.x), "y": b(n.y), "kid": kid, "alg": "ES256", "use": "sig"}


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, status, body=b"", ctype="application/json", headers=()):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, to):
        self.send(302, b"", "text/plain", [("Location", to)])

    def form(self):
        n = int(self.headers.get("content-length", 0) or 0)
        raw = self.rfile.read(n).decode() if n else ""
        return dict(urllib.parse.parse_qsl(raw, keep_blank_values=True))

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        body = self.form() if method == "POST" else {}
        p = u.path
        if p == "/control":
            if method == "POST":
                with LOCK:
                    global KEY, KID
                    upd = json.loads(body.get("json", "{}"))
                    if upd.pop("rotate", False):
                        OLD_KEYS.append((KEY, KID))
                        KEY, KID = new_key()
                    STATE.update(upd)
                return self.send(200, STATE)
            return self.send(200, {"seen": SEEN, "counts": COUNTS, "kid": KID})
        for prov in ("oidc", "apple"):
            if p.startswith("/" + prov + "/") or p == "/" + prov:
                return self.oidc(prov, method, p[len(prov) + 1:], q, body)
        if p.startswith("/github/"):
            return self.oauth("github", method, p[len("/github"):], q, body)
        if p.startswith("/discord/"):
            return self.oauth("discord", method, p[len("/discord"):], q, body)
        if p.startswith("/steam/"):
            return self.steam(method, p[len("/steam"):], q, body)
        self.send(404, {"error": "not_found"})

    # ── OpenID Connect ──

    def oidc(self, prov, method, p, q, body):
        iss = BASE + "/" + prov
        if p == "/.well-known/openid-configuration":
            COUNTS["discovery"] += 1
            return self.send(200, {"issuer": iss, "authorization_endpoint": iss + "/authorize",
                                   "token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks",
                                   "response_types_supported": ["code"], "subject_types_supported": ["public"],
                                   "id_token_signing_alg_values_supported": ["ES256"]})
        if p == "/jwks":
            COUNTS["jwks"] += 1
            with LOCK:
                keys = [jwk(KEY, KID)]
            return self.send(200, {"keys": keys})
        if p == "/authorize":
            SEEN[prov] = q
            code = secrets.token_urlsafe(16)
            with LOCK:
                CODES[code] = {"prov": prov, "q": q, "who": dict(STATE), "used": False, "at": time.time()}
            state = q.get("state", "")
            if STATE.get("fault") == "state":
                state = "0." + "ab" * 16
            if q.get("response_mode") == "form_post":
                fields = {"code": code, "state": state}
                if STATE.get("name"):
                    first, _, last = STATE["name"].partition(" ")
                    fields["user"] = json.dumps({"name": {"firstName": first, "lastName": last}, "email": STATE["email"]})
                inputs = "".join('<input type="hidden" name="%s" value="%s">' % (html.escape(k), html.escape(v))
                                 for k, v in fields.items())
                page = ('<!doctype html><form id="f" method="post" action="%s">%s</form>'
                        '<script>document.getElementById("f").submit()</script>') % (html.escape(q["redirect_uri"]), inputs)
                return self.send(200, page, "text/html")
            sep = "&" if "?" in q["redirect_uri"] else "?"
            return self.redirect(q["redirect_uri"] + sep + urllib.parse.urlencode({"code": code, "state": state, "iss": iss}))
        if p == "/token" and method == "POST":
            COUNTS["token"] += 1
            c = CODES.get(body.get("code", ""))
            if not c or c["prov"] != prov:
                return self.send(400, {"error": "invalid_grant"})
            if c["used"]:
                return self.send(400, {"error": "invalid_grant", "error_description": "code used"})
            c["used"] = True
            aq = c["q"]
            if body.get("redirect_uri") != aq.get("redirect_uri") or body.get("client_id") != aq.get("client_id"):
                return self.send(400, {"error": "invalid_grant"})
            if prov == "apple":
                try:
                    # Apple's audience is its issuer, this mock's own here.
                    secret = jwt.decode(body.get("client_secret", ""), APPLE_PUB, algorithms=["ES256"], audience=iss)
                    if secret["sub"] != aq["client_id"]:
                        raise ValueError("sub")
                except Exception as e:
                    return self.send(401, {"error": "invalid_client", "error_description": str(e)})
            elif body.get("client_secret") != "oidc-secret":
                return self.send(401, {"error": "invalid_client"})
            if aq.get("code_challenge"):
                v = body.get("code_verifier", "")
                if b64u(hashlib.sha256(v.encode()).digest()) != aq["code_challenge"]:
                    return self.send(400, {"error": "invalid_grant", "error_description": "pkce"})
            who, fault, now = c["who"], c["who"].get("fault", ""), int(time.time())
            claims = {"iss": iss, "aud": aq["client_id"], "sub": who["sub"], "iat": now, "exp": now + 600,
                      "nonce": aq.get("nonce", ""), "auth_time": now}
            if who.get("email"):
                claims["email"] = who["email"]
                if who.get("email_verified") is not None:
                    claims["email_verified"] = who["email_verified"] if prov != "apple" else ("true" if who["email_verified"] else "false")
            if who.get("name") and prov != "apple":
                claims["name"] = who["name"]
            key, kid = KEY, KID
            if fault == "nonce": claims["nonce"] = "another"
            if fault == "aud": claims["aud"] = "someone-else"
            if fault == "iss": claims["iss"] = BASE + "/other"
            if fault == "expired": claims["exp"] = now - 3600; claims["iat"] = now - 4000
            if fault == "iat_old": claims["iat"] = now - 3600
            if fault == "auth_time_old": claims["auth_time"] = now - 3600
            if fault == "no_auth_time": claims.pop("auth_time")
            if fault == "sig": key = ec.generate_private_key(ec.SECP256R1())
            if fault == "kid": kid = "kid-unknown"
            pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            tok = jwt.encode(claims, pem, algorithm="ES256", headers={"kid": kid})
            return self.send(200, {"access_token": secrets.token_urlsafe(16), "token_type": "Bearer", "expires_in": 3600,
                                   "id_token": tok})
        self.send(404, {"error": "not_found"})

    # ── GitHub and Discord ──

    def oauth(self, prov, method, p, q, body):
        authorize = "/login/oauth/authorize" if prov == "github" else "/oauth2/authorize"
        token = "/login/oauth/access_token" if prov == "github" else "/oauth2/token"
        if p == authorize:
            SEEN[prov] = q
            code = secrets.token_urlsafe(16)
            with LOCK:
                CODES[code] = {"prov": prov, "q": q, "who": dict(STATE), "used": False}
            return self.redirect(q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q.get("state", "")}))
        if p == token and method == "POST":
            COUNTS["token"] += 1
            c = CODES.get(body.get("code", ""))
            if not c or c["prov"] != prov or c["used"] or body.get("client_secret") != prov + "-secret":
                return self.send(200 if prov == "github" else 400, {"error": "bad_verification_code"})
            c["used"] = True
            if c["q"].get("code_challenge"):
                if b64u(hashlib.sha256(body.get("code_verifier", "").encode()).digest()) != c["q"]["code_challenge"]:
                    return self.send(200, {"error": "bad_verification_code"})
            tok = "at-" + secrets.token_hex(8)
            with LOCK:
                CODES[tok] = {"prov": prov, "who": c["who"], "access": True}
            return self.send(200, {"access_token": tok, "token_type": "bearer", "scope": c["q"].get("scope", "")})
        auth = self.headers.get("Authorization", "")
        c = CODES.get(auth[len("Bearer "):]) if auth.startswith("Bearer ") else None
        if not c or not c.get("access") or c["prov"] != prov:
            return self.send(401, {"message": "Bad credentials"})
        who = c["who"]
        if prov == "github" and p == "/api/v3/user":
            return self.send(200, {"id": int(who["sub"]), "login": who.get("username") or "octo", "name": who.get("name") or None,
                                   "email": None})
        if prov == "github" and p == "/api/v3/user/emails":
            out = []
            if who.get("email"):
                out.append({"email": who["email"], "primary": True, "verified": bool(who.get("email_verified"))})
            return self.send(200, out)
        if prov == "discord" and p == "/users/@me":
            return self.send(200, {"id": who["sub"], "username": who.get("username") or "nelly",
                                   "global_name": who.get("name") or None, "email": who.get("email") or None,
                                   "verified": bool(who.get("email_verified"))})
        self.send(404, {"message": "Not Found"})

    # ── Steam: OpenID 2.0 ──

    def steam(self, method, p, q, body):
        if p != "/openid/login":
            return self.send(404, {})
        a = q if method == "GET" else body
        if a.get("openid.mode") == "checkid_setup":
            SEEN["steam"] = q
            ep = BASE + "/steam/openid/login"
            claimed = BASE + "/steam/openid/id/" + STATE["sub"]
            nonce = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + secrets.token_hex(4)
            STEAM_NONCES.add(nonce)
            ans = {"openid.ns": "http://specs.openid.net/auth/2.0", "openid.mode": "id_res", "openid.op_endpoint": ep,
                   "openid.claimed_id": claimed, "openid.identity": claimed, "openid.return_to": a["openid.return_to"],
                   "openid.response_nonce": nonce, "openid.assoc_handle": "1234567890",
                   "openid.signed": "signed,op_endpoint,claimed_id,identity,return_to,response_nonce,assoc_handle",
                   "openid.sig": b64u(secrets.token_bytes(20))}
            if STATE.get("fault") == "steam_forged":
                ans["openid.response_nonce"] = "forged"
            sep = "&" if "?" in a["openid.return_to"] else "?"
            return self.redirect(a["openid.return_to"] + sep + urllib.parse.urlencode(ans))
        if a.get("openid.mode") == "check_authentication":
            COUNTS["check"] += 1
            n = a.get("openid.response_nonce", "")
            valid = n in STEAM_NONCES
            STEAM_NONCES.discard(n)
            return self.send(200, "ns:http://specs.openid.net/auth/2.0\nis_valid:%s\n" % ("true" if valid else "false"),
                             "text/plain")
        self.send(400, {})


ThreadingHTTPServer.daemon_threads = True
ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
