#!/usr/bin/env python3
# A fake embedding service for the search tests: Ollama /api/embed, OpenAI /v1/embeddings, TEI /embed (its
# inputs texts or fragments' JSON).
# Each text becomes 8 dims: counts of letter groups, so related words land near. MODE file: ok | slow | 429 | 400.
import sys, json, http.server, time, os
port = int(sys.argv[1]); mode_file = sys.argv[2]; log = sys.argv[3]
def words(x):
    # A fragment (JSON) as the text of its strings.
    if isinstance(x, str): return x
    if isinstance(x, dict): return " ".join(words(v) for v in x.values())
    if isinstance(x, list): return " ".join(words(v) for v in x)
    return ""
def vec(t):
    t = words(t).lower(); v = [0.0]*8
    for c in t:
        if 'a' <= c <= 'z': v[(ord(c)-97) % 8] += 1
    return v if any(v) else [1.0]+[0.0]*7
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0)); body = json.loads(self.rfile.read(n))
        mode = open(mode_file).read().strip() if os.path.exists(mode_file) else 'ok'
        with open(log, 'a') as f: f.write(json.dumps({"path": self.path, "auth": self.headers.get('Authorization'), "body": body})+"\n")
        def send(code, obj, extra=None):
            b = json.dumps(obj).encode(); self.send_response(code)
            self.send_header('Content-Type','application/json'); self.send_header('Content-Length', str(len(b)))
            for k, v in (extra or {}).items(): self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(b)
            except BrokenPipeError:
                pass
        if mode == 'slow': time.sleep(3)
        if mode == '429': return send(429, {"error": "slow down"}, {"Retry-After": "1"})
        if mode == '400': return send(400, {"error": "bad input"})
        if self.path == '/api/embed': return send(200, {"embeddings": [vec(t) for t in body["input"]]})
        if self.path == '/v1/embeddings': return send(200, {"data": [{"index": i, "embedding": vec(t)} for i, t in enumerate(body["input"])]})
        if self.path == '/embed': return send(200, [vec(t) for t in body["inputs"]])
        send(404, {"error": "no route"})
http.server.ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
