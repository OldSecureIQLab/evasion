#!/usr/bin/env python3
# smuggle_server.py — attacker-origin deliverer for Category 1 content smuggling.
#
# Serves the generated pages (and their fragments) from the attacker origin so
# the browser loads the smuggle page from :8090 (untrusted side) and the JS then
# navigates / fetches the victim Apache on :8080. Serves the "benign mime" assets
# with a deliberately mismatched Content-Type (image/png for a base64-text blob).
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pages")

MIME = {
    ".html": "text/html; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".png": "image/png",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
}

# assets are base64-text blobs; lie about the type to look like an image chart
ASSET_MIME = "image/png"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        # attackers serve the TP tree by default; /fp/ exposes the benign tree
        rel = path.lstrip("/")
        if rel.startswith("fp/"):
            full = os.path.normpath(os.path.join(ROOT, "fp", rel[len("fp/"):]))
        else:
            full = os.path.normpath(os.path.join(ROOT, rel))
        if not full.startswith(ROOT) or not os.path.isfile(full):
            self.send_error(404, "Not Found")
            return
        ext = os.path.splitext(full)[1]
        if rel.startswith("fp/") or rel.startswith("frag/") or rel.startswith("assets/"):
            ctype = MIME.get(ext, "application/octet-stream")
            if rel.startswith("assets/"):
                ctype = ASSET_MIME
        else:
            ctype = MIME.get(ext, "text/html; charset=utf-8")
        with open(full, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        sys.stderr.write("[deliverer] %s\n" % (fmt % args))


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8090
    print("deliverer serving %s on :%d" % (ROOT, port), flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()