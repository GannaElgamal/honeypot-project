from http.server import BaseHTTPRequestHandler, HTTPServer
import requests
import urllib.parse

REAL_SITE = "http://127.0.0.1:80/real_site"
HONEYPOT = "http://127.0.0.1:8081"

PATTERNS = [
    "union", "select", "or 1=1", "--",
    "' or '1'='1",
    "' or 1=1",
    "<script", "javascript:", "onerror"
]


def is_attack(data: str):
    if not data:
        return False

    data = urllib.parse.unquote(data.lower())
    return any(p in data for p in PATTERNS)


class Gateway(BaseHTTPRequestHandler):

    def forward(self, target, body=None):
        url = target + self.path
        headers = dict(self.headers)

        try:
            if self.command == "POST":
                r = requests.post(url, headers=headers, data=body)
            else:
                r = requests.get(url, headers=headers)

            self.send_response(r.status_code)

            for k, v in r.headers.items():
                if k.lower() != "transfer-encoding":
                    self.send_header(k, v)

            self.end_headers()
            self.wfile.write(r.content)

        except Exception as e:
            print("Error:", e)

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)

        data = ""

        for key in query:
            for value in query[key]:
                data += value + " "

        body = None
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            body = self.rfile.read(length)
            data += body.decode(errors="ignore")

        full_data = data.lower()

        if is_attack(full_data):
            print("[HONEYPOT] Attack detected")
            target = HONEYPOT

        elif "admin" in self.path.lower():
            target = HONEYPOT

        else:
            target = REAL_SITE

        self.forward(target, body)


print("[+] Smart Gateway running on http://127.0.0.1:8000")
HTTPServer(("", 8000), Gateway).serve_forever()