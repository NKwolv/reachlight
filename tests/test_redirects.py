"""Keys and tokens must not follow a redirect to another server."""
import io
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sbomapp.util import _KeepSecretsHome, open_url


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


class Redirects(unittest.TestCase):
    def test_token_stays_with_the_server_it_was_meant_for(self):
        seen = {}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.startswith("/to/"):
                    self.send_response(307)
                    self.send_header("Location", self.path[len("/to/"):])
                    self.end_headers()
                    return
                seen[self.path] = (self.headers.get("Authorization"), self.headers.get("X-Api-Key"))
                self.send_response(200)
                self.end_headers()

        first, a = serve(H)
        second, b = serve(H)
        try:
            for target in (f"{b}/elsewhere", f"{a}/same"):
                req = urllib.request.Request(f"{a}/to/{target}", headers={"Authorization": "Bearer t", "X-Api-Key": "k"})
                with open_url(req, 10):
                    pass
        finally:
            for s in (first, second):
                s.shutdown()
                s.server_close()
        self.assertEqual(seen["/elsewhere"], (None, None))
        self.assertEqual(seen["/same"], ("Bearer t", "k"))

    def test_https_is_never_downgraded(self):
        req = urllib.request.Request("https://registry.example/v2/x")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            _KeepSecretsHome().redirect_request(req, io.BytesIO(), 307, "", {}, "http://registry.example/x")
        caught.exception.close()


if __name__ == "__main__":
    unittest.main()
