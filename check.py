import io
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode

from app import LabState, Shop, SHOP, MAX_BODY, read_sample

MARKUP_TEXT = '<img alt="Учебная иллюстрация">'



class Browser:
    """Minimal WSGI client, not a real browser and not a SameSite simulator."""
    def __init__(self, app):
        self.app = app
        self.cookie = ""

    def request(self, path, method="GET", data=None, origin=SHOP, cookie=True, host="127.0.0.1:5000"):
        path, _, query = path.partition("?")
        raw = urlencode(data or {}).encode("utf-8") if data is not None else b""
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query,
               "CONTENT_TYPE": "application/x-www-form-urlencoded", "CONTENT_LENGTH": str(len(raw)),
               "HTTP_HOST": host, "HTTP_ORIGIN": origin, "REMOTE_ADDR": "127.0.0.1",
               "wsgi.input": io.BytesIO(raw), "HTTP_COOKIE": self.cookie if cookie else ""}
        result = {}
        def start(status, headers):
            result.update(code=int(status.split()[0]), headers=dict(headers))
        body = b"".join(self.app(env, start)).decode("utf-8")
        if "Set-Cookie" in result["headers"]:
            self.cookie = result["headers"]["Set-Cookie"].split(";", 1)[0]
        return result["code"], body, result["headers"]


class Probe(HTMLParser):
    def __init__(self, body):
        super().__init__(convert_charrefs=True)
        self.images = []
        self.feed(body)
    def handle_starttag(self, tag, attrs):
        if tag == "img":
            self.images.append(dict(attrs))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="web-lab-check-")
        self.state = LabState(Path(self.tmp.name))
        self.app = Shop(self.state)
        self.client = Browser(self.app)
        self.client.request("/login", "POST", {"role": "anna"})
        self.user = next(iter(self.state.sessions.values()))
        self.token = self.user["csrf"]
    def tearDown(self):
        self.tmp.cleanup()
    def address(self):
        with self.state.connect() as db:
            return db.execute("SELECT address FROM profile WHERE id=1").fetchone()[0]
    def count(self):
        with self.state.connect() as db:
            return db.execute("SELECT count(*) FROM orders").fetchone()[0]


class CSRF(Base):
    def test_valid_token_changes_address(self):
        code, _, _ = self.client.request("/profile/address", "POST", {"address": "TEST-OK", "csrf_token": self.token})
        self.assertEqual(code, 303)
        self.assertEqual(self.address(), "TEST-OK")
    def test_missing_token_rejected_and_state_unchanged(self):
        before = self.address()
        code, _, _ = self.client.request("/profile/address", "POST", {"address": "OTHER-ADDRESS"})
        self.assertEqual(code, 403)
        self.assertEqual(self.address(), before)
    def test_unexpected_origin_rejected(self):
        before = self.address()
        code, _, _ = self.client.request(
            "/profile/address", "POST", {"address": "OTHER-ADDRESS", "csrf_token": self.token}, origin="null"
        )
        self.assertEqual(code, 403)
        self.assertEqual(self.address(), before)
    def test_wrong_token_rejected(self):
        before = self.address()
        code, _, _ = self.client.request("/profile/address", "POST", {"address": "OTHER-ADDRESS", "csrf_token": "чужой"})
        self.assertEqual(code, 403)
        self.assertEqual(self.address(), before)
    def test_other_session_token_rejected(self):
        other = Browser(self.app)
        other.request("/login", "POST", {"role": "anna"})
        code, _, _ = other.request("/profile/address", "POST", {"address": "OTHER-ADDRESS", "csrf_token": self.token})
        self.assertEqual(code, 403)
    def test_no_session_rejected(self):
        before = self.address()
        code, _, _ = self.client.request("/profile/address", "POST", {"address": "OTHER-ADDRESS", "csrf_token": self.token}, cookie=False)
        self.assertEqual(code, 401)
        self.assertEqual(self.address(), before)
    def test_get_cannot_change_state(self):
        before = self.address()
        code, _, _ = self.client.request("/profile/address?address=OTHER-ADDRESS")
        self.assertEqual(code, 405)
        self.assertEqual(self.address(), before)


class XSS(Base):
    def test_search_keeps_marker_as_text(self):
        code, body, _ = self.client.request("/xss/search?" + urlencode({"q": MARKUP_TEXT}))
        self.assertEqual(code, 200)
        self.assertEqual(Probe(body).images, [])
        self.assertIn("&lt;img", body)
    def test_stored_review_safe_for_other_role(self):
        self.client.request("/reviews", "POST", {"body": MARKUP_TEXT, "csrf_token": self.token})
        support = Browser(self.app)
        support.request("/login", "POST", {"role": "support"})
        code, body, _ = support.request("/reviews")
        self.assertEqual(code, 200)
        self.assertEqual(Probe(body).images, [])
        self.assertIn("&lt;img", body)
    def test_normal_characters_preserved(self):
        text = 'Кабель & адаптер "USB"'
        _, body, _ = self.client.request("/xss/search?" + urlencode({"q": text}))
        import html
        self.assertIn(html.escape(text, quote=True), body)


class XXE(Base):
    def post_xml(self, xml):
        return self.client.request("/xxe/import", "POST", {"xml": xml, "csrf_token": self.token})
    def test_normal_order_works(self):
        code, body, _ = self.post_xml(read_sample("normal.xml"))
        self.assertEqual(code, 201)
        self.assertIn("Кабель &amp; адаптер", body)
        self.assertEqual(self.count(), 1)
    def test_doctype_rejected(self):
        code, _, _ = self.post_xml(read_sample("doctype.xml"))
        self.assertEqual(code, 400)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.state.events, [{"event": "XML_IMPORT_REJECTED"}])
    def test_doctype_word_in_comment_allowed(self):
        xml = read_sample("normal.xml").replace("<order", "<!-- <!DOCTYPE order> -->\n<order", 1)
        code, _, _ = self.post_xml(xml)
        self.assertEqual(code, 201)
        self.assertEqual(self.count(), 1)
    def test_malformed_xml_rejected(self):
        code, _, _ = self.post_xml(read_sample("malformed.xml"))
        self.assertEqual(code, 400)
        self.assertEqual(self.count(), 0)
    def test_body_limit(self):
        code, _, _ = self.post_xml("X" * (MAX_BODY + 1))
        self.assertEqual(code, 413)
        self.assertEqual(self.count(), 0)


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else "all" if len(sys.argv) == 1 else ""
    suites = {"csrf": [CSRF], "xss": [XSS], "xxe": [XXE], "all": [CSRF, XSS, XXE]}
    if mode not in suites:
        print("Usage: python3 check.py [csrf|xss|xxe|all]")
        sys.exit(2)
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in suites[mode])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
