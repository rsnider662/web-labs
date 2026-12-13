"""Local teaching shop using the Python standard library."""
import html
import json
import secrets
import sqlite3
import sys
import threading
from contextlib import contextmanager
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server, WSGIRequestHandler

import defences

ROOT = Path(__file__).resolve().parent
SHOP = "http://127.0.0.1:5000"
MAX_BODY = 200_000
SAMPLE_NAMES = ("normal.xml", "doctype.xml", "malformed.xml")
STATUS = {200: "OK", 201: "Created", 303: "See Other", 400: "Bad Request",
          401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
          405: "Method Not Allowed", 413: "Content Too Large", 415: "Unsupported Media Type"}


class LabState:
    def __init__(self, root=ROOT):
        self.root = Path(root)
        self.data = self.root / "data"
        self.data.mkdir(exist_ok=True)
        self.db = self.data / "lab.sqlite3"
        self.sessions = {}
        self.events = []
        self.lock = threading.Lock()
        with self.connect() as db:
            db.executescript("""
              CREATE TABLE IF NOT EXISTS profile(id INTEGER PRIMARY KEY,address TEXT NOT NULL);
              INSERT OR IGNORE INTO profile VALUES(1,'пр-т Ленина, 46');
              CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY,author TEXT,body TEXT);
              CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,order_no TEXT,note TEXT);
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(str(self.db), timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    def record(self, event, **fields):
        with self.lock:
            self.events.append({"event": event, **fields})
            self.events = self.events[-100:]

    def reset(self):
        with self.connect() as db:
            db.execute("UPDATE profile SET address=? WHERE id=1", ("пр-т Ленина, 46",))
            db.execute("DELETE FROM reviews")
            db.execute("DELETE FROM orders")
        with self.lock:
            self.events.clear()


def read_sample(name):
    return (ROOT / "samples" / name).read_text(encoding="utf-8")


def validate_order(root):
    if root.tag != "order" or set(root.attrib) != {"id"}:
        raise ValueError("Order root")
    children = list(root)
    if [e.tag for e in children] != ["item", "note"]:
        raise ValueError("Order children")
    item, note = children
    if set(item.attrib) != {"sku", "quantity"} or item.get("sku") != "USB-01":
        raise ValueError("Item")
    if list(item) or list(note) or note.attrib:
        raise ValueError("Plain values required")
    qty = int(item.get("quantity"))
    number = root.get("id", "")
    value = note.text or ""
    if not 1 <= qty <= 10 or not number.startswith("A-") or len(number) > 30 or len(value) > 1000:
        raise ValueError("Order values")
    return number, value


def page(title, body, user=None):
    who = "Гость" if user is None else ("Анна, покупатель" if user["role"] == "anna" else "Сотрудник поддержки")
    return (f'<!doctype html><html lang="ru"><meta charset="utf-8">'
            f'<title>{html.escape(title)}</title><link rel="stylesheet" href="/static/style.css">'
            '<header><b>Учебный магазин</b><nav><a href="/">Главная</a>'
            '<a href="/profile">CSRF</a><a href="/xss/search">Поиск</a>'
            '<a href="/reviews">Отзывы</a><a href="/xss/preview">Предпросмотр</a>'
            '<a href="/xxe">XML</a><a href="/events">Журнал</a></nav>'
            f'<p class="status">Тестовая роль: {html.escape(who)}</p></header><main>'
            f'<h1>{html.escape(title)}</h1>{body}<footer>Локальный учебный стенд. '
            'Все данные вымышлены. Остановка: Ctrl+C в терминале.</footer></main></html>')


class Shop:
    def __init__(self, state):
        self.state = state

    def __call__(self, env, start):
        def reply(body, code=200, content_type="text/html; charset=utf-8", headers=()):
            data = body.encode("utf-8") if isinstance(body, str) else body
            common = [("Content-Type", content_type), ("Content-Length", str(len(data))),
                      ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                      ("Referrer-Policy", "same-origin")]
            if defences.ENABLE_CSP:
                common.append(("Content-Security-Policy", "default-src 'self'; script-src 'self'; "
                               "style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'"))
            start(f"{code} {STATUS[code]}", common + list(headers))
            return [data]

        if env.get("REMOTE_ADDR") not in {"127.0.0.1", "::1"} or env.get("HTTP_HOST") != "127.0.0.1:5000":
            return reply("Local endpoint only", 403)
        path = env.get("PATH_INFO", "/")
        method = env.get("REQUEST_METHOD", "GET")
        if method not in {"GET", "POST"}:
            return reply("Method not allowed", 405)
        try:
            size = int(env.get("CONTENT_LENGTH") or "0")
        except ValueError:
            return reply("Bad length", 400)
        if not 0 <= size <= MAX_BODY:
            return reply("Тело запроса превышает 200000 байт", 413)
        raw = env["wsgi.input"].read(size) if method == "POST" else b""
        try:
            form = parse_qs(raw.decode("utf-8"), keep_blank_values=True) if env.get("CONTENT_TYPE", "").startswith("application/x-www-form-urlencoded") else {}
            query = parse_qs(env.get("QUERY_STRING", ""), keep_blank_values=True)
        except (UnicodeError, ValueError):
            return reply("Invalid UTF-8", 400)
        get = lambda d, key, default="": d.get(key, [default])[0]
        cookie = SimpleCookie()
        try:
            cookie.load(env.get("HTTP_COOKIE", ""))
        except Exception:
            pass
        sid = cookie.get("lab_session")
        user = self.state.sessions.get(sid.value) if sid else None
        post_origin_ok = env.get("HTTP_ORIGIN") == SHOP

        if path == "/static/style.css" and method == "GET":
            return reply((ROOT / "static/style.css").read_bytes(), content_type="text/css; charset=utf-8")
        if path == "/static/preview.js" and method == "GET":
            return reply((ROOT / "static/preview.js").read_bytes(), content_type="text/javascript; charset=utf-8")
        if path == "/" and method == "GET":
            body = '<p>Работы 6–8: изменение адреса, пользовательский текст и импорт XML.</p>'
            body += '<p class="note">Вход имитируется выбором тестовой роли. Это не реализация аутентификации.</p>'
            for role, label in [("anna", "Войти как Анна"), ("support", "Войти как поддержка")]:
                body += f'<form class="inline" action="/login" method="post"><input type="hidden" name="role" value="{role}"><button>{label}</button></form>'
            if user:
                body += f'<form action="/reset" method="post"><input type="hidden" name="csrf_token" value="{user["csrf"]}"><button>Сбросить только учебные записи</button></form>'
            return reply(page("Лабораторные работы по безопасности", body, user))
        if path == "/login" and method == "POST":
            if not post_origin_ok:
                return reply("Origin rejected", 403)
            role = get(form, "role")
            if role not in {"anna", "support"}:
                return reply("Unknown role", 400)
            token = secrets.token_urlsafe(32)
            self.state.sessions[token] = {"role": role, "csrf": secrets.token_urlsafe(32)}
            return reply("", 303, headers=[("Location", "/"), ("Set-Cookie", f"lab_session={token}; Path=/; HttpOnly; SameSite=Lax")])
        if path == "/xss/search" and method == "GET":
            q = get(query, "q")[:2000]
            body = '<form method="get"><label>Поиск <input name="q" maxlength="2000"></label><button>Найти</button></form>'
            body += f'<p>Вы искали:</p><div id="query" class="result">{defences.render_text(q)}</div>'
            return reply(page("Поиск товара", body, user))
        if path == "/xss/preview" and method == "GET":
            body = '<p>Текст берётся из фрагмента URL после символа #.</p><div id="preview"></div><script src="/static/preview.js" defer></script>'
            return reply(page("Предпросмотр обращения", body, user))
        if user is None:
            return reply(page("Нужен тестовый вход", '<p><a href="/">Выберите роль</a></p>'), 401)
        if path == "/reset" and method == "POST":
            if not post_origin_ok or not defences.check_csrf(user["csrf"], get(form, "csrf_token")):
                return reply("Reset rejected", 403)
            self.state.reset()
            return reply("", 303, headers=[("Location", "/")])
        if path == "/profile" and method == "GET":
            with self.state.connect() as db:
                address = db.execute("SELECT address FROM profile WHERE id=1").fetchone()[0]
            body = f'<p>Адрес в БД: <b id="address">{html.escape(address)}</b></p>'
            body += f'<form action="/profile/address" method="post"><input type="hidden" name="csrf_token" value="{user["csrf"]}"><label>Новый адрес <input name="address" value="пр-т Ленина, 46" maxlength="200" required></label><button>Сохранить адрес</button></form>'
            return reply(page("Адрес доставки", body, user))
        if path == "/profile/address":
            if method != "POST":
                return reply("State changes require POST", 405)
            if user["role"] != "anna":
                return reply("Buyer role required", 403)
            if not post_origin_ok or not defences.check_csrf(user["csrf"], get(form, "csrf_token")):
                self.state.record("ADDRESS_REJECTED", origin=env.get("HTTP_ORIGIN", ""))
                return reply(page("Отказ проверки CSRF", '<p>Адрес не изменён.</p>', user), 403)
            address = get(form, "address")
            if not 1 <= len(address) <= 200:
                return reply("Invalid address", 400)
            with self.state.connect() as db:
                db.execute("UPDATE profile SET address=? WHERE id=1", (address,))
            self.state.record("ADDRESS_CHANGED", origin=env.get("HTTP_ORIGIN", ""))
            return reply("", 303, headers=[("Location", "/profile")])
        if path == "/reviews" and method == "POST":
            if not post_origin_ok or not defences.check_csrf(user["csrf"], get(form, "csrf_token")):
                return reply("Review request rejected", 403)
            body = get(form, "body")
            if not 1 <= len(body) <= 2000:
                return reply("Invalid review", 400)
            with self.state.connect() as db:
                db.execute("INSERT INTO reviews(author,body) VALUES(?,?)", (user["role"], body))
            return reply("", 303, headers=[("Location", "/reviews")])
        if path == "/reviews" and method == "GET":
            body = f'<form method="post"><input type="hidden" name="csrf_token" value="{user["csrf"]}"><label>Обычный текст отзыва<textarea name="body" rows="3" maxlength="2000" required></textarea></label><button>Добавить отзыв</button></form>'
            with self.state.connect() as db:
                reviews = db.execute("SELECT id,author,body FROM reviews ORDER BY id").fetchall()
            for rid, author, review in reviews:
                body += f'<article data-review="{rid}"><b>{html.escape(author)}</b><div class="review-body">{defences.render_text(review)}</div></article>'
            return reply(page("Отзывы покупателей", body, user))
        if path == "/events" and method == "GET":
            with self.state.lock:
                data = list(self.state.events)
            return reply(page("Журнал учебных событий", '<pre id="events">' + html.escape(json.dumps(data, ensure_ascii=False, indent=2)) + '</pre>', user))
        if path.startswith("/samples/") and method == "GET":
            name = path.rsplit("/", 1)[-1]
            if name not in SAMPLE_NAMES:
                return reply("Unknown sample", 404)
            return reply(read_sample(name), content_type="application/xml; charset=utf-8", headers=[("Content-Disposition", f'attachment; filename="{name}"')])
        if path == "/xxe" and method == "GET":
            body = '<p>Тестовые образцы: ' + ' '.join(f'<a href="/samples/{n}">{n}</a>' for n in SAMPLE_NAMES) + '</p>'
            body += '<p>Скопируйте содержимое образца в поле. Импорт принимает обычный XML заказа и отклоняет документы с DOCTYPE.</p>'
            body += f'<form action="/xxe/import" method="post"><input type="hidden" name="csrf_token" value="{user["csrf"]}"><textarea name="xml" rows="10">{html.escape(read_sample("normal.xml"))}</textarea><button>Проверить и импортировать</button></form>'
            with self.state.connect() as db:
                count = db.execute("SELECT count(*) FROM orders").fetchone()[0]
            body += f'<p>Импортировано заказов: <b id="order-count">{count}</b></p>'
            return reply(page("Импорт XML заказа", body, user))
        if path == "/xxe/import" and method == "POST":
            if not post_origin_ok or not defences.check_csrf(user["csrf"], get(form, "csrf_token")):
                return reply("Import request rejected", 403)
            xml = get(form, "xml").encode("utf-8")
            try:
                root = defences.parse_order_xml(xml)
                number, note = validate_order(root)
            except ValueError:
                self.state.record("XML_IMPORT_REJECTED")
                return reply(page("Документ отклонён", '<p>Неверный формат или запрещённая конструкция. БД не изменена.</p>', user), 400)
            with self.state.connect() as db:
                db.execute("INSERT INTO orders(order_no,note) VALUES(?,?)", (number, note))
            self.state.record("XML_IMPORTED", order=number)
            return reply(page("Заказ импортирован", '<p>Примечание:</p><pre id="import-note">' + html.escape(note) + '</pre><a href="/xxe">Назад к импорту</a>', user), 201)
        return reply("Not found", 404)


class QuietHandler(WSGIRequestHandler):
    def log_message(self, fmt, *args):
        pass


def main():
    try:
        state = LabState()
    except (OSError, sqlite3.Error) as exc:
        print("Не удалось открыть учебную БД в папке data: " + str(exc), file=sys.stderr)
        return 1
    try:
        server = make_server("127.0.0.1", 5000, Shop(state), handler_class=QuietHandler)
    except OSError as exc:
        print("Не удалось открыть " + SHOP + ": " + str(exc), file=sys.stderr)
        return 1
    print("Учебный магазин: " + SHOP + "/", flush=True)
    try:
        with server:
            server.serve_forever()
    except KeyboardInterrupt:
        print("\nСервер остановлен.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
