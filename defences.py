"""Защита форм, HTML-вывода и импорта учебного магазина."""
from html import escape
from secrets import compare_digest
from xml.etree import ElementTree

ENABLE_CSP = True


def check_csrf(expected_token, received_token):
    return bool(received_token) and compare_digest(
        expected_token.encode("utf-8"), received_token.encode("utf-8")
    )


def render_text(value):
    return escape(str(value), quote=True)


class OrderTreeBuilder(ElementTree.TreeBuilder):
    def doctype(self, name, public_id, system_id):
        raise ValueError("DOCTYPE is not allowed")


def parse_order_xml(raw):
    parser = ElementTree.XMLParser(target=OrderTreeBuilder(), encoding="utf-8")
    try:
        return ElementTree.fromstring(raw, parser=parser)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid order XML") from exc
