"""A strict, bounded XML tree parser for small untrusted configuration files.

Expat builds the tree while every limit is enforced during the parse: input
bytes, element depth, element count, attribute count and length, and the text
of each element and of the whole document. A DOCTYPE is refused unless the
caller names the one it expects, and internal subsets, entity declarations
and external entities are always refused. Expat never fetches a DTD or an
external entity here.

The returned tree holds text for inspection by the caller. Callers must not
store that text: extract the facts they need, and never arguments, environment
values, prompts or file contents.
"""
import xml.parsers.expat as expat
from dataclasses import dataclass, field

MAX_TAG_CHARS = 128
MAX_ATTRIBUTES = 16


class XmlError(ValueError):
    """Malformed XML, or XML that exceeds a bound."""


@dataclass
class Element:
    tag: str
    attrs: dict = field(default_factory=dict)
    text: list = field(default_factory=list)
    children: list = field(default_factory=list)

    @property
    def value(self) -> str:
        return "".join(self.text)

    def child(self, name: str):
        return next((c for c in self.children if c.tag == name), None)

    def children_named(self, name: str) -> list:
        return [c for c in self.children if c.tag == name]

    def has_children(self) -> bool:
        return bool(self.children)


def parse_xml(raw: bytes, *, max_bytes: int, max_depth: int, max_elements: int,
              max_string: int, max_total_text: int, allowed_doctype: str | None = None) -> Element:
    """Parse `raw` into an Element tree, or raise XmlError.

    All bounds are checked while parsing, so a hostile document stops as soon
    as it passes a limit.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise XmlError("XML input must be bytes")
    if len(raw) > max_bytes:
        raise XmlError(f"XML input is larger than {max_bytes} bytes")
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.buffer_text = True
    parser.ordered_attributes = False

    root: Element | None = None
    stack: list[tuple[Element, int]] = []
    counts = {"depth": 0, "elements": 0, "text": 0}

    def doctype(name, system_id, public_id, internal_subset):
        if allowed_doctype is None or name != allowed_doctype or internal_subset:
            raise XmlError("DOCTYPE is not allowed here")

    def entity_decl(*_args):
        raise XmlError("entity declarations are not allowed")

    def external_entity(*_args):
        raise XmlError("external entities are not allowed")

    def start(name, attrs):
        nonlocal root
        counts["depth"] += 1
        if counts["depth"] > max_depth:
            raise XmlError(f"XML nesting is deeper than {max_depth}")
        counts["elements"] += 1
        if counts["elements"] > max_elements:
            raise XmlError(f"XML holds more than {max_elements} elements")
        local = name.rsplit(":", 1)[-1]
        if not local or len(local) > MAX_TAG_CHARS:
            raise XmlError("XML element name is empty or too long")
        if len(attrs) > MAX_ATTRIBUTES:
            raise XmlError(f"XML element holds more than {MAX_ATTRIBUTES} attributes")
        clean_attrs = {}
        for key, value in attrs.items():
            if len(key) > MAX_TAG_CHARS or len(value) > max_string:
                raise XmlError("XML attribute is too long")
            clean_attrs[key.rsplit(":", 1)[-1]] = value
        node = Element(local, clean_attrs)
        if stack:
            stack[-1][0].children.append(node)
        else:
            if root is not None:
                raise XmlError("XML has more than one root element")
            root = node
        stack.append((node, 0))

    def end(_name):
        counts["depth"] -= 1
        stack.pop()

    def text(data):
        if not stack:
            if data.strip():
                raise XmlError("XML has text outside the root element")
            return
        node, length = stack[-1]
        total = length + len(data)
        if total > max_string:
            raise XmlError(f"XML text is longer than {max_string} characters")
        counts["text"] += len(data)
        if counts["text"] > max_total_text:
            raise XmlError(f"XML text is larger than {max_total_text} characters")
        node.text.append(data)
        stack[-1] = (node, total)

    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = entity_decl
    parser.UnparsedEntityDeclHandler = entity_decl
    parser.ExternalEntityRefHandler = external_entity
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    try:
        parser.Parse(raw, True)
    except XmlError:
        raise
    except expat.ExpatError as exc:
        raise XmlError("malformed XML") from exc
    if root is None:
        raise XmlError("XML has no root element")
    return root
