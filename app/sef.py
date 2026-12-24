"""RFC 8785 canonical JSON and SEF record digest.

Matches ``phrour_sef`` 1.0.0 so the hub and Go or Rust record producers
compute the same SHA-256 for one SEF record. Only the standard library is used.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def _jcs_number(value: int | float) -> str:
    """Serialize a JSON number as ECMAScript Number::toString (RFC 8785 3.2.2.3)."""
    if isinstance(value, bool):
        raise TypeError("boolean is not a number")
    if isinstance(value, int):
        try:
            number = float(value)
        except OverflowError as exc:
            raise ValueError("integer is outside IEEE 754 double precision") from exc
        if number != value:
            raise ValueError("integer is outside IEEE 754 double precision")
    else:
        number = value
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    if number == 0:
        return "0"
    text = repr(number)
    sign = "-" if text.startswith("-") else ""
    body = text[1:] if sign else text
    if "e" in body:
        mantissa, exponent_text = body.split("e", 1)
        exponent = int(exponent_text)
    else:
        mantissa, exponent = body, 0
    if "." in mantissa:
        whole, fraction = mantissa.split(".", 1)
    else:
        whole, fraction = mantissa, ""
    raw_digits = whole + fraction
    stripped = raw_digits.lstrip("0")
    if not stripped:
        return "0"
    leading_zeros = len(raw_digits) - len(stripped)
    digits = stripped.rstrip("0")
    n = len(whole) + exponent - leading_zeros
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        exponent_value = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "")
        out += "e" + ("+" if exponent_value >= 0 else "-") + str(abs(exponent_value))
    return sign + out


def _jcs_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("lone surrogate in JSON string") from exc
    return json.dumps(value, ensure_ascii=False)


def _jcs_value(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_value(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("object keys must be strings")
        for key in value:
            _jcs_string(key)
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(key) + ":" + _jcs_value(value[key]) for key in keys) + "}"
    raise TypeError(f"unsupported value type: {type(value).__name__}")


def canonical_bytes(document: Any) -> bytes:
    """Serialize a JSON value with RFC 8785 JCS as UTF-8 bytes."""
    return _jcs_value(document).encode("utf-8")


def record_sha256(document: Any) -> str:
    """Return the lowercase hex SHA-256 of the RFC 8785 canonical record bytes."""
    return hashlib.sha256(canonical_bytes(document)).hexdigest()
