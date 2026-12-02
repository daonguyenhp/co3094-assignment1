#
# Copyright (C) 2026 pdnguyen of HCMC University of Technology VNU-HCM.
# All rights reserved.
# This file is part of the CO3093/CO3094 course.
#
# StreapRous release
#
# The authors hereby grant to Licensee personal permission to use
# and modify the Licensed Source Code for the sole purpose of studying
# while attending the course
#

"""HTTP/1.x request parsing for the StreApRous adapter."""

import re
from urllib.parse import urlsplit

from .dictionary import CaseInsensitiveDict

MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 1024 * 1024
_TOKEN = re.compile(r"^[!#$%&'*+.^_|~0-9A-Za-z-]+$")


class HTTPParseError(ValueError):
    """A malformed or unsupported request with an HTTP response status."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Request:
    """A single parsed request; instantiate once per connection/request."""

    __attrs__ = ["method", "url", "path", "version", "headers", "body",
                 "cookies", "routes", "hook", "reason", "_raw_headers", "_raw_body"]

    def __init__(self):
        self.method = self.url = self.path = self.version = None
        self.headers = CaseInsensitiveDict()
        self.body = b""
        self.cookies = CaseInsensitiveDict()
        self.routes = {}
        self.hook = None
        self.reason = None
        self._raw_headers = b""
        self._raw_body = b""

    @staticmethod
    def _as_bytes(request):
        if isinstance(request, str):
            return request.encode("iso-8859-1")
        if isinstance(request, (bytes, bytearray, memoryview)):
            return bytes(request)
        raise TypeError("HTTP request must be bytes or str")

    @classmethod
    def expected_message_length(cls, data):
        """Return framed size, or None until the complete header is available."""
        data = cls._as_bytes(data)
        marker = data.find(b"\r\n\r\n")
        if marker < 0:
            if len(data) > MAX_HEADER_BYTES:
                raise HTTPParseError(431, "request headers too large")
            return None
        header_end = marker + 4
        if header_end > MAX_HEADER_BYTES:
            raise HTTPParseError(431, "request headers too large")
        headers = cls._parse_headers(data[:marker])
        if headers.get("transfer-encoding"):
            raise HTTPParseError(501, "Transfer-Encoding is not supported")
        raw_length = headers.get("content-length", "0")
        try:
            length = int(raw_length, 10)
        except (TypeError, ValueError):
            raise HTTPParseError(400, "invalid Content-Length")
        if length < 0:
            raise HTTPParseError(400, "invalid Content-Length")
        if length > MAX_BODY_BYTES:
            raise HTTPParseError(413, "request body too large")
        return header_end + length

    @staticmethod
    def _parse_headers(header_block):
        try:
            text = header_block.decode("iso-8859-1")
        except UnicodeDecodeError:
            raise HTTPParseError(400, "invalid header encoding")
        lines = text.split("\r\n")
        if not lines or not lines[0]:
            raise HTTPParseError(400, "missing request line")
        headers = CaseInsensitiveDict()
        for line in lines[1:]:
            if not line or line[0] in " \t" or ":" not in line:
                raise HTTPParseError(400, "malformed header")
            name, value = line.split(":", 1)
            if not _TOKEN.fullmatch(name):
                raise HTTPParseError(400, "invalid header name")
            value = value.strip(" \t")
            key = name.lower()
            if key in headers:
                if key == "content-length" and headers[key] == value:
                    continue
                raise HTTPParseError(400, "duplicate header")
            headers[key] = value
        return headers

    def extract_request_line(self, request):
        data = self._as_bytes(request)
        line = data.split(b"\r\n", 1)[0]
        try:
            parts = line.decode("ascii").split(" ")
        except UnicodeDecodeError:
            raise HTTPParseError(400, "request line must be ASCII")
        if len(parts) != 3 or not all(parts):
            raise HTTPParseError(400, "malformed request line")
        method, target, version = parts
        if not _TOKEN.fullmatch(method):
            raise HTTPParseError(400, "invalid method")
        if version not in ("HTTP/1.0", "HTTP/1.1"):
            raise HTTPParseError(400, "unsupported HTTP version")
        if not target.startswith("/") or target.startswith("//"):
            raise HTTPParseError(400, "origin-form request target required")
        return method.upper(), target, version

    def prepare_headers(self, request):
        data = self._as_bytes(request)
        marker = data.find(b"\r\n\r\n")
        self.headers = self._parse_headers(data[:marker] if marker >= 0 else data)
        return self.headers

    def fetch_headers_body(self, request):
        data = self._as_bytes(request)
        marker = data.find(b"\r\n\r\n")
        if marker < 0:
            raise HTTPParseError(400, "incomplete headers")
        return data[:marker], data[marker + 4:]

    def prepare(self, request, routes=None):
        data = self._as_bytes(request)
        expected = self.expected_message_length(data)
        if expected is None or len(data) < expected:
            raise HTTPParseError(400, "incomplete request")
        if len(data) != expected:
            raise HTTPParseError(400, "pipelined requests are not supported")
        marker = data.find(b"\r\n\r\n")
        self._raw_headers = data[:marker]
        self._raw_body = data[marker + 4:]
        self.method, self.url, self.version = self.extract_request_line(self._raw_headers)
        self.path = urlsplit(self.url).path or "/"
        if self.path == "/":
            self.path = "/index.html"
        self.headers = self._parse_headers(self._raw_headers)
        if self.version == "HTTP/1.1" and not self.headers.get("host"):
            raise HTTPParseError(400, "Host header required")
        try:
            self.body = self._raw_body.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPParseError(400, "request body must be UTF-8")
        self.cookies = self.prepare_cookies(self.headers.get("cookie", ""))
        self.routes = routes or {}
        self.hook = self.routes.get((self.method, self.path))
        return self

    def prepare_body(self, data=None, files=None, json=None):
        if json is not None:
            import json as json_module
            self.body = json_module.dumps(json).encode("utf-8")
        elif data is not None:
            self.body = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        else:
            self.body = b""
        self.prepare_content_length(self.body)
        return self.body

    def prepare_content_length(self, body):
        self.headers["content-length"] = str(len(body or b""))
        return self.headers["content-length"]

    def prepare_auth(self, auth, url=""):
        self.auth = auth
        return auth

    def prepare_cookies(self, cookies):
        parsed = CaseInsensitiveDict()
        for pair in (cookies or "").split(";"):
            if "=" not in pair:
                continue
            key, value = pair.split("=", 1)
            key = key.strip()
            if key:
                parsed[key] = value.strip()
        return parsed
