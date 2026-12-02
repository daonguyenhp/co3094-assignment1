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

"""HTTP response construction and safe static-file loading."""

import datetime
import mimetypes
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .dictionary import CaseInsensitiveDict

BASE_DIR = Path(__file__).resolve().parents[1]
_REASONS = {
    200: "OK",
    201: "Created",
    202: "Accepted",
    204: "No Content",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Payload Too Large",
    415: "Unsupported Media Type",
    422: "Unprocessable Content",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    501: "Not Implemented",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


class Response:
    def __init__(self, request=None):
        self._content = b""
        self.status_code = None
        self.headers = CaseInsensitiveDict()
        self.url = None
        self.encoding = "utf-8"
        self.history = []
        self.reason = None
        self.cookies = CaseInsensitiveDict()
        self.elapsed = datetime.timedelta(0)
        self.request = request

    @staticmethod
    def get_mime_type(path):
        return mimetypes.guess_type(path)[0] or "application/octet-stream"

    def prepare_content_type(self, mime_type="text/html"):
        """Preserve the framework API: return the trusted content root."""
        main_type, _, sub_type = mime_type.partition("/")
        if not sub_type:
            raise ValueError("invalid MIME type")
        if main_type == "text" and sub_type.lower() == "html":
            root = BASE_DIR / "www"
        elif main_type in ("text", "image", "video", "audio", "application"):
            if main_type == "application" and sub_type.lower() in (
                "javascript",
                "x-javascript",
                "json",
                "octet-stream",
            ):
                root = BASE_DIR / "static"
            else:
                root = BASE_DIR / ("apps" if main_type == "application" else "static")
        else:
            raise ValueError("unsupported MIME type")
        self.headers["Content-Type"] = mime_type
        return str(root)

    @staticmethod
    def _static_file(path, base_dir=None):
        decoded = unquote(urlsplit(path).path)
        if "\x00" in decoded or "\\" in decoded:
            return None
        if decoded.startswith("/static/"):
            root, relative = BASE_DIR / "static", decoded[len("/static/"):]
        elif base_dir is not None:
            root = Path(base_dir).resolve()
            allowed = {
                (BASE_DIR / "www").resolve(),
                (BASE_DIR / "static").resolve(),
                (BASE_DIR / "apps").resolve(),
            }
            if root not in allowed:
                return None
            relative = decoded.lstrip("/")
            if root == (BASE_DIR / "static").resolve() and relative.startswith("static/"):
                relative = relative[len("static/"):]
            if root == (BASE_DIR / "www").resolve() and relative.startswith("www/"):
                relative = relative[len("www/"):]
        elif decoded.startswith("/"):
            root, relative = BASE_DIR / "www", decoded.lstrip("/")
        else:
            return None
        root = root.resolve()
        candidate = (root / relative).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    def build_content(self, path, base_dir=None):
        candidate = self._static_file(path, base_dir)
        if candidate is None:
            return -1, b""
        try:
            content = candidate.read_bytes()
        except OSError:
            return -1, b""
        return len(content), content

    def build_response_header(self, request=None, status_code=200, headers=None,
                              content_length=None):
        body_length = len(self._content) if content_length is None else content_length
        reason = _REASONS.get(status_code, "Error")
        values = {
            "Cache-Control": "no-cache",
            "Content-Type": self.headers.get("Content-Type", "text/html; charset=utf-8"),
            "Content-Length": str(body_length),
            "Date": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%a, %d %b %Y %H:%M:%S GMT"
            ),
            "Connection": "close",
            "Server": "Streaprous/1.0",
        }
        if headers:
            values.update(headers)
        lines = [f"HTTP/1.1 {status_code} {reason}\r\n"]
        lines.extend(f"{key}: {value}\r\n" for key, value in values.items())
        lines.append("\r\n")
        self.status_code, self.reason = status_code, reason
        return "".join(lines).encode("iso-8859-1")

    def build_error(self, status_code, message, headers=None):
        body = message.encode("utf-8")
        self.headers = CaseInsensitiveDict({"Content-Type": "text/plain; charset=utf-8"})
        self._content = body
        return self.build_response_header(
            status_code=status_code, headers=headers
        ) + body

    def build_notfound(self):
        return self.build_error(404, "404 Not Found")

    def build_response(self, request, envelop_content=None):
        """Build a static GET/HEAD response; handlers are dispatched by HttpAdapter."""
        self.request = request
        self.headers = CaseInsensitiveDict()
        if request.method not in ("GET", "HEAD"):
            return self.build_error(405, "405 Method Not Allowed")
        mime_type = self.get_mime_type(request.path)
        try:
            base_dir = self.prepare_content_type(mime_type)
        except ValueError:
            return self.build_notfound()
        content_length, content = self.build_content(request.path, base_dir)
        if content_length < 0:
            return self.build_notfound()
        self._content = content
        header = self.build_response_header(request, content_length=content_length)
        return header + (b"" if request.method == "HEAD" else content)

    def build_handler_response(self, request, content, status_code=200, headers=None):
        if isinstance(content, str):
            content = content.encode("utf-8")
        elif not isinstance(content, bytes):
            raise TypeError("HTTP route must return bytes or str")
        self.request = request
        self.headers = CaseInsensitiveDict({"Content-Type": "text/html; charset=utf-8"})
        self._content = content
        response_headers = self.build_response_header(
            request, status_code=status_code, headers=headers
        )
        return response_headers + (b"" if request.method == "HEAD" else content)
