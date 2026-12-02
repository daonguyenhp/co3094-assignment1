#
# Copyright (C) 2026 pdnguyen of HCMC University of Technology VNU-HCM.
# All rights reserved.
# This file is part of the CO3093/CO3094 course,
# and is released under the "MIT License Agreement". Please see the LICENSE
# file that should have been included as part of this package.
#
# StreapRous release
#
# The authors hereby grant to Licensee personal permission to use
# and modify the Licensed Source Code for the sole purpose of studying
# while attending the course
#


"""
app.sampleapp
~~~~~~~~~~~~~~~~~

"""

import json
import http.client
import uuid
from urllib.parse import parse_qs

from daemon import StreapRous
from daemon.httpadapter import http_basic_auth

app = StreapRous()

PEERS = {}
CHANNELS = {}
CONNECTIONS = {}
INBOX = []
CURRENT_USER = {"username": None}
SESSIONS = {}
_MSG_SEQ = {"n": 0}
COOKIE_NAME = "streaprous_user"


def to_json(data):
    return json.dumps(data).encode("utf-8")


def parse_body(body):
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8")
    if not body or body == "anonymous":
        return {}
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        try:
            parsed = parse_qs(body, keep_blank_values=True)
            return {key: (values[-1] if values else "") for key, values in parsed.items()}
        except Exception:
            return None


def cookie_map(headers):
    raw = ""
    if isinstance(headers, dict):
        raw = headers.get("Cookie") or headers.get("cookie") or ""
    result = {}
    for part in str(raw).split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        result[key.strip()] = value.strip()
    return result


def session_username(headers):
    token = cookie_map(headers).get(COOKIE_NAME)
    if token and token in SESSIONS:
        return SESSIONS[token]
    return CURRENT_USER.get("username")


def get_ip(headers, data):
    if isinstance(headers, dict):
        for key in ("X-Observed-Client-IP", "x-observed-client-ip"):
            value = headers.get(key)
            if value:
                return str(value).strip()
    return (data or {}).get("ip") or (data or {}).get("host") or "127.0.0.1"


def channels_view():
    return {name: sorted(members) for name, members in CHANNELS.items()}


def save_message(data):
    msg_id = data.get("msg_id") or str(uuid.uuid4())
    for item in INBOX:
        if item.get("msg_id") == msg_id:
            return item
    _MSG_SEQ["n"] += 1
    message = {
        "id": _MSG_SEQ["n"],
        "msg_id": msg_id,
        "from": data.get("from"),
        "to": data.get("to"),
        "text": data.get("text") or "",
        "channel": data.get("channel") or "",
        "kind": data.get("kind") or "direct",
    }
    INBOX.append(message)
    return message


def send_to_peer(ip, port, payload):
    raw = json.dumps(payload).encode("utf-8")
    conn = http.client.HTTPConnection(str(ip), int(port), timeout=2.0)
    try:
        conn.request(
            "POST",
            "/send-peer",
            body=raw,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(raw)),
            },
        )
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


@app.route('/login', methods=['POST'])
def login(headers="guest", body="anonymous"):
    """
    Handle user login via POST request.

    This route simulates a login process and prints the provided headers and body
    to the console.

    :param headers (str): The request headers or user identifier.
    :param body (str): The request body or login payload.
    """
    print("[SampleApp] Logging in {} to {}".format(headers, body))
    data = parse_body(body)
    if data is None:
        return (400, {}, to_json({"status": "error", "message": "Invalid JSON"}))

    username = (data.get("username") or "").strip()
    password = data.get("password")
    if password is None:
        password = ""
    password = str(password)
    if not username:
        return (400, {}, to_json({"status": "error", "message": "username required"}))
    if not password:
        return (401, {}, to_json({"status": "error", "message": "password required"}))

    token = str(uuid.uuid4())
    SESSIONS[token] = username
    CURRENT_USER["username"] = username
    cookie = "{}={}; Path=/; HttpOnly".format(COOKIE_NAME, token)
    payload = {
        "status": "success",
        "ok": True,
        "username": username,
        "message": "Welcome to the RESTful TCP WebApp",
    }
    return (200, {"Set-Cookie": cookie, "Content-Type": "application/json"}, to_json(payload))


@app.route("/echo", methods=["POST"])
def echo(headers="guest", body="anonymous"):
    print("[SampleApp] received body {}".format(body))

    try:
        message = json.loads(body)
        data = {"received": message }
        # Convert to JSON string
        json_str = json.dumps(data)
        return (json_str.encode("utf-8"))
    except json.JSONDecodeError:
        data = {"error": "Invalid JSON"}
        # Convert to JSON string
        json_str = json.dumps(data)
        return (json_str.encode("utf-8"))


@app.route('/hello', methods=['PUT'])
async def hello(headers, body):
    """
    Handle greeting via PUT request.

    This route prints a greeting message to the console using the provided headers
    and body.

    :param headers (str): The request headers or user identifier.
    :param body (str): The request body or message payload.
    """
    print("[SampleApp] ['PUT'] **ASYNC** Hello in {} to {}".format(headers, body))
    data =  {"id": 1, "name": "Alice", "email": "alice@example.com"}

    # Convert to JSON string
    json_str = json.dumps(data)
    return (json_str.encode("utf-8"))


@app.route("/submit-info", methods=["POST"])
def submit_info(headers="guest", body="anonymous"):
    data = parse_body(body)
    if data is None:
        return to_json({"status": "error", "message": "Invalid JSON"})

    username = (data.get("username") or session_username(headers) or "").strip()
    port = data.get("port") or data.get("listen_port")
    ip = get_ip(headers, data)

    if not username or not port:
        return to_json({"status": "error", "message": "Need username and port"})

    PEERS[username] = {"ip": str(ip), "port": int(port)}
    CURRENT_USER["username"] = username
    return to_json({
        "status": "success",
        "peers": PEERS,
        "channels": channels_view(),
    })


@app.route("/get-list", methods=["GET", "POST"])
def get_list(headers="guest", body="anonymous"):
    return to_json({
        "status": "success",
        "peers": PEERS,
        "channels": channels_view(),
    })


@app.route("/add-list", methods=["POST"])
def add_list(headers="guest", body="anonymous"):
    data = parse_body(body)
    if data is None:
        return to_json({"status": "error", "message": "Invalid JSON"})

    channel = (data.get("channel") or "").strip()
    username = (data.get("username") or session_username(headers) or "").strip()
    if not channel or not username:
        return to_json({"status": "error", "message": "Need channel and username"})

    CHANNELS.setdefault(channel, set()).add(username)
    return to_json({
        "status": "success",
        "channel": channel,
        "members": sorted(CHANNELS[channel]),
        "channels": channels_view(),
    })


@app.route("/connect-peer", methods=["POST"])
def connect_peer(headers="guest", body="anonymous"):
    data = parse_body(body)
    if data is None:
        return to_json({"status": "error", "message": "Invalid JSON"})

    name = (data.get("name") or data.get("username") or data.get("to") or "").strip()
    ip = data.get("ip") or data.get("host")
    port = data.get("port") or data.get("listen_port")
    if not name or not ip or not port:
        return to_json({"status": "error", "message": "Need name, ip, port"})

    CONNECTIONS[name] = {"ip": str(ip), "port": int(port)}
    return to_json({
        "status": "success",
        "peer": name,
        "ip": str(ip),
        "port": int(port),
    })


@app.route("/send-peer", methods=["POST"])
def send_peer(headers="guest", body="anonymous"):
    data = parse_body(body)
    if data is None:
        return to_json({"status": "error", "message": "Invalid JSON"})

    action = data.get("action", "send")

    if action == "pull":
        after_id = int(data.get("after_id") or 0)
        messages = [m for m in INBOX if m["id"] > after_id]
        return to_json({"status": "success", "messages": messages})

    if action == "deliver":
        save_message(data)
        return to_json({"status": "success", "message": "delivered"})

    to_user = (data.get("to") or data.get("username") or data.get("name") or "").strip()
    text = data.get("text") or data.get("message") or ""
    channel = (data.get("channel") or "").strip()
    if not to_user or not text:
        return to_json({"status": "error", "message": "Need to and text"})
    if not channel:
        return to_json({"status": "error", "message": "channel required"})

    endpoint = CONNECTIONS.get(to_user) or PEERS.get(to_user)
    if endpoint is None:
        return to_json({"status": "error", "message": "Peer not connected"})

    me = session_username(headers)
    msg_id = data.get("msg_id") or str(uuid.uuid4())
    payload = {
        "action": "deliver",
        "from": me,
        "to": to_user,
        "text": text,
        "channel": channel,
        "msg_id": msg_id,
        "kind": "direct",
    }
    save_message(payload)
    try:
        status, _ = send_to_peer(endpoint["ip"], endpoint["port"], payload)
    except Exception as exc:
        return to_json({"status": "error", "message": "forward failed: {}".format(exc)})
    if status >= 400:
        return to_json({"status": "error", "message": "remote HTTP {}".format(status)})
    return to_json({"status": "success", "msg_id": msg_id, "to": to_user})


@app.route("/broadcast-peer", methods=["POST"])
def broadcast_peer(headers="guest", body="anonymous"):
    data = parse_body(body)
    if data is None:
        return to_json({"status": "error", "message": "Invalid JSON"})

    channel = (data.get("channel") or "").strip()
    text = data.get("text") or data.get("message") or ""
    if not channel:
        return to_json({"status": "error", "message": "channel required"})
    if not text:
        return to_json({"status": "error", "message": "Need text"})

    msg_id = data.get("msg_id") or str(uuid.uuid4())
    members = set(CHANNELS.get(channel, set()))
    members.update(CONNECTIONS.keys())
    members = sorted(members)
    me = session_username(headers)
    delivered = []

    save_message({
        "from": me,
        "to": None,
        "text": text,
        "channel": channel,
        "msg_id": msg_id,
        "kind": "broadcast",
    })

    for name in members:
        if name == me:
            continue
        endpoint = CONNECTIONS.get(name) or PEERS.get(name)
        if not endpoint:
            continue
        payload = {
            "action": "deliver",
            "from": me,
            "to": name,
            "text": text,
            "channel": channel,
            "msg_id": msg_id,
            "kind": "broadcast",
        }
        try:
            status, _ = send_to_peer(endpoint["ip"], endpoint["port"], payload)
            if status < 400:
                delivered.append(name)
        except Exception:
            continue

    return to_json({
        "status": "success",
        "msg_id": msg_id,
        "delivered": delivered,
    })


@app.route("/protected", methods=["GET"])
@http_basic_auth
def protected(headers, body):
    return b"<!doctype html><html><body><h1>Authenticated StreApRous route</h1></body></html>"


def create_sampleapp(ip, port):
    # Prepare and launch the RESTful application
    app.prepare_address(ip, port)
    app.run()
