import json
import os
import queue
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime
from pathlib import Path

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_file, stream_with_context
from flask_sock import Sock
from werkzeug.serving import make_server

import acme_ssl

app = Flask(__name__)
sock = Sock(app)

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
META_FILE = UPLOAD_DIR / ".meta.json"

VIDEO_MIME_TYPES = {
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".ogv": "video/ogg",
    ".mov": "video/quicktime",
    ".mkv": "video/x-matroska",
    ".avi": "video/x-msvideo",
    ".flv": "video/x-flv",
    ".wmv": "video/x-ms-wmv",
    ".3gp": "video/3gpp",
    ".ts": "video/mp2t",
}

ALLOWED_EXTENSIONS = set(VIDEO_MIME_TYPES.keys())
CHUNK_SIZE = 1024 * 1024  # 1 MB chunks for low-RAM VPS streaming

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "0"))
if MAX_UPLOAD_MB > 0:
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

META_LOCK = threading.Lock()
ROOMS_LOCK = threading.Lock()
ROOMS: dict[str, dict] = {}


def detect_public_ip() -> str | None:
    return acme_ssl.detect_public_ip() or None


PUBLIC_IP = detect_public_ip()
ACTIVE_PUBLIC_HOST = PUBLIC_IP


def get_base_url() -> str:
    """Build base URL using the active public host (IP or sslip.io SSL domain) and port."""
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    req_host = request.host
    host = ACTIVE_PUBLIC_HOST or PUBLIC_IP

    if host:
        port = ""
        if ":" in req_host and not req_host.endswith("]"):
            _, port = req_host.rsplit(":", 1)
        if port and port not in ("80", "443"):
            return f"{scheme}://{host}:{port}"
        return f"{scheme}://{host}"

    return f"{scheme}://{req_host}"


def load_metadata() -> dict[str, dict]:
    with META_LOCK:
        if not META_FILE.is_file():
            return {}
        try:
            return json.loads(META_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}


def save_video_meta(filename: str, original_name: str) -> None:
    with META_LOCK:
        data = {}
        if META_FILE.is_file():
            try:
                data = json.loads(META_FILE.read_text(encoding="utf-8"))
            except Exception:
                data = {}
        data[filename] = {
            "original_name": original_name[:120],
            "uploaded_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        META_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def delete_video_meta(filename: str) -> None:
    with META_LOCK:
        if not META_FILE.is_file():
            return
        try:
            data = json.loads(META_FILE.read_text(encoding="utf-8"))
            if filename in data:
                data.pop(filename, None)
                META_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass


def is_valid_video(filename: str, mimetype: str | None) -> tuple[bool, str]:
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False, ext
    if mimetype and mimetype != "application/octet-stream" and not mimetype.startswith("video/"):
        return False, ext
    return True, ext


def is_valid_http_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url.strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def guess_title_from_url(url: str) -> str:
    try:
        path = urllib.parse.unquote(urllib.parse.urlparse(url).path)
        name = Path(path).name.strip()
        if name:
            return name[:80]
    except Exception:
        pass
    return "ویدیو آنلاین"


def format_size(size_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size_bytes < 1024 or unit == "GB":
            return f"{size_bytes:.1f} {unit}" if unit != "B" else f"{size_bytes} B"
        size_bytes /= 1024
    return f"{size_bytes:.1f} GB"


def format_video_time(seconds: float) -> str:
    total = max(0, int(seconds))
    hrs = total // 3600
    mins = (total % 3600) // 60
    secs = total % 60
    if hrs > 0:
        return f"{hrs:02d}:{mins:02d}:{secs:02d}"
    return f"{mins:02d}:{secs:02d}"


def clean_username(name: str | None) -> str:
    cleaned = (name or "").strip()[:30]
    return cleaned if cleaned else "مهمان"


def clean_room_id(room_id: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", room_id or "")[:40]
    return cleaned


def create_room_dict(
    room_id: str,
    title: str = "اتاق تماشای مشترک",
    created_by: str = "",
    source_type: str = "none",
    source_url: str = "",
    source_name: str = "",
    filename: str = "",
) -> dict:
    return {
        "id": room_id,
        "title": (title or "اتاق تماشای مشترک").strip()[:60],
        "created_by": clean_username(created_by) if created_by else "",
        "created_at": time.time(),
        "source_type": source_type,  # "none" | "upload" | "url"
        "source_url": source_url,
        "source_name": source_name,
        "filename": filename,
        "is_playing": False,
        "current_time": 0.0,
        "updated_at": time.time(),
        "updated_by": "",
        "messages": deque(maxlen=200),
        "clients": {},  # client_id -> {"name": str, "queue": Queue}
        "typing": {},  # client_id -> {"name": str, "expires": float}
        "ws_peers": {},  # client_id -> {"ws": ws, "send_q": Queue}
    }


def get_or_create_room_locked(room_id: str, default_title: str = "اتاق تماشای مشترک") -> dict:
    if room_id not in ROOMS:
        ROOMS[room_id] = create_room_dict(room_id=room_id, title=default_title)
    return ROOMS[room_id]


def get_effective_state(room: dict) -> dict:
    now = time.time()
    cur = room["current_time"]
    if room["is_playing"]:
        cur += max(0.0, now - room["updated_at"])
    return {
        "is_playing": room["is_playing"],
        "current_time": round(cur, 3),
        "updated_by": room["updated_by"],
    }


def get_source_payload(room: dict, base_url: str | None = None) -> dict:
    direct_share = room["source_url"]
    if room["source_type"] == "upload" and room["filename"] and base_url:
        direct_share = f"{base_url}/v/{room['filename']}"
    return {
        "type": room["source_type"],
        "url": room["source_url"],
        "share_url": direct_share,
        "name": room["source_name"],
        "filename": room["filename"],
    }


def get_online_users(room: dict) -> list[str]:
    return [info["name"] for info in room["clients"].values()]


def get_peers_payload(room: dict) -> list[dict]:
    return [
        {
            "client_id": cid,
            "name": info["name"],
            "mic": bool(info.get("mic", False)),
            "cam": bool(info.get("cam", False)),
        }
        for cid, info in room["clients"].items()
    ]


def get_active_typing_locked(room: dict) -> list[dict]:
    now = time.time()
    typing_map = room.setdefault("typing", {})
    expired = [cid for cid, info in typing_map.items() if info["expires"] <= now]
    for cid in expired:
        typing_map.pop(cid, None)
    return [{"client_id": cid, "name": info["name"]} for cid, info in typing_map.items()]


def broadcast_locked(room: dict, payload: dict) -> None:
    dead_ids = []
    for cid, info in room["clients"].items():
        try:
            info["queue"].put_nowait(payload)
        except queue.Full:
            dead_ids.append(cid)
    for cid in dead_ids:
        room["clients"].pop(cid, None)


def append_system_message_locked(room: dict, text: str) -> dict:
    msg = {
        "type": "system",
        "text": text,
        "time": datetime.now().strftime("%H:%M"),
    }
    room["messages"].append(msg)
    return msg


# ---------------- Pages ----------------

@app.route("/")
def index():
    return render_template(
        "index.html",
        public_ip=PUBLIC_IP or request.host.split(":")[0],
        allowed_exts=", ".join(sorted(ALLOWED_EXTENSIONS)),
    )


@app.route("/room/<room_id>")
def room_page(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        abort(404)

    base_url = get_base_url()
    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        room_title = room["title"]
        source = get_source_payload(room, base_url)

    return render_template(
        "room.html",
        room_id=rid,
        room_title=room_title,
        watch_url=f"{base_url}/room/{rid}",
        public_ip=PUBLIC_IP or request.host.split(":")[0],
        initial_source=source,
        allowed_exts=", ".join(sorted(ALLOWED_EXTENSIONS)),
    )


@app.route("/watch/<path:filename>")
def watch_video_shortcut(filename: str):
    """Shortcut route for opening a watch room directly for an uploaded video."""
    safe_name = Path(filename).name
    file_path = UPLOAD_DIR / safe_name
    if not file_path.is_file() or file_path.suffix.lower() not in ALLOWED_EXTENSIONS:
        abort(404)

    meta = load_metadata()
    display_name = meta.get(safe_name, {}).get("original_name") or safe_name
    rid = clean_room_id(f"v_{Path(safe_name).stem}")

    with ROOMS_LOCK:
        if rid not in ROOMS:
            ROOMS[rid] = create_room_dict(
                room_id=rid,
                title=display_name,
                source_type="upload",
                source_url=f"/v/{safe_name}",
                source_name=display_name,
                filename=safe_name,
            )
        elif ROOMS[rid]["source_type"] == "none":
            ROOMS[rid]["source_type"] = "upload"
            ROOMS[rid]["source_url"] = f"/v/{safe_name}"
            ROOMS[rid]["source_name"] = display_name
            ROOMS[rid]["filename"] = safe_name

    return redirect(f"/room/{rid}")


# ---------------- Rooms API ----------------

@app.route("/api/rooms", methods=["GET"])
def list_rooms():
    base_url = get_base_url()
    now = time.time()
    result = []

    with ROOMS_LOCK:
        # Show active rooms or rooms created within the last 12 hours
        for rid, room in sorted(
            ROOMS.items(),
            key=lambda kv: (len(kv[1]["clients"]), kv[1]["updated_at"]),
            reverse=True,
        ):
            viewers = len(room["clients"])
            if viewers == 0 and (now - room["updated_at"]) > 12 * 3600:
                continue
            result.append(
                {
                    "id": rid,
                    "title": room["title"],
                    "source_type": room["source_type"],
                    "source_name": room["source_name"] or "هنوز ویدیویی انتخاب نشده",
                    "viewers": viewers,
                    "users": get_online_users(room),
                    "is_playing": room["is_playing"],
                    "watch_url": f"{base_url}/room/{rid}",
                }
            )

    return jsonify({"rooms": result})


@app.route("/api/rooms", methods=["POST"])
def create_room():
    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()[:60]
    username = clean_username(data.get("user"))
    source_type = data.get("source_type", "none")

    source_url = ""
    source_name = ""
    filename = ""

    if source_type == "url":
        raw_url = (data.get("source_url") or "").strip()
        if not is_valid_http_url(raw_url):
            return jsonify({"error": "لینک ویدیو معتبر نیست! باید با http:// یا https:// شروع شود."}), 400
        source_url = raw_url
        source_name = (data.get("source_name") or "").strip()[:80] or guess_title_from_url(raw_url)
        if not title:
            title = source_name
    elif source_type == "upload":
        req_file = Path(str(data.get("filename") or "")).name
        target = UPLOAD_DIR / req_file
        if not req_file or not target.is_file() or target.suffix.lower() not in ALLOWED_EXTENSIONS:
            return jsonify({"error": "ویدیوی انتخاب‌شده روی سرور پیدا نشد."}), 404
        meta = load_metadata()
        filename = req_file
        source_url = f"/v/{req_file}"
        source_name = meta.get(req_file, {}).get("original_name") or req_file
        if not title:
            title = source_name
    else:
        source_type = "none"
        if not title:
            title = f"اتاق {username}" if username != "مهمان" else "اتاق تماشای مشترک"

    rid = secrets.token_urlsafe(5).replace("-", "").replace("_", "")[:8]
    base_url = get_base_url()

    with ROOMS_LOCK:
        while rid in ROOMS:
            rid = secrets.token_urlsafe(5).replace("-", "").replace("_", "")[:8]
        ROOMS[rid] = create_room_dict(
            room_id=rid,
            title=title,
            created_by=username,
            source_type=source_type,
            source_url=source_url,
            source_name=source_name,
            filename=filename,
        )

    return jsonify(
        {
            "room_id": rid,
            "title": title,
            "watch_url": f"{base_url}/room/{rid}",
        }
    )


# ---------------- Upload & Video Library API ----------------

@app.route("/api/upload", methods=["POST"])
def upload_video():
    if "video" not in request.files:
        return jsonify({"error": "هیچ فایلی ارسال نشد."}), 400

    file = request.files["video"]
    if not file or not file.filename:
        return jsonify({"error": "فایلی انتخاب نشده است."}), 400

    valid, ext = is_valid_video(file.filename, file.mimetype)
    if not valid:
        return jsonify({"error": "فقط فایل‌های ویدیویی مجاز هستند!"}), 400

    unique_name = f"{secrets.token_urlsafe(6)}{ext}"
    save_path = UPLOAD_DIR / unique_name
    file.save(save_path)
    save_video_meta(unique_name, file.filename)

    size_bytes = save_path.stat().st_size
    base_url = get_base_url()

    return jsonify(
        {
            "filename": unique_name,
            "original_name": file.filename,
            "size": format_size(size_bytes),
            "url": f"{base_url}/v/{unique_name}",
            "relative_url": f"/v/{unique_name}",
            "watch_url": f"{base_url}/watch/{unique_name}",
        }
    )


@app.route("/api/videos", methods=["GET"])
def list_videos():
    base_url = get_base_url()
    meta = load_metadata()
    videos = []
    files = sorted(
        (p for p in UPLOAD_DIR.iterdir() if p.is_file() and p.suffix.lower() in ALLOWED_EXTENSIONS),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    with ROOMS_LOCK:
        for path in files:
            # Count viewers watching this video across any room
            viewers = sum(
                len(r["clients"])
                for r in ROOMS.values()
                if r.get("filename") == path.name
            )
            display_name = meta.get(path.name, {}).get("original_name") or path.name
            videos.append(
                {
                    "filename": path.name,
                    "original_name": display_name,
                    "size": format_size(path.stat().st_size),
                    "url": f"{base_url}/v/{path.name}",
                    "watch_url": f"{base_url}/watch/{path.name}",
                    "viewers": viewers,
                }
            )
    return jsonify({"videos": videos, "public_ip": PUBLIC_IP or request.host.split(":")[0]})


@app.route("/api/videos/<path:filename>", methods=["DELETE"])
def delete_video(filename: str):
    safe_name = Path(filename).name
    target = UPLOAD_DIR / safe_name
    if not target.is_file():
        return jsonify({"error": "ویدیو پیدا نشد."}), 404
    target.unlink()
    delete_video_meta(safe_name)
    return jsonify({"ok": True})


# ---------------- Watch Room SSE, Sync, Source & Chat API ----------------

@app.route("/api/room/<room_id>/events", methods=["GET"])
def room_events(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        abort(404)

    base_url = get_base_url()
    username = clean_username(request.args.get("user"))
    client_id = (request.args.get("client_id") or secrets.token_hex(8))[:32]
    client_queue: queue.Queue = queue.Queue(maxsize=120)

    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        room["clients"][client_id] = {
            "name": username,
            "queue": client_queue,
            "mic": False,
            "cam": False,
        }

        join_msg = append_system_message_locked(room, f"{username} وارد اتاق شد")
        peers_list = get_peers_payload(room)
        init_payload = {
            "event": "init",
            "room_title": room["title"],
            "source": get_source_payload(room, base_url),
            "state": get_effective_state(room),
            "messages": list(room["messages"]),
            "users": get_online_users(room),
            "peers": peers_list,
            "typing": get_active_typing_locked(room),
        }
        client_queue.put_nowait(init_payload)

        users = get_online_users(room)
        for cid, info in list(room["clients"].items()):
            if cid != client_id:
                try:
                    info["queue"].put_nowait(
                        {
                            "event": "presence",
                            "users": users,
                            "peers": peers_list,
                            "joined_id": client_id,
                            "message": join_msg,
                        }
                    )
                except queue.Full:
                    pass

    def stream():
        try:
            while True:
                try:
                    payload = client_queue.get(timeout=15)
                    yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            with ROOMS_LOCK:
                room_ref = ROOMS.get(rid)
                if room_ref and client_id in room_ref["clients"]:
                    left_name = room_ref["clients"].pop(client_id)["name"]
                    room_ref.setdefault("typing", {}).pop(client_id, None)
                    leave_msg = append_system_message_locked(room_ref, f"{left_name} از اتاق خارج شد")
                    broadcast_locked(
                        room_ref,
                        {
                            "event": "presence",
                            "users": get_online_users(room_ref),
                            "peers": get_peers_payload(room_ref),
                            "left_id": client_id,
                            "typing": get_active_typing_locked(room_ref),
                            "message": leave_msg,
                        },
                    )

    return Response(
        stream_with_context(stream()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/api/room/<room_id>/source", methods=["POST"])
def room_change_source(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        return jsonify({"error": "اتاق معتبر نیست."}), 404

    data = request.get_json(silent=True) or {}
    source_type = data.get("source_type")
    username = clean_username(data.get("user"))
    client_id = str(data.get("client_id") or "")
    base_url = get_base_url()

    source_url = ""
    source_name = ""
    filename = ""

    if source_type == "url":
        raw_url = (data.get("source_url") or "").strip()
        if not is_valid_http_url(raw_url):
            return jsonify({"error": "لینک ویدیو معتبر نیست! باید با http:// یا https:// شروع شود."}), 400
        source_url = raw_url
        source_name = (data.get("source_name") or "").strip()[:80] or guess_title_from_url(raw_url)
        sys_text = f"{username} لینک پخش آنلاین گذاشت: {source_name}"
    elif source_type == "upload":
        req_file = Path(str(data.get("filename") or "")).name
        target = UPLOAD_DIR / req_file
        if not req_file or not target.is_file() or target.suffix.lower() not in ALLOWED_EXTENSIONS:
            return jsonify({"error": "فایل ویدیو روی سرور پیدا نشد."}), 404
        meta = load_metadata()
        filename = req_file
        source_url = f"/v/{req_file}"
        source_name = meta.get(req_file, {}).get("original_name") or req_file
        sys_text = f"{username} ویدیو را تغییر داد: {source_name}"
    else:
        return jsonify({"error": "نوع ویدیو نامعتبر است."}), 400

    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        room["source_type"] = source_type
        room["source_url"] = source_url
        room["source_name"] = source_name
        room["filename"] = filename
        room["is_playing"] = False
        room["current_time"] = 0.0
        room["updated_at"] = time.time()
        room["updated_by"] = username

        sys_msg = append_system_message_locked(room, sys_text)
        source_payload = get_source_payload(room, base_url)
        state = get_effective_state(room)

        broadcast_locked(
            room,
            {
                "event": "source",
                "source": source_payload,
                "state": state,
                "sender_id": client_id,
                "user": username,
                "message": sys_msg,
            },
        )

    return jsonify({"ok": True, "source": source_payload, "state": state})


@app.route("/api/room/<room_id>/sync", methods=["POST"])
def room_sync(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        return jsonify({"error": "اتاق معتبر نیست."}), 404

    data = request.get_json(silent=True) or {}
    action = data.get("action")
    if action not in ("play", "pause", "seek"):
        return jsonify({"error": "دستور نامعتبر است."}), 400

    try:
        current_time = max(0.0, float(data.get("time", 0.0)))
    except (TypeError, ValueError):
        current_time = 0.0

    username = clean_username(data.get("user"))
    client_id = str(data.get("client_id") or "")

    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)

        if action == "play":
            room["is_playing"] = True
            sys_text = f"{username} ویدیو را پخش کرد ▶ ({format_video_time(current_time)})"
        elif action == "pause":
            room["is_playing"] = False
            sys_text = f"{username} ویدیو را متوقف کرد ⏸ ({format_video_time(current_time)})"
        else:
            if "is_playing" in data:
                room["is_playing"] = bool(data["is_playing"])
            sys_text = f"{username} رفت به {format_video_time(current_time)} ⏩"

        room["current_time"] = current_time
        room["updated_at"] = time.time()
        room["updated_by"] = username

        sys_msg = append_system_message_locked(room, sys_text)
        state = get_effective_state(room)

        broadcast_locked(
            room,
            {
                "event": "sync",
                "action": action,
                "state": state,
                "sender_id": client_id,
                "user": username,
                "message": sys_msg,
            },
        )

    return jsonify({"ok": True, "state": state})


@app.route("/api/room/<room_id>/state", methods=["GET"])
def room_state(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        return jsonify({"error": "اتاق معتبر نیست."}), 404

    base_url = get_base_url()
    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        return jsonify(
            {
                "room_title": room["title"],
                "source": get_source_payload(room, base_url),
                "state": get_effective_state(room),
                "users": get_online_users(room),
            }
        )


@app.route("/api/room/<room_id>/chat", methods=["POST"])
def room_chat(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        return jsonify({"error": "اتاق معتبر نیست."}), 404

    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if not text:
        return jsonify({"error": "پیام خالی است."}), 400
    text = text[:1000]

    username = clean_username(data.get("user"))
    client_id = str(data.get("client_id") or "")

    reply_to = None
    raw_reply = data.get("reply_to")
    if isinstance(raw_reply, dict) and raw_reply.get("text"):
        reply_to = {
            "id": str(raw_reply.get("id") or "")[:24],
            "user": clean_username(raw_reply.get("user")),
            "text": str(raw_reply.get("text") or "").strip()[:140],
        }

    msg = {
        "id": secrets.token_hex(6),
        "type": "chat",
        "user": username,
        "sender_id": client_id,
        "text": text,
        "reply_to": reply_to,
        "seen_by": [],
        "time": datetime.now().strftime("%H:%M"),
    }

    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        room["messages"].append(msg)
        was_typing = room.setdefault("typing", {}).pop(client_id, None) is not None
        broadcast_locked(room, {"event": "chat", "message": msg})
        if was_typing:
            broadcast_locked(room, {"event": "typing", "typing": get_active_typing_locked(room)})

    return jsonify({"ok": True, "message": msg})


@app.route("/api/room/<room_id>/typing", methods=["POST"])
def room_typing(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        return jsonify({"error": "اتاق معتبر نیست."}), 404

    data = request.get_json(silent=True) or {}
    username = clean_username(data.get("user"))
    client_id = str(data.get("client_id") or "")[:32]
    is_typing = bool(data.get("is_typing"))

    if not client_id:
        return jsonify({"ok": False}), 400

    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        typing_map = room.setdefault("typing", {})
        if is_typing:
            typing_map[client_id] = {"name": username, "expires": time.time() + 4.0}
        else:
            typing_map.pop(client_id, None)
        active = get_active_typing_locked(room)
        broadcast_locked(room, {"event": "typing", "typing": active})

    return jsonify({"ok": True})


@app.route("/api/room/<room_id>/seen", methods=["POST"])
def room_seen(room_id: str):
    rid = clean_room_id(room_id)
    if not rid:
        return jsonify({"error": "اتاق معتبر نیست."}), 404

    data = request.get_json(silent=True) or {}
    username = clean_username(data.get("user"))
    client_id = str(data.get("client_id") or "")[:32]

    updated_ids = []
    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        for msg in room["messages"]:
            if msg.get("type") != "chat":
                continue
            if msg.get("sender_id") == client_id:
                continue
            seen_by = msg.setdefault("seen_by", [])
            if username not in seen_by:
                seen_by.append(username)
                updated_ids.append(msg["id"])

        if updated_ids:
            broadcast_locked(
                room,
                {
                    "event": "seen",
                    "msg_ids": updated_ids,
                    "user": username,
                    "client_id": client_id,
                },
            )

    return jsonify({"ok": True, "seen_count": len(updated_ids)})


@app.route("/api/room/<room_id>/rtc", methods=["POST"])
def room_rtc_signal(room_id: str):
    """WebRTC signaling relay for live microphone & camera inside the watch room."""
    rid = clean_room_id(room_id)
    if not rid:
        return jsonify({"error": "اتاق معتبر نیست."}), 404

    data = request.get_json(silent=True) or {}
    sig_type = data.get("type")
    sender_id = str(data.get("sender_id") or "")[:32]
    target_id = str(data.get("target_id") or "")[:32]
    username = clean_username(data.get("user"))

    if not sender_id or sig_type not in ("offer", "answer", "ice", "media_state", "relay_request"):
        return jsonify({"error": "سیگنال نامعتبر است."}), 400

    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)

        if sig_type == "media_state":
            mic = bool(data.get("mic", False))
            cam = bool(data.get("cam", False))
            if sender_id in room["clients"]:
                room["clients"][sender_id]["mic"] = mic
                room["clients"][sender_id]["cam"] = cam
            broadcast_locked(
                room,
                {
                    "event": "rtc",
                    "type": "media_state",
                    "sender_id": sender_id,
                    "user": username,
                    "mic": mic,
                    "cam": cam,
                    "peers": get_peers_payload(room),
                },
            )
            return jsonify({"ok": True})

        # Direct peer-to-peer offer / answer / ice / relay_request relay
        target_client = room["clients"].get(target_id)
        if not target_client:
            return jsonify({"ok": False, "error": "کاربر مقصد در اتاق نیست."}), 404

        try:
            target_client["queue"].put_nowait(
                {
                    "event": "rtc",
                    "type": sig_type,
                    "sender_id": sender_id,
                    "user": username,
                    "sdp": data.get("sdp"),
                    "candidate": data.get("candidate"),
                    "enabled": data.get("enabled"),
                }
            )
        except queue.Full:
            return jsonify({"ok": False}), 503

    return jsonify({"ok": True})


@sock.route("/ws/call/<room_id>")
def ws_call_relay(ws, room_id: str):
    """Ultra-low-latency binary WebSocket media relay (zero Base64/JSON/HTTP-POST overhead)."""
    rid = clean_room_id(room_id)
    if not rid:
        return

    client_id = (request.args.get("client_id") or secrets.token_hex(8))[:32]
    send_q: queue.Queue = queue.Queue(maxsize=16)
    stop_evt = threading.Event()

    with ROOMS_LOCK:
        room = get_or_create_room_locked(rid)
        ws_peers = room.setdefault("ws_peers", {})
        ws_peers[client_id] = {"ws": ws, "send_q": send_q}

    def writer_loop():
        while not stop_evt.is_set():
            try:
                pkt = send_q.get(timeout=5)
                if pkt is None:
                    break
                ws.send(pkt)
            except queue.Empty:
                continue
            except Exception:
                break

    writer = threading.Thread(target=writer_loop, daemon=True)
    writer.start()

    try:
        while True:
            data = ws.receive()
            if data is None:
                break
            if not isinstance(data, (bytes, bytearray)) or len(data) < 4:
                continue
            if len(data) > 90_000:
                continue

            pkt_type = data[0]  # 1 = video frame, 2 = audio chunk
            with ROOMS_LOCK:
                room_ref = ROOMS.get(rid)
                targets = list((room_ref.get("ws_peers") or {}).items()) if room_ref else []

            for pid, pinfo in targets:
                if pid == client_id:
                    continue
                pq = pinfo["send_q"]
                # Drop stale frames so latency NEVER accumulates!
                if pkt_type == 1 and pq.qsize() >= 2:
                    try:
                        pq.get_nowait()
                    except queue.Empty:
                        pass
                elif pq.full():
                    try:
                        pq.get_nowait()
                    except queue.Empty:
                        pass
                try:
                    pq.put_nowait(bytes(data))
                except queue.Full:
                    pass
    except Exception:
        pass
    finally:
        stop_evt.set()
        try:
            send_q.put_nowait(None)
        except queue.Full:
            pass
        with ROOMS_LOCK:
            room_ref = ROOMS.get(rid)
            if room_ref and "ws_peers" in room_ref:
                if room_ref["ws_peers"].get(client_id, {}).get("ws") is ws:
                    room_ref["ws_peers"].pop(client_id, None)


# ---------------- Direct Video Streaming (Range Support) ----------------

@app.route("/v/<path:filename>", methods=["GET", "HEAD"])
def stream_video(filename: str):
    safe_name = Path(filename).name
    file_path = UPLOAD_DIR / safe_name

    if not file_path.is_file():
        abort(404)

    ext = file_path.suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        abort(403)

    mime_type = VIDEO_MIME_TYPES.get(ext, "video/mp4")

    resp = send_file(
        file_path,
        mimetype=mime_type,
        as_attachment=False,
        conditional=True,
        etag=True,
        max_age=31536000,
    )
    resp.headers["Accept-Ranges"] = "bytes"
    resp.headers["Content-Disposition"] = f'inline; filename="{safe_name}"'
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


if __name__ == "__main__":
    use_https = (
        os.environ.get("HTTPS", "").strip().lower() in ("1", "true", "yes")
        or "--https" in sys.argv
        or "--ssl" in sys.argv
    )
    force_ssl = "--renew-ssl" in sys.argv
    default_port = "8443" if use_https else "5000"
    port = int(os.environ.get("PORT", default_port))

    if sys.platform == "win32":
        acme_ssl.ensure_firewall_port_open(port)

    if use_https:
        ssl_host = os.environ.get("SSL_HOST", "").strip() or PUBLIC_IP or "127.0.0.1"
        ssl_result = acme_ssl.ensure_ssl_ready(host=ssl_host, http_port=80, force=force_ssl, on_log=print)
        ACTIVE_PUBLIC_HOST = ssl_result["host"]
        cert_path = ssl_result["cert_path"]
        key_path = ssl_result["key_path"]

        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

        def _hot_reload_cert(res):
            try:
                ssl_ctx.load_cert_chain(certfile=res["cert_path"], keyfile=res["key_path"])
                print("[SSL] Hot-reloaded renewed certificate into running HTTPS server!")
            except Exception as exc:
                print(f"[SSL] Hot-reload failed: {exc}")

        acme_ssl.start_auto_renew_thread(on_renewed=_hot_reload_cert, on_log=print)

        display_host = ssl_result["host"]
        url_suffix = "" if port == 443 else f":{port}"
        print("=" * 60)
        print(f"  SSL Mode  : {ssl_result['mode']}")
        print(f"  Public URL: https://{display_host}{url_suffix}")
        print("=" * 60)

        server = make_server("0.0.0.0", port, app, threaded=True, ssl_context=ssl_ctx)
        server.serve_forever()
    else:
        print(f"Public IP: {PUBLIC_IP or 'Not detected (using request host)'}")
        print(f"Running on http://0.0.0.0:{port}")
        app.run(host="0.0.0.0", port=port, threaded=True)
