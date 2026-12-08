"""Feishu self-built app long connection and private Shadow PM replies."""

from __future__ import annotations

import argparse
import base64
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
from queue import SimpleQueue
import random
import re
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import unicodedata
from urllib import error, parse, request
from uuid import uuid4

if __package__:
    from . import change_radar, digest_push, feishu_api_bridge, local_files, mouthpiece
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import change_radar
    import digest_push
    import feishu_api_bridge
    import local_files
    import mouthpiece


ROOT = mouthpiece.ROOT
ShadowPMError = mouthpiece.ShadowPMError
MAX_FRAME_BYTES = 1024 * 1024
MAX_INPUT_BYTES = 512 * 1024
MAX_MERGE_DEPTH = 2
MAX_MERGE_MESSAGES = 50
MAX_MERGE_PAGES = 3
MAX_MERGE_REQUESTS = 8
MAX_CONTEXT_CHARS = 12000
MAX_TOKEN_FILE_BYTES = 64 * 1024
MAX_HTTP_HEADER = 16 * 1024
MAX_HEADERS = 64
MAX_HEADER_BYTES = 16 * 1024
IO_TIMEOUT = 10
ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
MENTION = re.compile(r"@_user_[0-9]+(?=\s|$)")
WS_SECRET_KEYS = frozenset(("ticket", "token", "access_key", "sign", "signature", "secret", "auth"))
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOKEN_EXPIRED = (99991663, 99991664, 99991665, 99991668)
DOC_PERMISSION_CODES = (99991672, 99991679, 1770032, 131006, 1254302)
DOC_TOKEN = re.compile(r"[A-Za-z0-9_-]{8,64}")
RESOURCE_KINDS = ("docx", "wiki", "base", "sheets", "board")
PINNED_REFS = Path("kb/private/pinned_refs.json")
MAX_PIN_MANIFEST_BYTES = 512 * 1024
PIN_SYNC_TIMEOUT = 20.0
REFERENCE_TIMEOUT = 30.0
FEISHU_URL = re.compile(r"https://" + r"[A-Za-z0-9!#$%&*+,./:;=?@^_{|}~-]+", re.I)
MAX_PINS = 32
DOC_SHARE_PARAMS = frozenset((
    "from", "fromScene", "wiki_space_id", "doc_from", "sheet", "table", "view", "open_in_browser",
    "hash", "ccm_open_type", "pre_pathname", "source", "scene", "tab",
    "from_type", "share_type", "open_type", "doc_type", "block_id", "comment_id",
))
SYNC_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.md")
RISK_COLOR = {"GREEN": "green", "YELLOW": "orange", "RED": "red"}
RISK_ICON = {"GREEN": "🟢", "YELLOW": "🟡", "RED": "🔴"}
HELP = ("直接发送文字、富文本（post）或合并转发（merge_forward），生成带风险提示的回复草稿\n\n"
        "**/digest [文本]** 或 **/摘要 [文本]** · 生成三视角摘要\n\n"
        "**/radar [变更内容]** 或 **/变更 [变更内容]** · 生成变更影响确认卡\n\n"
        "**/clear** 或 **/清空** · 清空你的近期上下文\n\n"
        "**/sync <飞书链接> [文件名.md]** 或 **/同步** · 只读同步云文档到本地知识库\n\n"
        "**/pin <飞书链接> [别名]** 或 **/挂载** · 挂载实时引用\n\n"
        "**/pins** 或 **/已挂载** · 查看实时引用和缓存状态\n\n"
        "**/unpin <别名或编号>** 或 **/卸载** · 移除实时引用\n\n"
        "**/refresh** 或 **/刷新** · 清空实时引用缓存\n\n"
        "**/kb** 或 **/知识库** · 查看本地知识库、实时引用与共享字符预算\n\n"
        "群聊发起的结果会发到你的单聊。免打扰期间可在摘要或变更指令后加 **--force**。\n\n"
        "**/help** 或 **/帮助** · 查看指令")


def json_object(data):
    try:
        result = json.loads(data, object_pairs_hook=mouthpiece.reject_duplicate_keys)
    except ShadowPMError:
        raise ValueError("JSON 包含重复字段") from None
    if not isinstance(result, dict):
        raise ValueError("需要 JSON 对象")
    return result


def object_field(data, key):
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def csv_ids(value):
    return frozenset(part.strip() for part in value.split(",") if part.strip())


def route_url(url, cfg, *, websocket=False):
    """Validate before resolving any address and select the repository's proxy route."""
    try:
        if not isinstance(url, str) or not url.isascii() or re.search(r"[\x00-\x20\x7f\\]", url):
            raise ValueError
        target = parse.urlsplit(url)
        schemes = ("ws", "wss") if websocket else ("http", "https")
        if (target.scheme not in schemes or not target.hostname or target.username is not None
                or "#" in url or (not websocket and "?" in url) or target.port == 0):
            raise ValueError
        route = target._replace(scheme="https" if target.scheme == schemes[1] else "http")
        active, _ = mouthpiece.proxy_config(cfg, route.geturl())
        proxy = active.get(route.scheme)
        if route.scheme == "http" and (target.hostname not in mouthpiece.LOOPBACK_HOSTS
                or (proxy and parse.urlsplit(proxy).hostname not in mouthpiece.LOOPBACK_HOSTS)):
            raise ShadowPMError("飞书远程连接必须使用 HTTPS 或 WSS", 3)
    except ValueError:
        raise ShadowPMError("飞书连接地址无效", 3) from None
    return target, active


def bot_config(cfg, *, discover=False):
    cfg = cfg.copy()
    for key in ("FEISHU_APP_ID", "FEISHU_APP_SECRET"):
        value = cfg.get(key, "").strip()
        if (not value or not value.isascii() or re.search(r"\s|[\x00-\x1f\x7f]", value)
                or value.casefold() in {"cli_your_app_id", "your_app_secret", "your_app_id", "placeholder"}):
            raise ShadowPMError(f"请填写有效的 {key}", 2)
        cfg[key] = value
    cfg["FEISHU_API_BASE"] = cfg.get("FEISHU_API_BASE", "https://" + "open.feishu.cn").strip().rstrip("/")
    route_url(cfg["FEISHU_API_BASE"], cfg)
    cfg["allowed_open_ids"] = csv_ids(cfg.get("FEISHU_ALLOWED_OPEN_IDS", ""))
    cfg["allowed_chat_ids"] = csv_ids(cfg.get("FEISHU_ALLOWED_CHAT_IDS", ""))
    ttl, turns = context_settings(cfg)
    cfg["context_ttl"], cfg["context_max_turns"] = ttl, turns
    token_file = cfg.get("FEISHU_USER_TOKEN_FILE", "").strip()
    if re.search(r"[\x00-\x1f\x7f]", token_file):
        raise ShadowPMError("FEISHU_USER_TOKEN_FILE 路径无效", 2)
    if not discover:
        if token_file and len(cfg["allowed_open_ids"]) != 1:
            raise ShadowPMError("配置 FEISHU_USER_TOKEN_FILE 时 FEISHU_ALLOWED_OPEN_IDS 只能包含唯一一位宿主 open_id", 2)
    cfg["FEISHU_USER_TOKEN_FILE"] = token_file
    configure_references(cfg, discover=discover)
    if not discover and not cfg["allowed_open_ids"]:
        raise ShadowPMError("请填写 FEISHU_ALLOWED_OPEN_IDS", 2)
    # This entry point never opts into remote cleartext, including its LLM calls.
    cfg["ALLOW_INSECURE_HTTP"] = "false"
    return cfg


def pin_settings(cfg):
    settings = (("FEISHU_PIN_CACHE_TTL_SEC", "300", 10, 3600),
                ("FEISHU_MAX_PINS", "5", 1, MAX_PINS))
    values = []
    for key, default, lower, upper in settings:
        value = str(cfg.get(key, default)).strip()
        if not re.fullmatch(r"[0-9]{1,4}", value) or not lower <= int(value) <= upper:
            raise FeishuContextError(f"{key} 必须为 {lower}–{upper} 的整数", 2)
        values.append(int(value))
    return tuple(values)


def require_bridge_owner(cfg, open_id=None):
    allowed = cfg.get("allowed_open_ids", csv_ids(cfg.get("FEISHU_ALLOWED_OPEN_IDS", "")))
    if len(allowed) != 1 or (open_id is not None and open_id not in allowed):
        raise FeishuContextError("配置 FEISHU_API_SKILL_DIR 时 FEISHU_ALLOWED_OPEN_IDS 只能包含唯一一位宿主 open_id", 2)


def attach_bridge(cfg, bridge):
    cfg["_feishu_bridge"] = bridge
    cfg["_bridge_credentials"] = bridge.runtime_secrets


def configure_references(cfg, *, discover=False):
    ttl, max_pins = pin_settings(cfg)
    raw_dir = cfg.get("FEISHU_API_SKILL_DIR", "").strip()
    if re.search(r"[\x00-\x1f\x7f]", raw_dir):
        raise FeishuContextError("FEISHU_API_SKILL_DIR 路径无效", 2)
    cfg["FEISHU_API_SKILL_DIR"] = raw_dir
    cfg["_reference_cache"] = feishu_api_bridge.FeishuBridgeCache(ttl)
    cfg["_max_pins"] = max_pins
    if discover and len(cfg.get("allowed_open_ids", ())) != 1:
        cfg.pop("_feishu_bridge", None)
        cfg.pop("_bridge_credentials", None)
        return
    if raw_dir:
        require_bridge_owner(cfg)
        attach_bridge(cfg, feishu_api_bridge.FeishuAPIBridge(raw_dir, cfg=cfg))
    elif cfg.get("_feishu_bridge") is not None:
        require_bridge_owner(cfg)
        attach_bridge(cfg, cfg["_feishu_bridge"])


mask_secrets = mouthpiece.mask_credentials


def card_text(text, cfg, extra=()):
    text = mouthpiece.mask_wire_text(text, cfg, extra)
    return digest_push.neutralize_mentions(text)


def card_body(text, cfg, extra=(), *, limit_confirmation=False):
    text = card_text(text, cfg, extra)
    if limit_confirmation:
        confirmation, separator, details = text.partition("\n\n")
        return change_radar.limit_card(confirmation) + separator + details
    return text


def valid_id(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def context_settings(cfg):
    try:
        ttl = float(cfg.get("FEISHU_CONTEXT_TTL_SEC", "600"))
        if not 1 <= ttl <= 86400:
            raise ValueError
    except (ValueError, TypeError, OverflowError):
        raise ShadowPMError("FEISHU_CONTEXT_TTL_SEC 必须为 1–86400 秒", 2) from None
    try:
        value = cfg.get("FEISHU_CONTEXT_MAX_TURNS", "6")
        value = str(value).strip()
        if not re.fullmatch(r"[0-9]{1,2}", value):
            raise ValueError
        turns = int(value)
        if not 1 <= turns <= 20:
            raise ValueError
    except ValueError:
        raise ShadowPMError("FEISHU_CONTEXT_MAX_TURNS 必须为 1–20 的整数", 2) from None
    return ttl, turns


@dataclass(frozen=True)
class SessionTurn:
    kind: str
    source: str
    reply_summary: str
    risk_level: str
    risk_floor: str
    urgent: bool
    incomplete: bool
    ts: float


class SessionMemory:
    def __init__(self, ttl=600, max_turns=6):
        self.ttl = ttl
        self.max_turns = max_turns
        self.lock = threading.Lock()
        self.turns = {}
        self.generations = {}

    def prune(self, now):
        for open_id, turns in list(self.turns.items()):
            while turns and now - turns[0].ts >= self.ttl:
                turns.popleft()
            if not turns:
                del self.turns[open_id]

    def generation(self, open_id):
        with self.lock:
            return self.generations.get(open_id, 0)

    def snapshot(self, open_id, expected_generation=None):
        with self.lock:
            self.prune(time.monotonic())
            generation = self.generations.get(open_id, 0)
            turns = self.turns.get(open_id, ()) if expected_generation in (None, generation) else ()
            return tuple(turns), generation

    def clear(self, open_id):
        with self.lock:
            self.prune(time.monotonic())
            self.turns.pop(open_id, None)
            self.generations[open_id] = self.generations.get(open_id, 0) + 1
            return self.generations[open_id]

    def record(self, open_id, expected_generation, kind, source, draft, risk, role, cfg, *,
               repo_root=ROOT, risk_floor=None, urgent=False, incomplete=False):
        risk = mouthpiece.max_risk(risk, risk_floor, "RED" if urgent else None)
        redactor = mouthpiece.project_redactor(repo_root, cfg)

        def scrub(text):
            if redactor:
                text, spans = redactor.redact_with_spans(text)
                # Do not persist aliases that could resolve to a different value in the next request.
                parts, offset = [], 0
                for start, end in spans:
                    parts.extend((text[offset:start], "（已脱敏）"))
                    offset = end
                text = "".join([*parts, text[offset:]])
            return card_text(text, cfg)

        if risk == "RED":
            draft = mouthpiece.STALL.get(role, mouthpiece.STALL["客户"])
        source = scrub(source)
        if incomplete:
            source = source.removesuffix(MERGE_TRUNCATED)[:3000 - len(MERGE_TRUNCATED)] + MERGE_TRUNCATED
        else:
            source = source[:3000]
        summary = scrub(draft)[:800]
        with self.lock:
            now = time.monotonic()
            self.prune(now)
            if expected_generation != self.generations.get(open_id, 0):
                return
            turns = self.turns.setdefault(open_id, deque())
            turns.append(SessionTurn(kind, source, summary, risk, risk, urgent, incomplete, now))
            while (len(turns) > self.max_turns
                   or sum(len(turn.source) + len(turn.reply_summary) for turn in turns) > MAX_CONTEXT_CHARS):
                turns.popleft()


def recent_context(turns):
    return "\n\n".join(
        f"来源（{turn.kind}，{turn.risk_level}）：{turn.source}\n"
        f"上次草稿：{turn.reply_summary}"
        for turn in turns
    )


class FeishuContextError(ShadowPMError):
    """Fixed user-facing failures for context and read-only document commands."""


def bounded_text(text, limit=MAX_INPUT_BYTES):
    if not isinstance(text, str):
        raise ValueError("需要文字内容")
    return local_files.decode_text(text.encode("utf-8"), limit)


def reject_nul_strings(value):
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str) and "\x00" in item:
            raise ValueError("JSON 包含 NUL 字节")
        if isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def extract_post_text(content_obj, *, anonymize=False, limit=MAX_INPUT_BYTES):
    if not isinstance(content_obj, dict):
        raise ValueError("富文本格式无效")
    reject_nul_strings(content_obj)
    if not isinstance(content_obj.get("content"), list):
        locales = (content_obj.get("zh_cn"), content_obj.get("en_us"), *content_obj.values())
        content_obj = next((value for value in locales if isinstance(value, dict)
                            and isinstance(value.get("content"), list)), {})
    paragraphs = content_obj.get("content")
    if not isinstance(paragraphs, list):
        raise ValueError("富文本缺少正文")

    def value_at(element, key):
        value = element.get(key)
        return value if isinstance(value, str) else ""

    lines = [value_at(content_obj, "title")]
    for paragraph in paragraphs:
        if not isinstance(paragraph, list):
            raise ValueError("富文本段落格式无效")
        parts = []
        for element in paragraph:
            if not isinstance(element, dict):
                continue
            tag = element.get("tag")
            if tag in ("text", "md", "code_block"):
                parts.append(value_at(element, "text"))
            elif tag == "a":
                label, href = value_at(element, "text"), value_at(element, "href")
                parts.append(f"{label} ({href})" if label and href and label != href else label or href)
            elif tag == "at":
                name = value_at(element, "user_name").strip()
                parts.append("@[成员]" if anonymize or not name or name.startswith(("ou_", "on_")) else "@" + name)
            elif tag == "img":
                parts.append("[图片]")
        lines.append("".join(parts))
    return bounded_text("\n".join(line for line in lines if line), limit)


def event_identity(event):
    if not isinstance(event, dict):
        return None
    if object_field(event, "header").get("event_type") != "im.message.receive_v1":
        return None
    body = object_field(event, "event")
    sender = object_field(body, "sender")
    message = object_field(body, "message")
    chat_type = message.get("chat_type")
    open_id = object_field(sender, "sender_id").get("open_id")
    chat_id = message.get("chat_id")
    message_id = message.get("message_id")
    if (sender.get("sender_type") == "user" and chat_type in ("p2p", "group")
            and all(valid_id(value) for value in (open_id, chat_id, message_id))):
        return chat_type, open_id, chat_id, message_id
    return None


def is_authorized(event, cfg):
    identity = event_identity(event)
    if identity is None:
        return False
    chat_type, open_id, chat_id, _ = identity
    allowed_open_ids = cfg["allowed_open_ids"] if "allowed_open_ids" in cfg else csv_ids(
        cfg.get("FEISHU_ALLOWED_OPEN_IDS", ""))
    allowed_chat_ids = cfg["allowed_chat_ids"] if "allowed_chat_ids" in cfg else csv_ids(
        cfg.get("FEISHU_ALLOWED_CHAT_IDS", ""))
    return open_id in allowed_open_ids and (chat_type == "p2p" or chat_id in allowed_chat_ids)


def route_command(text):
    command, *tail = text.split(maxsplit=1)
    route = {"/help": "help", "/帮助": "help", "/digest": "digest", "/摘要": "digest",
             "/radar": "radar", "/变更": "radar", "/clear": "clear", "/清空": "clear",
             "/sync": "sync", "/同步": "sync", "/kb": "kb", "/知识库": "kb",
             "/pin": "pin", "/挂载": "pin", "/pins": "pins", "/已挂载": "pins",
             "/unpin": "unpin", "/卸载": "unpin", "/refresh": "refresh", "/刷新": "refresh"}.get(command)
    return (route, tail[0].strip() if tail else "") if route else ("mouthpiece", text)


def strip_leading_mention(text, message, bot_open_id):
    text = text.lstrip()
    match = MENTION.match(text)
    if not match:
        return text.strip()
    if "mentions" in message:
        mentions = message["mentions"]
        if not isinstance(mentions, list):
            return text.strip()
        matching = [object_field(mention, "id").get("open_id") for mention in mentions
                    if isinstance(mention, dict) and mention.get("key") == match[0]]
        if len(matching) != 1 or not valid_id(matching[0]):
            return text.strip()
        if callable(bot_open_id):
            bot_open_id = bot_open_id()
        if matching[0] != bot_open_id:
            return text.strip()
    return text[match.end():].strip()


def card_result(title, markdown_body, header_color="blue", risk_level="GREEN"):
    return dict(title=title, markdown_body=markdown_body, header_color=header_color, risk_level=risk_level)


FORWARDED_PLACEHOLDERS = {
    "image": "[图片]", "file": "[文件]", "audio": "[语音]", "media": "[视频]",
    "interactive": "[卡片消息]", "card": "[卡片消息]", "sticker": "[表情]",
}
MERGE_TRUNCATED = "\n[合并转发记录较长，已截断，请人工复核完整上下文]"


@dataclass(frozen=True)
class ForwardedContext:
    text: str
    risk_floor: str = "GREEN"
    urgent: bool = False
    incomplete: bool = False


class MergeRequestLimit(Exception):
    pass


@dataclass
class MergeRequestBudget:
    remaining: int

    def consume(self):
        if self.remaining <= 0:
            raise MergeRequestLimit
        self.remaining -= 1


def forwarded_time(item):
    value = str(item.get("create_time", ""))
    return int(value) if re.fullmatch(r"[0-9]{1,24}", value) else 0


def forwarded_body(item, kind):
    if kind not in ("text", "post"):
        body = FORWARDED_PLACEHOLDERS.get(kind, "[其他消息]")
        return body, body
    content = object_field(item, "body").get("content")
    if isinstance(content, str):
        content = json_object(content)
    if kind == "post":
        return (extract_post_text(content, limit=MAX_FRAME_BYTES),
                extract_post_text(content, anonymize=True, limit=MAX_FRAME_BYTES))
    body = bounded_text(content.get("text") if isinstance(content, dict) else None, MAX_FRAME_BYTES)
    return body, body


def expand_merge_forward(message_id, client, *, cfg=None):
    if client is None:
        raise FeishuContextError("离线模式无法读取合并转发，请在长连接机器人中转发或粘贴文字")
    if not valid_id(message_id):
        raise FeishuContextError("飞书合并转发消息 ID 无效")
    cfg = cfg or {}
    visited = {message_id}
    records, embedded, private_ids = [], {}, set()
    budget = MergeRequestBudget(MAX_MERGE_REQUESTS)
    header = "【合并转发聊天记录（共 {} 条）】"
    remaining = MAX_INPUT_BYTES - len((header.format(MAX_MERGE_MESSAGES) + MERGE_TRUNCATED).encode())
    embedded_bytes = MAX_INPUT_BYTES
    embedded_items = MAX_MERGE_MESSAGES * 2
    line_overhead = len(f"\n[发言人{MAX_MERGE_MESSAGES}] ".encode())
    risk_floor, urgent, incomplete, stopped = "GREEN", False, False, False

    def classify_item(item, kind):
        nonlocal risk_floor, urgent
        raw, body = forwarded_body(item, kind)
        child_urgent = bool(digest_push.nuclear_reason(raw, cfg))
        urgent |= child_urgent
        child_risk = "RED" if mouthpiece.SEVERE.search(raw) else digest_push.risk_level(raw, child_urgent)
        risk_floor = mouthpiece.max_risk(risk_floor, child_risk)
        return raw, body

    def visit(container, depth):
        nonlocal remaining, embedded_bytes, embedded_items, risk_floor, urgent, incomplete, stopped
        pages = ([(embedded.pop(container), False, False)] if container in embedded
                 else client.forwarded_pages(container, budget))
        nested = []
        for items, has_more, page_limit in pages:
            incomplete |= page_limit
            for item in sorted((item for item in items if isinstance(item, dict)), key=forwarded_time):
                child, kind = item.get("message_id"), item.get("msg_type")
                if not valid_id(child) or child in visited or not isinstance(kind, str):
                    continue
                parent = item.get("upper_message_id")
                if valid_id(parent) and parent != container:
                    item_size = len(json.dumps(item, ensure_ascii=False).encode("utf-8"))
                    if embedded_items <= 0 or item_size > embedded_bytes:
                        incomplete = True
                        if kind != "merge_forward":
                            classify_item(item, kind)
                        continue
                    embedded_items -= 1
                    embedded_bytes -= item_size
                    embedded.setdefault(parent, []).append(item)
                    continue
                if stopped or len(visited) - 1 >= MAX_MERGE_MESSAGES:
                    incomplete = stopped = True
                    visited.add(child)
                    if kind != "merge_forward":
                        classify_item(item, kind)
                    continue
                visited.add(child)
                if kind == "merge_forward":
                    if depth < MAX_MERGE_DEPTH:
                        nested.append(child)
                    else:
                        incomplete = True
                    continue
                raw, body = classify_item(item, kind)
                # A crossing record still contributes its full risk, but no partial text is kept.
                remaining -= max(len(raw.encode()), len(body.encode())) + line_overhead
                if remaining < 0:
                    incomplete = stopped = True
                    continue
                sender = object_field(item, "sender").get("id")
                sender = sender if valid_id(sender) else ""
                if sender:
                    private_ids.add(sender)
                mentions = item.get("mentions")
                if isinstance(mentions, list):
                    private_ids.update(mention["id"] for mention in mentions
                                       if isinstance(mention, dict) and valid_id(mention.get("id")))
                records.append((forwarded_time(item), sender, body))
            if stopped or (has_more and (remaining <= 0 or len(visited) - 1 >= MAX_MERGE_MESSAGES)):
                if has_more:
                    incomplete = True
                stopped = True
                return
        for child in nested:
            if stopped or remaining <= 0 or len(visited) - 1 >= MAX_MERGE_MESSAGES:
                incomplete = stopped = True
                return
            visit(child, depth + 1)
            if stopped:
                return

    try:
        visit(message_id, 0)
    except MergeRequestLimit:
        incomplete = True
    except ShadowPMError:
        raise FeishuContextError("无法读取合并转发，请核对机器人读取消息的权限") from None
    if embedded:
        incomplete = True
        for orphans in embedded.values():
            for item in orphans:
                kind = item.get("msg_type")
                if isinstance(kind, str) and kind != "merge_forward":
                    classify_item(item, kind)
    speakers = {}
    lines = []
    rendered_bytes = len((header.format(MAX_MERGE_MESSAGES) + MERGE_TRUNCATED).encode())
    for _, sender, body in sorted(records, key=lambda row: row[0]):
        speaker = speakers.setdefault(sender, len(speakers) + 1)
        # Structured sender and mention IDs can also occur in the message body.
        body = re.sub(r"@?[A-Za-z0-9_-]+",
                      lambda match: "@[成员]" if match[0].lstrip("@") in private_ids
                      or match[0].lstrip("@").startswith(("ou_", "on_")) else match[0], body)
        line = f"[发言人{speaker}] {body}"
        rendered_bytes += len(line.encode()) + 1
        if rendered_bytes > MAX_INPUT_BYTES:
            incomplete = True
            break
        lines.append(line)
    transcript = "\n".join([header.format(len(lines)), *lines])
    if incomplete:
        transcript += MERGE_TRUNCATED
        risk_floor = mouthpiece.max_risk(risk_floor, "YELLOW")
    return ForwardedContext(transcript, risk_floor, urgent, incomplete)


def dns_hostname(host):
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split("."))


def configured_resource_hosts(cfg):
    hosts = []
    for key in ("FEISHU_API_BASE", "FEISHU_BASE_URL"):
        raw = cfg.get(key, "").strip()
        if not raw:
            continue
        try:
            target = parse.urlsplit(raw)
            host = target.hostname or ""
            if (target.scheme != "https" or target.username is not None or target.port == 0
                    or not dns_hostname(host) or "." not in host or host.rsplit(".", 1)[1].isdigit()
                    or host.endswith((".local", ".localhost", ".internal", ".lan", ".home", ".localdomain"))):
                continue
        except ValueError:
            continue
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            parent = host.removeprefix("open.")
            for candidate in ((host, parent) if "." in parent else (host,)):
                if candidate not in hosts:
                    hosts.append(candidate)
    return tuple(hosts)


def parse_feishu_resource_url(url, cfg, *, legacy_doc=False):
    try:
        if not isinstance(url, str) or not url.isascii() or re.search(r"[\x00-\x20\x7f\\#]", url):
            raise ValueError
        target = parse.urlsplit(url)
        host = target.hostname or ""
        loopback = legacy_doc and host in mouthpiece.LOOPBACK_HOSTS and parse.urlsplit(
            cfg.get("FEISHU_API_BASE", "")).hostname in mouthpiece.LOOPBACK_HOSTS
        official = dns_hostname(host) and any(
            host == domain or host.endswith("." + domain) for domain in ("feishu.cn", "larkoffice.com"))
        approved = official or host in configured_resource_hosts(cfg)
        if (target.username is not None or target.port == 0 or
                not (loopback and target.scheme in ("http", "https")
                     or approved and target.scheme == "https" and target.port in (None, 443))):
            raise ValueError
        query = parse.parse_qsl(target.query, keep_blank_values=True, strict_parsing=True, max_num_fields=32)
        if any(key not in DOC_SHARE_PARAMS for key, _ in query):
            raise ValueError
        _, kind, token = target.path.split("/")
        kinds = ("docx", "wiki") if legacy_doc else RESOURCE_KINDS
        if kind not in kinds or not DOC_TOKEN.fullmatch(token):
            raise ValueError
        sub_id = None
        if not legacy_doc:
            sub_keys = {"base": ("table",), "sheets": ("sheet",), "wiki": ("table", "sheet")}
            selected = [value for key, value in query if key in sub_keys.get(kind, ())]
            if selected:
                if len(selected) != 1 or not feishu_api_bridge.valid_id(selected[0]):
                    raise ValueError
                sub_id = selected[0]
    except ValueError:
        if legacy_doc:
            raise FeishuContextError("请使用有效的飞书 HTTPS 云文档或知识库链接（/docx/ 或 /wiki/）") from None
        raise FeishuContextError("请使用有效的飞书 HTTPS 链接（/docx/、/wiki/、/base/、/sheets/ 或 /board/）") from None
    return kind, token, sub_id


def parse_feishu_doc_url(url, cfg):
    kind, token, _ = parse_feishu_resource_url(url, cfg, legacy_doc=True)
    return kind, token


def extract_feishu_urls(text, cfg, limit=2):
    urls, seen = [], set()
    for match in FEISHU_URL.finditer(text):
        if len(urls) >= limit:
            break
        url = match[0].rstrip(".,;!?")
        try:
            resource = parse_feishu_resource_url(url, cfg)
        except FeishuContextError:
            continue
        if resource not in seen:
            seen.add(resource)
            urls.append(url)
    return urls


def canonical_resource_url(url, resource):
    target = parse.urlsplit(url)
    kind, token, sub_id = resource
    canonical = f"https://{target.hostname}/{kind}/{token}"
    if sub_id is not None:
        key = "sheet" if kind == "sheets" or (kind == "wiki" and "sheet" in parse.parse_qs(target.query)) else "table"
        canonical += f"?{key}={sub_id}"
    return canonical


def normalized_alias(alias):
    return unicodedata.normalize("NFKC", alias).strip().casefold()


def read_pin_manifest(repo_root, cfg):
    try:
        text = local_files.read_text(repo_root, repo_root / PINNED_REFS, optional=True, limit=MAX_PIN_MANIFEST_BYTES)
        if not text:
            return {}, False
        manifest = json.loads(text, object_pairs_hook=mouthpiece.reject_duplicate_keys)
        reject_nul_strings(manifest)
        legacy = False
        if isinstance(manifest, dict) and manifest.get("version") == 2:
            owners = manifest.get("owners")
        elif isinstance(manifest, list) or (isinstance(manifest, dict) and manifest.get("version", 1) == 1
                                            and "refs" in manifest):
            legacy = True
            allowed = cfg.get("allowed_open_ids", csv_ids(cfg.get("FEISHU_ALLOWED_OPEN_IDS", "")))
            if len(allowed) != 1:
                raise FeishuContextError("旧版实时引用清单缺少归属，须有唯一一位宿主才能读取")
            owners = {next(iter(allowed)): manifest if isinstance(manifest, list) else manifest["refs"]}
        else:
            raise ValueError
        if not isinstance(owners, dict):
            raise ValueError
        for owner, pins in owners.items():
            if not valid_id(owner) or not isinstance(pins, list) or len(pins) > MAX_PINS:
                raise ValueError
            aliases, resources = set(), set()
            for pin in pins:
                if (not isinstance(pin, dict) or not all(isinstance(pin.get(key), str)
                        for key in ("alias", "url", "kind", "token", "title", "pinned_at"))
                        or not valid_alias(pin["alias"])):
                    raise ValueError
                try:
                    resource = parse_feishu_resource_url(pin["url"], cfg)
                except FeishuContextError:
                    raise ValueError from None
                alias = normalized_alias(pin["alias"])
                if resource != pin_resource(pin) or alias in aliases or resource in resources:
                    raise ValueError
                aliases.add(alias)
                resources.add(resource)
                pin["url"] = canonical_resource_url(pin["url"], resource)
        return owners, legacy
    except FeishuContextError:
        raise
    except (ShadowPMError, OSError, ValueError, RecursionError):
        raise FeishuContextError("实时引用清单无法安全读取，请检查 pinned_refs.json") from None


def read_pins(repo_root, cfg, open_id):
    owners, legacy = read_pin_manifest(repo_root, cfg)
    if legacy and open_id in owners:
        with local_files.locked(repo_root, (repo_root / PINNED_REFS).with_suffix(".lock")):
            owners, legacy = read_pin_manifest(repo_root, cfg)
            if legacy and open_id in owners:
                write_pin_manifest(repo_root, owners)
    return owners.get(open_id, [])


def write_pin_manifest(repo_root, owners):
    serialized = json.dumps({"version": 2, "owners": owners}, ensure_ascii=False, indent=2) + "\n"
    if len(serialized.encode("utf-8")) > MAX_PIN_MANIFEST_BYTES:
        raise FeishuContextError("实时引用清单超过 512 KiB 写入上限")
    local_files.atomic_write(repo_root, repo_root / PINNED_REFS, serialized)


def valid_alias(alias):
    return bool(normalized_alias(alias)) and len(alias) <= 64 and not re.search(r"[\x00-\x1f\x7f]", alias)


def pin_resource(pin):
    return pin["kind"], pin["token"], pin.get("sub_id")


def pin_position(pins, selector):
    norm = normalized_alias(selector)
    index = next((index for index, pin in enumerate(pins) if normalized_alias(pin["alias"]) == norm), None)
    if index is None and re.fullmatch(r"[0-9]{1,2}", selector):
        cursor = int(selector) - 1
        if 0 <= cursor < len(pins):
            return cursor
    return index


def reference_cache(cfg):
    cache = cfg.get("_reference_cache")
    return cache if cache is not None else feishu_api_bridge.FeishuBridgeCache(pin_settings(cfg)[0])


def reference_key(resource, open_id):
    return (open_id, *resource)


def fetch_resource(resource, cfg, client, open_id, *, deadline):
    feishu_api_bridge.seconds_left(deadline)
    kind, token, sub_id = resource
    bridge = cfg.get("_feishu_bridge")
    if bridge is not None:
        require_bridge_owner(cfg, open_id)
        try:
            return bridge.fetch(kind, token, sub_id, deadline=deadline)
        except ShadowPMError as exc:
            raise FeishuContextError(str(exc), exc.code) from None
    if kind not in ("docx", "wiki"):
        raise FeishuContextError("读取该类型的飞书链接需要配置 FEISHU_API_SKILL_DIR")
    if client is None:
        raise FeishuContextError("离线模式无法读取飞书云文档，请在长连接机器人中使用")
    result = client.fetch_doc_markdown(kind, token, open_id=open_id, deadline=deadline)
    feishu_api_bridge.seconds_left(deadline)
    return result


def cached_reference(resource, cfg, client, open_id, cache, *, deadline, fresh=False):
    def load():
        title, body, _, _ = fetch_resource(resource, cfg, client, open_id, deadline=deadline)
        if not body.strip():
            raise FeishuContextError("飞书资源暂无可读取的正文")
        kind, token, _ = resource
        return (mask_secrets(title, cfg) or kind, kind, token,
                feishu_api_bridge.limited_content(mask_secrets(body, cfg)))

    return cache.fetch(reference_key(resource, open_id), load, fresh=fresh)


def pin_label(value, cfg, redactor):
    if redactor is not None:
        value = mouthpiece.sanitize_reference_text(value, cfg, redactor)
    return " ".join(value.split()).replace("`", "'")[:120]


def list_pins(repo_root, cfg, open_id):
    pins = read_pins(repo_root, cfg, open_id)
    if not pins:
        return "暂无挂载的飞书实时引用"
    redactor = mouthpiece.reference_redactor(repo_root, cfg)
    cache = reference_cache(cfg)
    lines = []
    for index, pin in enumerate(pins, start=1):
        age = cache.age(reference_key(pin_resource(pin), open_id))
        status = "待拉取" if age is None else f"已缓存 {age}秒前"
        alias, title = (pin_label(pin[key], cfg, redactor) for key in ("alias", "title"))
        lines.append(f"{index}. `{alias}` · {pin['kind']} · `{title}` · {status}")
    return "\n".join(lines)


def manage_pin(route, arg, cfg, repo_root, client, open_id):
    if not valid_id(open_id):
        raise FeishuContextError("实时引用需要有效的宿主 open_id")
    path = repo_root / PINNED_REFS
    lock = path.with_suffix(".lock")
    if route == "unpin":
        if not arg:
            return card_result("Shadow PM · 实时引用", "用法 **/unpin <别名或编号>**")
        with local_files.locked(repo_root, lock):
            owners, _ = read_pin_manifest(repo_root, cfg)
            pins = owners.get(open_id, [])
            index = pin_position(pins, arg)
            if index is None:
                raise FeishuContextError("未找到实时引用，请用 /pins 查看可用别名或编号")
            pins.pop(index)
            if not pins:
                owners.pop(open_id)
            write_pin_manifest(repo_root, owners)
        return card_result("Shadow PM · 已卸载实时引用", "可用 /pins 查看剩余引用")

    fields = arg.split(maxsplit=1)
    if not fields:
        return card_result("Shadow PM · 实时引用", "用法 **/pin <飞书链接> [别名]**")
    url = fields[0]
    resource = parse_feishu_resource_url(url, cfg)
    kind, token, sub_id = resource
    alias = fields[1].strip() if len(fields) == 2 else sub_id or token
    if not valid_alias(alias):
        raise FeishuContextError("实时引用别名须为 1–64 字符的单行文本")
    redactor = mouthpiece.reference_redactor(repo_root, cfg)
    cap = cfg.get("_max_pins", pin_settings(cfg)[1])
    norm = normalized_alias(alias)

    def position(pins):
        index = next((index for index, pin in enumerate(pins) if pin_resource(pin) == resource), None)
        if any(other != index and normalized_alias(pin["alias"]) == norm for other, pin in enumerate(pins)):
            raise FeishuContextError("该实时引用别名已占用")
        if index is None and len(pins) >= cap:
            raise FeishuContextError(f"实时引用已达 {cap} 条上限，请先用 /unpin 卸载")
        return index

    position(read_pins(repo_root, cfg, open_id))
    ref = cached_reference(resource, cfg, client, open_id, reference_cache(cfg),
                           deadline=time.monotonic() + PIN_SYNC_TIMEOUT, fresh=True)
    title = pin_label(ref.title, cfg, redactor) or kind
    pin = dict(alias=alias, url=canonical_resource_url(url, resource), kind=kind, token=token, sub_id=sub_id, title=title,
               pinned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    with local_files.locked(repo_root, lock):
        owners, _ = read_pin_manifest(repo_root, cfg)
        pins = owners.setdefault(open_id, [])
        index = position(pins)
        if index is None:
            pins.append(pin)
        else:
            pins[index] = pin
        write_pin_manifest(repo_root, owners)
    return card_result("Shadow PM · 已挂载实时引用", f"`{pin_label(alias, cfg, redactor)}` · {kind} · `{title}`")


def collect_references(text, cfg, repo_root, client, open_id):
    deadline = time.monotonic() + REFERENCE_TIMEOUT
    bridge = cfg.get("_feishu_bridge")
    warnings = []
    resources = {}
    if bridge is not None:
        for index, url in enumerate(extract_feishu_urls(text, cfg), start=1):
            resources[parse_feishu_resource_url(url, cfg)] = f"消息内链接 {index}"
    try:
        pins = read_pins(repo_root, cfg, open_id)
        cap = cfg.get("_max_pins", pin_settings(cfg)[1])
        if len(pins) > cap:
            warnings.append(f"实时引用超过 FEISHU_MAX_PINS，本次仅挂载前 {cap} 条")
        for index, pin in enumerate(pins[:cap], start=1):
            resources.setdefault(pin_resource(pin), f"挂载引用 {index}")
    except FeishuContextError:
        warnings.append("实时引用清单无法读取，本次已跳过")
    if not resources:
        return "", "\n".join(warnings)
    try:
        mouthpiece.reference_redactor(repo_root, cfg)
    except ShadowPMError:
        warnings.append("实时引用缺少有效的脱敏映射，本次已跳过")
        return "", "\n".join(warnings)
    sections = []
    cache = reference_cache(cfg)
    for resource, label in resources.items():
        if time.monotonic() >= deadline:
            warnings.append("实时引用读取超时，其余引用本次已跳过")
            break
        try:
            ref = cached_reference(resource, cfg, client, open_id, cache, deadline=deadline)
            sections.append(f"## {label} · {ref.title}\n\n{ref.content}")
        except (ShadowPMError, OSError, ValueError, RecursionError):
            warnings.append(f"{label} 暂不可读，本次已跳过")
    return "\n\n".join(sections), "\n".join(warnings)


def resolve_sync_filename(name, doc_id):
    if name is None:
        if not isinstance(doc_id, str) or not DOC_TOKEN.fullmatch(doc_id):
            raise FeishuContextError("飞书云文档标识无效")
        if len(doc_id) > 48:
            digest = base64.b32encode(hashlib.sha256(doc_id.encode()).digest()).decode().rstrip("=").lower()
            return f"50-feishu.{digest}.md"
        # Preserve distinct IDs even on a case-insensitive filesystem.
        upper = sum(1 << index for index, char in enumerate(doc_id) if char.isupper())
        suffix = f".{upper:x}" if upper else ""
        return f"50-feishu-{doc_id}{suffix}.md"
    name = name.strip()
    if not SYNC_FILENAME.fullmatch(name) or ".." in name or "redaction_map" in name.casefold():
        raise FeishuContextError("文件名须为安全的 .md 文件名，例如 project-status.md")
    return name


def kb_inventory(repo_root, cfg):
    inventory = mouthpiece.KnowledgeInventory()
    _, curated, redactor, synced = mouthpiece.prepare(repo_root, cfg, include_synced=True, inventory=inventory)
    ref_redactor = mouthpiece.reference_redactor(repo_root, cfg, redactor)
    files = [
        (mouthpiece.sanitize_reference_text(name, cfg, ref_redactor)
         if name.startswith("synced/")
         else (mouthpiece.mask_wire_text(redactor.redact(name, outbound=False), cfg)
               if redactor else mouthpiece.mask_wire_text(name, cfg)), count)
        for name, count in inventory.files
    ]
    return files, len(curated) + len(synced), mouthpiece.kb_char_limit(cfg), inventory.truncated


def kb_status(inventory):
    _, total, limit, truncated = inventory
    return f"已挂载 {total} 字符 / 知识库预算 {limit} 字符 · " + ("已启用截断" if truncated else "未截断")


def sync_document(arg, cfg, repo_root, client, open_id):
    fields = arg.split(maxsplit=1)
    if not fields:
        return card_result("Shadow PM · 知识库同步", "用法：**/sync <飞书链接> [文件名.md]** 或 **/同步**")
    bridge = cfg.get("_feishu_bridge")
    if bridge is not None:
        kind, token, sub_id = parse_feishu_resource_url(fields[0], cfg)
    else:
        try:
            kind, token = parse_feishu_doc_url(fields[0], cfg)
        except FeishuContextError:
            kind, token, _ = parse_feishu_resource_url(fields[0], cfg)
        sub_id = None
    requested_name = resolve_sync_filename(fields[1], token) if len(fields) > 1 else None
    if bridge is None and kind in ("docx", "wiki") and client is None:
        raise FeishuContextError("离线模式无法同步飞书云文档，请在长连接机器人中使用 /sync")
    mouthpiece.kb_char_limit(cfg)
    redactor = mouthpiece.reference_redactor(repo_root, cfg)
    redaction_map = (repo_root / cfg.get("REDACTION_MAP_PATH", "kb/private/redaction_map.json")).resolve()

    def checked_target(filename):
        target = repo_root / mouthpiece.SYNCED_KB / filename
        try:
            resolved = target.resolve()
            # Compare case-insensitively as macOS commonly uses case-insensitive volumes.
            if str(resolved).casefold() == str(redaction_map).casefold():
                raise FeishuContextError("知识库同步不能覆盖 REDACTION_MAP_PATH")
            local_files.file_info(repo_root, target)
        except FileNotFoundError:
            pass
        except (OSError, RuntimeError):
            raise FeishuContextError("知识库目标须为仓库内的普通文件，禁止符号链接") from None
        return target

    if requested_name or kind == "docx":
        checked_target(requested_name or resolve_sync_filename(None, token))
    title, content, doc_id, auth_mode = fetch_resource((kind, token, sub_id), cfg, client, open_id,
                                                     deadline=time.monotonic() + PIN_SYNC_TIMEOUT)
    if sub_id and bridge is not None:
        identity = hashlib.sha256(f"{kind}/{doc_id}/{sub_id}".encode("ascii")).hexdigest()[:32]
        filename = requested_name or f"50-feishu-{identity}.md"
    else:
        filename = requested_name or resolve_sync_filename(None, doc_id)
    target = checked_target(filename)
    content = content.strip()
    if not content:
        raise FeishuContextError("飞书云文档正文为空")
    title = mouthpiece.sanitize_reference_text(title, cfg, redactor)
    content = mouthpiece.sanitize_reference_text(content, cfg, redactor)
    if title and not content.startswith("# "):
        content = "# " + " ".join(title.split()) + "\n\n" + content
    try:
        content = bounded_text(content)
        local_files.atomic_write(repo_root, target, content)
    except ValueError:
        raise FeishuContextError("飞书云文档内容无效或超过 512 KiB") from None
    except OSError:
        raise FeishuContextError("知识库写入失败，请检查目录权限及符号链接") from None
    return card_result("🟢 知识库同步完成 (GREEN)",
                       f"`{mouthpiece.SYNCED_KB.as_posix()}/{filename}`\n\n{auth_mode} · 已同步 {len(content)} 字符\n\n"
                       + kb_status(kb_inventory(repo_root, cfg)))


def notify_host(level, message, source, cfg, *, urgent=False):
    try:
        allowed = urgent or digest_push.should_interrupt(source, cfg)
    except ShadowPMError:
        # A malformed quiet-hours setting must not prevent returning the card.
        return
    if allowed:
        digest_push.best_effort_notice(level, message)


BOT_DM_INBOX = Path("logs/bot_dm_inbox.jsonl")
BOT_DM_LOCK = Path("logs/.bot_dm_inbox.lock")


def append_dm_deferred(repo_root, open_id, title, body, color, risk, *, limit_confirmation=False, now=None):
    now = now or digest_push.datetime.now()
    entry = {
        "id": uuid4().hex,
        "open_id": open_id,
        "title": title,
        "markdown_body": body,
        "header_color": color,
        "risk_level": risk,
        "limit_confirmation": bool(limit_confirmation),
        "created_at": now.strftime("%Y-%m-%dT%H:%M"),
    }
    with local_files.locked(repo_root, repo_root / BOT_DM_LOCK):
        current = local_files.read_text(repo_root, repo_root / BOT_DM_INBOX, optional=True, limit=MAX_INPUT_BYTES)
        lines = [line for line in current.splitlines() if line.strip()]
        lines.append(json.dumps(entry, ensure_ascii=False))
        local_files.atomic_write(repo_root, repo_root / BOT_DM_INBOX, "\n".join(lines) + "\n")
    return entry["id"]


def read_dm_deferred(repo_root):
    text = local_files.read_text(repo_root, repo_root / BOT_DM_INBOX, optional=True, limit=MAX_INPUT_BYTES)
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and valid_id(item.get("open_id")) and isinstance(item.get("id"), str):
            entries.append(item)
    return entries


def drain_dm_deferred(client, cfg, repo_root=ROOT, *, now=None):
    now = now or digest_push.datetime.now()
    if digest_push.is_off_hours(now, cfg):
        return 0
    allowed_open = cfg["allowed_open_ids"] if "allowed_open_ids" in cfg else csv_ids(
        cfg.get("FEISHU_ALLOWED_OPEN_IDS", ""))
    try:
        local_files.file_info(repo_root, repo_root / BOT_DM_INBOX)
    except FileNotFoundError:
        return 0
    with local_files.locked(repo_root, repo_root / BOT_DM_LOCK):
        pending = read_dm_deferred(repo_root)
    if not pending:
        return 0
    delivered_ids = set()
    for item in pending:
        if item["open_id"] not in allowed_open:
            continue
        client.send_direct_card(
            item["open_id"],
            item.get("title", "Shadow PM"),
            item.get("markdown_body", ""),
            item.get("header_color", "blue"),
            limit_confirmation=bool(item.get("limit_confirmation", False)),
        )
        delivered_ids.add(item["id"])
    if delivered_ids:
        with local_files.locked(repo_root, repo_root / BOT_DM_LOCK):
            current = read_dm_deferred(repo_root)
            remaining = [json.dumps(item, ensure_ascii=False) for item in current if item["id"] not in delivered_ids]
            local_files.atomic_write(repo_root, repo_root / BOT_DM_INBOX,
                                     ("\n".join(remaining) + "\n") if remaining else "")
    return len(delivered_ids)


def render_command(text, cfg, repo_root, *, notify=False, recipient_open_id=None, urgent_notified=None,
                   memory=None, client=None, forwarded=None, generation=None, clear_admitted=False):
    kind = "merge_forward" if forwarded is not None else "mouthpiece"
    route, arg = ("mouthpiece", text) if kind == "merge_forward" else route_command(text)
    if route == "help":
        return card_result("Shadow PM · 指令", HELP)
    if route == "clear":
        if memory is not None:
            if generation is None:
                memory.clear(recipient_open_id)
            elif not clear_admitted:
                raise FeishuContextError("未能在接收时确认清空指令，请重发 /clear")
        return card_result("🟢 Shadow PM · 上下文已清空 (GREEN)", "你的近期对话上下文已清空")
    if route == "kb":
        inventory = kb_inventory(repo_root, cfg)
        files = "\n".join(f"- `{name}` · {count} 字符（原文）" for name, count in inventory[0])
        return card_result("🟢 Shadow PM · 知识库 (GREEN)",
                           kb_status(inventory) + "\n\n" + (files or "暂无可读取的 Markdown 文件")
                           + f"\n\n**飞书实时引用 · 剩余 {inventory[2] - inventory[1]} 字符**\n"
                           + list_pins(repo_root, cfg, recipient_open_id))
    if route == "pins":
        return card_result("Shadow PM · 飞书实时引用", list_pins(repo_root, cfg, recipient_open_id))
    if route == "refresh":
        reference_cache(cfg).clear_owner(recipient_open_id)
        return card_result("Shadow PM · 已清空实时引用缓存", "下次使用时将重新读取飞书")
    if route in ("pin", "unpin"):
        return manage_pin(route, arg, cfg, repo_root, client, recipient_open_id)
    if route == "sync":
        return sync_document(arg, cfg, repo_root, client, recipient_open_id)
    turns, current_generation = memory.snapshot(recipient_open_id, generation) if memory is not None else ((), 0)
    if generation is None:
        generation = current_generation
    if route in ("digest", "radar"):
        fields = arg.split(maxsplit=1)
        force = bool(fields and fields[0] in ("--force", "force"))
        if force:
            arg = fields[1] if len(fields) == 2 else ""
        inherited = {}
        if not arg and turns and (route == "radar" or turns[-1].kind == "merge_forward"):
            latest = turns[-1]
            arg = latest.source
            inherited = {"min_risk": latest.risk_floor, "inherited_urgent": latest.urgent,
                         "incomplete": latest.incomplete}
        refs, warnings = (("", "") if route == "radar" and not arg
                          else collect_references(f"{text}\n{arg}", cfg, repo_root, client, recipient_open_id))
        if refs:
            inherited["extra_reference_docs"] = refs
        result = render_report(route, arg, cfg, repo_root, force=force, deliver=notify,
                               recipient_open_id=recipient_open_id, urgent_notified=urgent_notified, **inherited)
        return with_reference_warnings(result, warnings)

    own_urgent = (forwarded is not None and forwarded.urgent) or bool(digest_push.nuclear_reason(text, cfg))
    current_risk = "RED" if mouthpiece.SEVERE.search(text) else digest_push.risk_level(text, own_urgent)
    min_risk = mouthpiece.max_risk(current_risk, forwarded.risk_floor if forwarded else None,
                                   *(turn.risk_floor for turn in turns))
    context = {"session_context": recent_context(turns)} if turns else {}
    if min_risk != "GREEN":
        context["min_risk"] = min_risk
    try:
        refs, warnings = collect_references(text, cfg, repo_root, client, recipient_open_id)
        if refs:
            context["extra_reference_docs"] = refs
        parsed, _ = mouthpiece.process(text, cfg, repo_root, **context)
    except (ShadowPMError, OSError, ValueError, RecursionError):
        if notify and own_urgent:
            notify_host("RED", "飞书消息处理失败，请检查本地配置与 LLM 连接", text, cfg, urgent=True)
            if urgent_notified is not None:
                urgent_notified.append(True)
        raise
    role, risk = parsed["sender_role"], parsed["risk_level"]
    draft = parsed["reply_draft"].partition(mouthpiece.REFERENCE)[0]
    if risk == "RED":
        # Model-derived summaries can also repeat unverified dates or commitments.
        draft = mouthpiece.RED_LOCK_PREFIX + mouthpiece.STALL.get(role, mouthpiece.STALL["客户"])
        facts, alert = "事项涉及高风险变更或质询，事实待核实", "请人工核对并确认回复口径"
        if notify:
            notify_host("RED", "飞书回复草稿已加锁，请人工审阅", text, cfg, urgent=own_urgent)
            if own_urgent and urgent_notified is not None:
                urgent_notified.append(True)
    else:
        facts, alert = parsed["tldr_facts"], parsed["trap_alert"]
    incomplete = forwarded is not None and forwarded.incomplete
    if incomplete:
        alert += MERGE_TRUNCATED
    if memory is not None:
        memory.record(recipient_open_id, generation, kind, text, draft, risk, role, cfg,
                      repo_root=repo_root, risk_floor=min_risk, urgent=own_urgent, incomplete=incomplete)
    marker = f"{RISK_ICON[risk]} {risk}"
    body = (f"**识别角色**：{role}　｜　**风险等级**：{marker}\n\n"
            f"**事实摘要**：{facts}\n\n**避坑提示**：{alert}\n\n"
            f"**回复草稿（可直接复制）**：\n{draft}")
    return with_reference_warnings(card_result(f"{RISK_ICON[risk]} Shadow PM · {risk}", body, RISK_COLOR[risk], risk),
                                   warnings)


def with_reference_warnings(result, warnings):
    if warnings:
        result["markdown_body"] += "\n\n**实时引用提示**\n" + warnings
    return result


def render_report(route, arg, cfg, repo_root, *, force, deliver, recipient_open_id=None, urgent_notified=None,
                  min_risk=None, inherited_urgent=False, incomplete=False, extra_reference_docs=""):
    is_radar = route == "radar"
    name = "变更影响确认卡" if is_radar else "项目摘要"
    if is_radar and not arg:
        return card_result(f"{RISK_ICON['GREEN']} {name} (GREEN)",
                           "请在 **/radar** 或 **/变更** 后粘贴变更内容")
    extra = {"alert_on_urgent_failure": True, "urgent_notified": urgent_notified} if deliver else {}
    if min_risk is not None or inherited_urgent:
        extra.update(min_risk=min_risk, inherited_urgent=inherited_urgent)
    if extra_reference_docs:
        extra["extra_reference_docs"] = extra_reference_docs
    if is_radar:
        result = change_radar.process_change(arg, cfg, repo_root, force=force or not deliver, dry_run=True, **extra)
    else:
        if deliver:
            extra["preview_quiet_inbox"] = False
        result = digest_push.run_digest(cfg, repo_root, event_text=arg or None, slot="event",
                                       force=force or not deliver, dry_run=True, **extra)
    risk = result["risk_level"]
    pending = is_radar and result["status"] == "pending_review"
    label = " · 高危熔断" if risk == "RED" else ""
    if pending:
        label += " · 待补齐接口人"
    title = f"{RISK_ICON[risk]} {name}{label} ({risk})"
    color = {"GREEN": "orange" if is_radar else "blue"}.get(risk, RISK_COLOR[risk])
    limit_confirmation = is_radar
    if is_radar:
        body = result["confirmation_card"]
        warnings = list(result.get("warnings") or [])
        if pending and not warnings:
            warnings = ["接口人依据不足，需宿主补齐确认"]
        if warnings:
            heading = "**待人工复核**" if pending else "**校验提示**"
            body += f"\n\n{heading}\n" + "\n".join("- " + warning for warning in warnings)
    else:
        body = result.get("markdown") or result.get("message") or "摘要暂不可用，请稍后再试"
    if incomplete:
        body += "\n" + MERGE_TRUNCATED
    if deliver:
        now = digest_push.datetime.now()
        if result.get("urgent") is True:
            digest_push.best_effort_notice("RED", name + "已生成，请立即核实")
        elif not force and digest_push.is_off_hours(now, cfg) and (
            result.get("markdown") or result.get("status") == "deferred_to_morning"
        ):
            deferred = result.get("deferred_markdown", result.get("markdown"))
            if deferred and incomplete:
                deferred += "\n" + MERGE_TRUNCATED
            if deferred:
                if is_radar:
                    deferred_body = card_body(body, cfg, limit_confirmation=True)
                else:
                    deferred_body = card_text(deferred, cfg)
                if valid_id(recipient_open_id):
                    append_dm_deferred(repo_root, recipient_open_id, title, deferred_body, color, risk,
                                       limit_confirmation=is_radar, now=now)
                else:
                    if is_radar:
                        deferred_body = digest_push.render_risk(deferred_body, risk)
                    digest_push.append_report(repo_root / digest_push.INBOX,
                                              digest_push.report_entry(name, now, deferred_body), repo_root)
            override = "/radar --force <变更内容>" if is_radar else "/digest --force"
            body = f"当前处于下班免打扰时段，常规内容已暂存晨间私聊队列。如需立即查看，请发送 `{override}`"
            limit_confirmation = False
    card = card_result(title, body, color, risk)
    if limit_confirmation:
        card["_limit_confirmation"] = True
    return card


def direct_message_text(message):
    content = json_object(bounded_text(message.get("content"), MAX_FRAME_BYTES))
    return (extract_post_text(content) if message["message_type"] == "post"
            else bounded_text(content.get("text")))


def is_clear_event(event, bot_open_id):
    message = event["event"]["message"]
    if message.get("message_type") not in ("text", "post"):
        return False
    try:
        text = direct_message_text(message).strip()
        possible = MENTION.sub("", text, count=1).strip()
        if possible and route_command(possible)[0] == "clear":
            validated = strip_leading_mention(text, message, bot_open_id)
            return bool(validated and route_command(validated)[0] == "clear")
    except (ShadowPMError, ValueError, RecursionError):
        pass
    return False


def handle_event(event, cfg, repo_root=ROOT, *, extra_secrets=(), notify=False, bot_open_id=None,
                 client=None, memory=None, generation=None, clear_admitted=False, bridge=None, bridge_cache=None):
    if not is_authorized(event, cfg):
        return None
    message = event["event"]["message"]
    sender_open_id = event["event"]["sender"]["sender_id"]["open_id"]
    delivery_target = "direct_dm" if message["chat_type"] == "group" else "reply"
    try:
        attached = bridge if bridge is not None else cfg.get("_feishu_bridge")
        if attached is not None or cfg.get("FEISHU_API_SKILL_DIR", "").strip():
            require_bridge_owner(cfg, sender_open_id)
            cfg = cfg.copy()
            if attached is not None:
                attach_bridge(cfg, attached)
            else:
                configure_references(cfg)
    except ShadowPMError as exc:
        return dict(card_result("🔴 Shadow PM · 处理失败 (RED)", card_text(str(exc), cfg), "red", "RED"),
                    delivery_target=delivery_target)
    message_type = message.get("message_type")
    if message_type not in ("text", "post", "merge_forward"):
        return dict(card_result("Shadow PM", "当前仅支持文字消息（包括富文本和合并转发），请粘贴文字或输入 /help"),
                    delivery_target=delivery_target)
    if extra_secrets:
        cfg = {**cfg, "_extra_credentials": (*cfg.get("_extra_credentials", ()), *extra_secrets)}
    if client is not None:
        cfg = {**cfg, "_active_credentials": client.secrets}
    forwarded = None
    try:
        if message_type == "merge_forward":
            forwarded = expand_merge_forward(message["message_id"], client, cfg=cfg)
            text = forwarded.text
        elif clear_admitted:
            text = "/clear"
        else:
            text = direct_message_text(message)
    except FeishuContextError as exc:
        return dict(card_result("🔴 Shadow PM · 处理失败 (RED)", card_text(str(exc), cfg), "red", "RED"),
                    delivery_target=delivery_target)
    except (ValueError, RecursionError):
        return dict(card_result(f"{RISK_ICON['RED']} Shadow PM · 输入无效 (RED)",
                                "请发送非空且不超过 512 KiB 的有效文字", "red", "RED"),
                    delivery_target=delivery_target)
    urgent_notified = []
    try:
        if bridge_cache is not None:
            cfg = {**cfg, "_reference_cache": bridge_cache}
        if message_type != "merge_forward":
            text = strip_leading_mention(text, message, bot_open_id or cfg.get("FEISHU_BOT_OPEN_ID"))
        if not text:
            return dict(card_result("Shadow PM", "请输入文字或输入 /help 查看指令"),
                        delivery_target=delivery_target)
        if message_type != "merge_forward" and route_command(text)[0] == "help":
            delivery_target = "reply"
        result = render_command(text, cfg, repo_root, notify=notify,
                                recipient_open_id=sender_open_id, urgent_notified=urgent_notified,
                                memory=memory, client=client, forwarded=forwarded, generation=generation,
                                clear_admitted=clear_admitted)
        # Sanitize the offline result too. The REST boundary repeats this with the
        # token actually used for the request, which may have just been refreshed.
        result["title"] = card_text(result["title"], cfg)
        result["markdown_body"] = card_body(result["markdown_body"], cfg,
                                            limit_confirmation=result.get("_limit_confirmation", False))
    except FeishuContextError as exc:
        result = card_result("🔴 Shadow PM · 处理失败 (RED)", card_text(str(exc), cfg), "red", "RED")
    except (ShadowPMError, OSError, ValueError, RecursionError):
        if notify and not urgent_notified:
            notify_host("ERROR", "飞书消息处理失败，请检查本地配置与 LLM 连接", text, cfg)
        result = card_result(f"{RISK_ICON['RED']} Shadow PM · 处理失败 (RED)",
                             "生成失败，请检查本地配置或稍后重试", "red", "RED")
    return dict(result, delivery_target=delivery_target)


def varint(value):
    if not 0 <= value < 1 << 64:
        raise ValueError("Protobuf 整数越界")
    encoded = bytearray()
    while value >= 128:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def read_varint(data, offset):
    value = 0
    for shift in range(0, 64, 7):
        if offset == len(data):
            break
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            break
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("Protobuf varint 无效")


def protobuf_fields(data):
    offset = 0
    while offset < len(data):
        tag, offset = read_varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if not 1 <= number < 1 << 29:
            raise ValueError("Protobuf 字段编号无效")
        if wire == 0:
            value, offset = read_varint(data, offset)
            yield number, wire, value
            continue
        if wire == 2:
            size, offset = read_varint(data, offset)
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
        else:
            raise ValueError("Protobuf wire type 无效")
        end = offset + size
        if end > len(data):
            raise ValueError("Protobuf 字段被截断")
        yield number, wire, data[offset:end] if wire == 2 else None
        offset = end


def bytes_field(number, value):
    return varint((number << 3) | 2) + varint(len(value)) + value


def signed32(value):
    value &= (1 << 32) - 1
    return value - (1 << 32) if value >= 1 << 31 else value


def encode_int32(value):
    if not -(1 << 31) <= value < 1 << 31:
        raise ValueError("Protobuf int32 越界")
    return value % (1 << 64)


@dataclass(repr=False)
class Frame:
    SeqID: int = 0
    LogID: int = 0
    service: int = 0
    method: int = 0
    headers: list = field(default_factory=list)
    payloadEncoding: str = ""
    payloadType: str = ""
    payload: bytes = b""
    LogIDNew: str = ""

    def encode(self):
        parts = [bytes([index << 3]) + varint(value) for index, value in enumerate(
            (self.SeqID, self.LogID, encode_int32(self.service), encode_int32(self.method)), 1)]
        parts.extend(bytes_field(5, bytes_field(1, key.encode()) + bytes_field(2, value.encode()))
                     for key, value in self.headers)
        for index, value in ((6, self.payloadEncoding), (7, self.payloadType),
                             (8, self.payload), (9, self.LogIDNew)):
            if value:
                parts.append(bytes_field(index, value if index == 8 else value.encode()))
        return b"".join(parts)

    @classmethod
    def decode(cls, data):
        frame = cls()
        numbers = {1: "SeqID", 2: "LogID", 3: "service", 4: "method"}
        strings = {6: "payloadEncoding", 7: "payloadType", 9: "LogIDNew"}
        required = set(numbers)
        header_bytes = 0
        for number, wire, value in protobuf_fields(data):
            if 1 <= number <= 9 and wire != (0 if number in numbers else 2):
                raise ValueError("Protobuf Frame wire type 无效")
            if number in numbers:
                required.discard(number)
                setattr(frame, numbers[number], signed32(value) if number in (3, 4) else value)
            elif number in strings:
                setattr(frame, strings[number], value.decode())
            elif number == 5:
                header_bytes += len(value)
                if len(frame.headers) >= MAX_HEADERS or header_bytes > MAX_HEADER_BYTES:
                    raise ValueError("Protobuf Frame headers 超限")
                frame.headers.append(decode_header(value))
            elif number == 8:
                frame.payload = value
        if required:
            raise ValueError("Protobuf Frame 缺少必填字段")
        return frame


def decode_header(data):
    fields = {}
    for number, wire, value in protobuf_fields(data):
        if number in (1, 2):
            if wire != 2:
                raise ValueError("Protobuf Header wire type 无效")
            fields[number] = value.decode()
    if len(fields) != 2:
        raise ValueError("Protobuf Header 缺少必填字段")
    return fields[1], fields[2]


class WebSocketError(ShadowPMError):
    pass


class SocketReader:
    def __init__(self, sock):
        self.sock = sock
        self.buffer = bytearray()

    def receive(self):
        chunk = self.sock.recv(16384)
        if not chunk:
            raise WebSocketError("飞书 WebSocket 已断开")
        self.buffer.extend(chunk)

    def http_headers(self, *, upgrade=False):
        deadline = time.monotonic() + IO_TIMEOUT
        while True:
            end = self.buffer.find(b"\r\n\r\n")
            if end >= 0:
                if end > MAX_HTTP_HEADER:
                    break
                status, *headers = self.pop(end + 4)[:-4].decode("iso-8859-1").split("\r\n")
                match = re.fullmatch(r"HTTP/1\.[01] (\d{3})(?: .*)?", status)
                if not match or (upgrade and not status.startswith("HTTP/1.1 ")):
                    break
                parsed = {}
                for line in headers:
                    name, sep, value = line.partition(":")
                    if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~\w-]+", name, re.ASCII):
                        raise WebSocketError("飞书连接握手响应无效")
                    parsed.setdefault(name.lower(), []).append(value.strip())
                return int(match[1]), parsed
            if len(self.buffer) > MAX_HTTP_HEADER or time.monotonic() >= deadline:
                break
            self.receive()
        raise WebSocketError("飞书连接握手响应无效")

    def pop(self, count):
        result = bytes(self.buffer[:count])
        del self.buffer[:count]
        return result

    def exact(self, count, *, idle=False):
        deadline = None if idle and not self.buffer else time.monotonic() + IO_TIMEOUT
        while len(self.buffer) < count:
            try:
                self.receive()
            except socket.timeout:
                if deadline is not None:
                    raise WebSocketError("飞书 WebSocket 帧接收超时") from None
                continue
            if deadline is None:
                deadline = time.monotonic() + IO_TIMEOUT
            if time.monotonic() >= deadline and len(self.buffer) < count:
                raise WebSocketError("飞书 WebSocket 帧接收超时")
        return self.pop(count)


def masked_payload(data, key):
    return bytes(byte ^ key[index % 4] for index, byte in enumerate(data))


def websocket_authority(target, *, include_default=False):
    host = target.hostname
    host = f"[{host}]" if ":" in host else host
    port = target.port
    if include_default:
        port = port or (443 if target.scheme == "wss" else 80)
    return f"{host}:{port}" if port else host


class WebSocket:
    def __init__(self, sock, reader):
        self.sock = sock
        self.reader = reader
        self.write_lock = threading.Lock()
        self.close_sent = False

    @classmethod
    def connect(cls, url, cfg, *, stop_event=None, on_socket=None):
        def check_stop():
            if stop_event is not None and stop_event.is_set():
                raise WebSocketError("飞书 WebSocket 连接已中止", 3)

        def register(handle):
            if on_socket is not None:
                on_socket(handle)

        target, active = route_url(url, cfg, websocket=True)
        secure = target.scheme == "wss"
        proxy_url = active.get("https" if secure else "http")
        proxy = parse.urlsplit(proxy_url) if proxy_url else None
        address = ((proxy.hostname, proxy.port or 80) if proxy else
                   (target.hostname, target.port or (443 if secure else 80)))
        sock = None
        try:
            check_stop()
            infos = socket.getaddrinfo(address[0], address[1], 0, socket.SOCK_STREAM)
            last_error = None
            for family, socktype, proto, _, sockaddr in infos:
                check_stop()
                candidate = None
                try:
                    candidate = socket.socket(family, socktype, proto)
                    candidate.settimeout(IO_TIMEOUT)
                    register(candidate)
                    candidate.connect(sockaddr)
                    sock = candidate
                    break
                except OSError as exc:
                    last_error = exc
                    if candidate is not None:
                        register(None)
                        candidate.close()
            if sock is None:
                raise last_error or OSError("无法连接目标地址")
            check_stop()
            reader = SocketReader(sock)
            if proxy:
                authority = websocket_authority(target, include_default=True)
                headers = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
                if proxy.username is not None:
                    user = parse.unquote(proxy.username)
                    password = parse.unquote(proxy.password or "")
                    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
                    headers.append(f"Proxy-Authorization: Basic {auth}")
                sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
                status, _ = reader.http_headers()
                if status != 200 or reader.buffer:
                    raise WebSocketError("飞书 WebSocket 代理隧道握手失败")
            check_stop()
            if secure:
                sock = ssl.create_default_context().wrap_socket(
                    sock, server_hostname=target.hostname, do_handshake_on_connect=False,
                )
                register(sock)
                check_stop()
                if hasattr(sock, "do_handshake"):
                    sock.do_handshake()
                reader = SocketReader(sock)
            check_stop()
            key = base64.b64encode(os.urandom(16)).decode()
            path = target.path or "/"
            if target.query:
                path += "?" + target.query
            sock.sendall((
                f"GET {path} HTTP/1.1\r\nHost: {websocket_authority(target)}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii"))
            status, headers = reader.http_headers(upgrade=True)
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            connection = {token.strip().lower() for value in headers.get("connection", [])
                          for token in value.split(",")}
            if (status != 101 or "upgrade" not in connection
                    or [value.lower() for value in headers.get("upgrade", [])] != ["websocket"]
                    or headers.get("sec-websocket-accept") != [accept]
                    or "sec-websocket-extensions" in headers or "sec-websocket-protocol" in headers):
                raise WebSocketError("飞书 WebSocket Upgrade 校验失败")
            check_stop()
            register(None)
            return cls(sock, reader)
        except (OSError, ValueError, ShadowPMError):
            register(None)
            if sock is not None:
                sock.close()
            raise WebSocketError("飞书 WebSocket 连接或握手失败", 3) from None

    def send(self, opcode, data):
        length = len(data)
        if length > MAX_FRAME_BYTES or (opcode >= 8 and length > 125):
            raise WebSocketError("飞书 WebSocket 发送帧超限")
        if length < 126:
            size = bytes([128 | length])
        elif length < 65536:
            size = b"\xfe" + struct.pack(">H", length)
        else:
            size = b"\xff" + struct.pack(">Q", length)
        mask = os.urandom(4)
        wire = bytes([128 | opcode]) + size + mask + masked_payload(data, mask)
        with self.write_lock:
            if self.close_sent:
                return
            self.close_sent = opcode == 8
            try:
                self.sock.sendall(wire)
            except OSError:
                raise WebSocketError("飞书 WebSocket 写入失败") from None

    def read_frame(self, available):
        first, second = self.reader.exact(2, idle=True)
        final, opcode = bool(first & 128), first & 15
        if first & 112 or second & 128 or opcode not in (0, 1, 2, 8, 9, 10):
            raise WebSocketError("飞书 WebSocket 帧格式无效")
        length = second & 127
        if opcode >= 8 and (not final or length > 125):
            raise WebSocketError("飞书 WebSocket 控制帧无效")
        if length >= 126:
            minimum = 126 if length == 126 else 65536
            length = int.from_bytes(self.reader.exact(2 if length == 126 else 8), "big")
            if length < minimum or length >= 1 << 63:
                raise WebSocketError("飞书 WebSocket 帧长度无效")
        if length > MAX_FRAME_BYTES or (opcode == 0 and length > available):
            raise WebSocketError("飞书 WebSocket 接收帧超限")
        return final, opcode, self.reader.exact(length)

    def receive(self):
        fragments = bytearray()
        kind = None
        while True:
            try:
                final, opcode, payload = self.read_frame(MAX_FRAME_BYTES - len(fragments))
            except OSError:
                raise WebSocketError("飞书 WebSocket 读取失败") from None
            if opcode == 8:
                if payload:
                    code = int.from_bytes(payload[:2], "big")
                    valid_code = (1000 <= code <= 1014 and code not in (1004, 1005, 1006)
                                  or 3000 <= code <= 4999)
                    if len(payload) == 1 or not valid_code:
                        raise WebSocketError("飞书 WebSocket Close 帧无效")
                    self.validate_utf8(payload[2:])
                self.send(8, payload)
                return None
            if opcode == 9:
                self.send(10, payload)
                continue
            if opcode == 10:
                continue
            if (opcode == 0) != (kind is not None):
                raise WebSocketError("飞书 WebSocket 分片顺序无效")
            if opcode:
                kind = opcode
            fragments.extend(payload)
            if final:
                payload = bytes(fragments)
                if kind == 1:
                    self.validate_utf8(payload)
                return kind, payload

    @staticmethod
    def validate_utf8(data):
        try:
            data.decode("utf-8")
        except UnicodeError:
            raise WebSocketError("飞书 WebSocket 文本编码无效") from None

    def interrupt(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self):
        self.sock.close()


@dataclass
class Timing:
    ping: float = 90
    reconnect: float = 90
    nonce: float = 25
    count: int = -1

    def update(self, data, *, discovery=False):
        minimum = 1 if discovery else 10
        for key, attr in (("PingInterval", "ping"), ("ReconnectInterval", "reconnect")):
            value = data.get(key)
            if type(value) in (int, float) and 0 < value < math.inf:
                setattr(self, attr, max(minimum, min(600, value)))
        if discovery:
            nonce = data.get("ReconnectNonce")
            if type(nonce) in (int, float) and 0 <= nonce < math.inf:
                self.nonce = min(600, nonce)
            count = data.get("ReconnectCount")
            if type(count) is int and count >= -1:
                self.count = count


@dataclass(repr=False)
class Endpoint:
    url: str
    service_id: int
    timing: Timing


class FeishuHTTPError(ShadowPMError):
    def __init__(self, status, api_code=None, *, has_api_code=False):
        super().__init__("飞书 HTTP 请求失败或响应无效", 3)
        self.status = status
        self.api_code = api_code
        self.has_api_code = has_api_code or api_code is not None


class FeishuDocPermissionError(FeishuContextError):
    pass


def require_fresh_user_token(payload):
    if time.time() - payload["saved_at"] >= payload["expires_in"] - 30:
        raise FeishuContextError("本地用户令牌已过期或不足 30 秒，请刷新授权", 2)


def parse_saved_at(value):
    try:
        if type(value) in (int, float) and math.isfinite(value) and value > 0:
            return float(value)
    except OverflowError:
        return None
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            dt = digest_push.datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is not None:
            ts = dt.timestamp()
            if math.isfinite(ts) and ts > 0:
                return ts
    return None


def load_user_token_file(path, *, allow_expired=False):
    def reject_constant(_):
        raise ValueError("无效 JSON 数值")

    try:
        path = Path(path).expanduser().absolute()
        contents = local_files.read_text(Path(path.anchor), path, limit=MAX_TOKEN_FILE_BYTES)
        payload = json.loads(contents, object_pairs_hook=mouthpiece.reject_duplicate_keys,
                             parse_constant=reject_constant)
        if not isinstance(payload, dict):
            raise ValueError
        reject_nul_strings(payload)
    except FileNotFoundError:
        raise FeishuContextError("未找到配置的 FEISHU_USER_TOKEN_FILE", 2) from None
    except (OSError, ValueError, RuntimeError, ShadowPMError):
        raise FeishuContextError(
            "FEISHU_USER_TOKEN_FILE 须为可读且不超过 64 KiB 的普通 JSON 文件，禁止符号链接", 2) from None
    token = payload.get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,4096}", token):
        raise FeishuContextError("本地用户令牌 access_token 无效，请刷新授权", 2)
    saved_at = parse_saved_at(payload.get("saved_at"))
    if saved_at is None:
        raise FeishuContextError("本地用户令牌 saved_at 须为正时间戳或带时区的 ISO-8601 时间，请刷新授权", 2)
    payload["saved_at"] = saved_at
    expires_in = payload.get("expires_in")
    try:
        valid_expires = type(expires_in) in (int, float) and expires_in > 0 and math.isfinite(expires_in)
    except OverflowError:
        valid_expires = False
    if not valid_expires:
        raise FeishuContextError("本地用户令牌 expires_in 须为有限正数，请刷新授权", 2)
    if not allow_expired:
        require_fresh_user_token(payload)
    return payload


def user_token_path(cfg, repo_root):
    filename = cfg.get("FEISHU_USER_TOKEN_FILE")
    try:
        return repo_root.resolve() / Path(filename).expanduser() if filename else None
    except RuntimeError:
        raise FeishuContextError("FEISHU_USER_TOKEN_FILE 路径无效", 2) from None


class FeishuClient:
    def __init__(self, cfg, repo_root=ROOT):
        self.cfg = cfg
        self.repo_root = repo_root
        self.base = cfg["FEISHU_API_BASE"]
        _, active = route_url(self.base, cfg)
        self.opener = request.build_opener(mouthpiece.ConfiguredProxy(active), mouthpiece.NoRedirect())
        self.lock = threading.Lock()
        self.bot_lock = threading.Lock()
        self.bot_open_id = ""
        self.token = ""
        self.token_deadline = 0
        self.endpoint_secrets = ()
        self.sensitive = deque(maxlen=32)
        self.runtime_secrets = set()
        self.user_token_path = user_token_path(cfg, repo_root)
        allowed = cfg["allowed_open_ids"] if "allowed_open_ids" in cfg else csv_ids(
            cfg.get("FEISHU_ALLOWED_OPEN_IDS", ""))
        self.user_token_owner = next(iter(allowed)) if len(allowed) == 1 else None
        if self.user_token_path is not None:
            self.get_local_user_token(allow_expired=True)

    def remember_secrets(self, *values):
        with self.lock:
            self.sensitive.append(tuple(value for value in values if value))

    def secrets(self):
        with self.lock:
            return (self.token, *self.endpoint_secrets, *self.runtime_secrets,
                    *(value for group in self.sensitive for value in group))

    def post(self, path, body, headers=None, *, budget=None, deadline=None):
        return self.request_json(path, headers, body=body, budget=budget, deadline=deadline)

    def get(self, path, *, headers=None, query=None, allow_http_error_body=False, budget=None, deadline=None):
        if query:
            path += "?" + parse.urlencode(query)
        return self.request_json(path, headers, allow_http_error_body=allow_http_error_body,
                                 budget=budget, deadline=deadline)

    def request_json(self, path, headers, *, body=None, allow_http_error_body=False, budget=None, deadline=None):
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        outgoing = request.Request(self.base + path, data, {"Content-Type": "application/json", **(headers or {})})
        for attempt in range(2):
            status, code = None, None
            has_code = False
            if budget is not None:
                budget.consume()
            timeout = IO_TIMEOUT
            if deadline is not None:
                timeout = min(IO_TIMEOUT, feishu_api_bridge.seconds_left(deadline))
            try:
                with self.opener.open(outgoing, timeout=timeout) as response:
                    status = response.getcode()
                    data = response.read(MAX_FRAME_BYTES + 1) if status == 200 else b""
                if deadline is not None:
                    feishu_api_bridge.seconds_left(deadline)
                if status == 200 and len(data) <= MAX_FRAME_BYTES:
                    return json_object(data)
                retry = status in digest_push.RETRY_HTTP
            except error.HTTPError as exc:
                with exc:
                    status = exc.code
                    if status in (400, 401, 403) or allow_http_error_body and status >= 400:
                        try:
                            data = exc.read(MAX_FRAME_BYTES + 1)
                            if len(data) <= MAX_FRAME_BYTES:
                                if not allow_http_error_body or data.lstrip().startswith((b"{", b"[", b"\xef\xbb\xbf")):
                                    # Malformed structured error bodies cannot authorize a fallback.
                                    has_code = True
                                    payload = json_object(data)
                                    code, has_code = payload.get("code"), "code" in payload
                            else:
                                has_code = True
                        except (OSError, ValueError, RecursionError, http.client.HTTPException):
                            has_code = True
                if deadline is not None:
                    feishu_api_bridge.seconds_left(deadline)
                if type(code) is int and code in TOKEN_EXPIRED and not allow_http_error_body:
                    return {"code": code}
                if allow_http_error_body and has_code:
                    raise FeishuHTTPError(status, code, has_api_code=True)
                retry = status in digest_push.RETRY_HTTP
            except (OSError, http.client.HTTPException) as exc:
                if deadline is not None:
                    feishu_api_bridge.seconds_left(deadline)
                cause = getattr(exc, "reason", exc)
                retry = isinstance(cause, digest_push.RETRY_TRANSPORT) or (
                    isinstance(cause, socket.gaierror) and cause.errno == socket.EAI_AGAIN
                )
            except (ValueError, RecursionError):
                retry = False
            if not retry or attempt:
                if status is not None and allow_http_error_body:
                    raise FeishuHTTPError(status)
                raise ShadowPMError("飞书 HTTP 请求失败或响应无效", 3)
            if deadline is not None:
                time.sleep(min(0.1, feishu_api_bridge.seconds_left(deadline)))
                feishu_api_bridge.seconds_left(deadline)
            else:
                time.sleep(0.1)
        raise AssertionError("unreachable")

    def discover_endpoint(self):
        result = self.post("/callback/ws/endpoint", {
            "AppID": self.cfg["FEISHU_APP_ID"], "AppSecret": self.cfg["FEISHU_APP_SECRET"],
        }, {"locale": "zh"})
        data = object_field(result, "data")
        if type(result.get("code")) is not int or result["code"] != 0:
            raise ShadowPMError("飞书拒绝 WebSocket 端点请求", 3)
        url = data.get("URL")
        target, _ = route_url(url, self.cfg, websocket=True)
        try:
            query = parse.parse_qs(target.query, max_num_fields=64)
            service, = query["service_id"]
            if not re.fullmatch(r"-?[0-9]{1,10}", service):
                raise ValueError
            service_id = int(service)
            encode_int32(service_id)
        except (KeyError, ValueError):
            raise ShadowPMError("飞书 WebSocket service_id 无效", 3) from None
        secrets = {url, parse.unquote(url)}
        for part in target.query.split("&"):
            key, _, value = part.partition("=")
            if parse.unquote_plus(key).casefold() in WS_SECRET_KEYS:
                secrets.update((value, parse.unquote(value), parse.unquote_plus(value)))
        with self.lock:
            if self.endpoint_secrets:
                self.sensitive.append(self.endpoint_secrets)
            self.endpoint_secrets = tuple(secrets - {""})
        timing = Timing()
        timing.update(object_field(data, "ClientConfig"), discovery=True)
        return Endpoint(url, service_id, timing)

    def get_tenant_access_token(self, *, rejected=None, budget=None, deadline=None):
        with self.lock:
            if self.token and self.token != rejected and time.monotonic() < self.token_deadline:
                return self.token
            extra = {}
            if budget is not None:
                extra["budget"] = budget
            if deadline is not None:
                extra["deadline"] = deadline
            result = self.post("/open-apis/auth/v3/tenant_access_token/internal", {
                "app_id": self.cfg["FEISHU_APP_ID"], "app_secret": self.cfg["FEISHU_APP_SECRET"],
            }, **extra)
            token = result.get("tenant_access_token")
            if (type(result.get("code")) is not int or result["code"] != 0
                    or not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,4096}", token)):
                raise ShadowPMError("飞书应用凭证校验失败", 3)
            expire = result.get("expire", 7200)
            if type(expire) is not int or not 0 < expire <= 86400:
                expire = 30
            if self.token:
                self.sensitive.append((self.token,))
            ttl = max(1, expire - min(120, expire // 2))
            self.token, self.token_deadline = token, time.monotonic() + ttl
            return token

    def get_bot_open_id(self):
        with self.bot_lock:
            if self.bot_open_id:
                return self.bot_open_id
            token = self.get_tenant_access_token()
            path = "/open-apis/bot/v3/info"
            result = self.request_json(path, {"Authorization": "Bearer " + token})
            code = result.get("code")
            if type(code) is int and code in TOKEN_EXPIRED:
                token = self.get_tenant_access_token(rejected=token)
                result = self.request_json(path, {"Authorization": "Bearer " + token})
            open_id = object_field(result, "bot").get("open_id")
            if type(result.get("code")) is not int or result["code"] != 0 or not valid_id(open_id):
                raise ShadowPMError("无法核对飞书机器人身份", 3)
            self.bot_open_id = open_id
            return open_id

    def forwarded_pages(self, message_id, budget):
        if not valid_id(message_id):
            raise ShadowPMError("飞书消息 ID 无效", 2)
        path = f"/open-apis/im/v1/messages/{message_id}"
        token = self.get_tenant_access_token(budget=budget)
        page_token, seen_pages = None, set()
        refreshed = False
        for page in range(MAX_MERGE_PAGES):
            query = {"page_token": page_token} if page_token else None
            result = self.get(path, headers={"Authorization": "Bearer " + token}, query=query, budget=budget)
            code = result.get("code")
            if type(code) is int and code in TOKEN_EXPIRED and not refreshed:
                token = self.get_tenant_access_token(rejected=token, budget=budget)
                refreshed = True
                result = self.get(path, headers={"Authorization": "Bearer " + token}, query=query, budget=budget)
                code = result.get("code")
            data = object_field(result, "data")
            items = data.get("items")
            if type(code) is not int or code != 0 or not isinstance(items, list):
                raise ShadowPMError("飞书合并转发响应无效", 3)
            if data.get("has_more") is not True:
                yield items, False, False
                return
            page_token = data.get("page_token")
            if not isinstance(page_token, str) or not re.fullmatch(r"[!-~]{1,4096}", page_token):
                raise ShadowPMError("飞书合并转发分页凭证无效", 3)
            page_limit = page_token in seen_pages or page == MAX_MERGE_PAGES - 1
            yield items, True, page_limit
            if page_limit:
                return
            seen_pages.add(page_token)

    def fetch_doc_markdown(self, kind, token, *, open_id=None, deadline=None):
        if kind not in ("wiki", "docx") or not isinstance(token, str) or not DOC_TOKEN.fullmatch(token):
            raise FeishuContextError("飞书云文档标识无效")

        refreshed_tenant = False

        def fetch_with_token(auth_token, *, tenant):
            def fetch(path, query=None):
                nonlocal auth_token, refreshed_tenant
                while True:
                    failure = None
                    try:
                        result = self.get(path, headers={"Authorization": "Bearer " + auth_token}, query=query,
                                          allow_http_error_body=True, deadline=deadline)
                        code = result.get("code")
                    except FeishuHTTPError as exc:
                        failure, code = exc, exc.api_code
                    if type(code) is int and code in TOKEN_EXPIRED:
                        if not tenant or refreshed_tenant:
                            raise ShadowPMError("飞书云文档令牌无效", 3)
                        refreshed_tenant = True
                        auth_token = self.get_tenant_access_token(rejected=auth_token, deadline=deadline)
                        continue
                    if type(code) is int and code in DOC_PERMISSION_CODES:
                        raise FeishuDocPermissionError("飞书云文档访问受限，请核对只读权限")
                    if failure is not None:
                        raise failure
                    if type(code) is not int or code != 0:
                        raise ShadowPMError("飞书云文档读取失败", 3)
                    return object_field(result, "data")

            title, doc_id = "", token
            prefix = "/open-apis/docx/v1/documents/"
            if kind == "wiki":
                node = object_field(fetch("/open-apis/wiki/v2/spaces/get_node", {"token": token}), "node")
                if node.get("obj_type") != "docx":
                    raise FeishuContextError("当前仅支持同步飞书云文档（docx），暂不支持该类型节点")
                doc_id, title = node.get("obj_token"), node.get("title", "")
                if not isinstance(doc_id, str) or not DOC_TOKEN.fullmatch(doc_id):
                    raise FeishuContextError("飞书知识库返回的云文档标识无效")
            else:
                try:
                    title = object_field(fetch(prefix + doc_id), "document").get("title", "")
                except FeishuDocPermissionError:
                    # Metadata can require a separate scope from the document body.
                    pass
                except FeishuHTTPError as exc:
                    if exc.status < 500 or exc.has_api_code:
                        raise
            content = fetch(prefix + doc_id + "/raw_content").get("content")
            try:
                return bounded_text(title if isinstance(title, str) else ""), bounded_text(content), doc_id
            except ValueError:
                raise FeishuContextError("飞书云文档内容无效或超过 512 KiB") from None

        try:
            try:
                return (*fetch_with_token(self.get_tenant_access_token(deadline=deadline), tenant=True), "应用机器人只读")
            except FeishuDocPermissionError:
                if (refreshed_tenant or self.user_token_path is None
                        or not valid_id(open_id) or open_id != self.user_token_owner):
                    raise
            return (*fetch_with_token(self.get_local_user_token(), tenant=False), "本地用户令牌只读")
        except FeishuContextError:
            raise
        except ShadowPMError as exc:
            if exc.code == 3 and str(exc) == feishu_api_bridge.TIMEOUT:
                raise FeishuContextError(feishu_api_bridge.TIMEOUT, 3) from None
            raise FeishuContextError("飞书云文档读取失败，请检查连接及文档权限") from None

    def get_local_user_token(self, *, allow_expired=False):
        with self.lock:
            payload = load_user_token_file(self.user_token_path, allow_expired=True)
            token, refresh = payload["access_token"], payload.get("refresh_token")
            self.runtime_secrets.update(value for value in (token, refresh) if isinstance(value, str) and value)
            if not allow_expired:
                require_fresh_user_token(payload)
            return token

    def reply_card(self, message_id, title, markdown_body, header_color, *, limit_confirmation=False):
        if not valid_id(message_id):
            raise ShadowPMError("飞书消息 ID 无效", 2)
        path = f"/open-apis/im/v1/messages/{message_id}/reply"
        self.send_card(path, {}, title, markdown_body, header_color, limit_confirmation=limit_confirmation)

    def send_direct_card(self, open_id, title, markdown_body, header_color, *, limit_confirmation=False):
        if not valid_id(open_id):
            raise ShadowPMError("飞书用户 ID 无效", 2)
        path = "/open-apis/im/v1/messages?receive_id_type=open_id"
        self.send_card(path, {"receive_id": open_id}, title, markdown_body, header_color,
                       limit_confirmation=limit_confirmation)

    def send_card(self, path, recipient, title, markdown_body, header_color, *, limit_confirmation):
        token = self.get_tenant_access_token()
        # Keep the same idempotency key across transport and token retries.
        reply_uuid = uuid4().hex
        for attempt in range(2):
            secrets = (*self.secrets(), token)
            card = {
                "header": {"template": header_color,
                           "title": {"tag": "plain_text", "content": card_text(title, self.cfg, secrets)}},
                "elements": [{"tag": "markdown", "content": card_body(
                    markdown_body, self.cfg, secrets, limit_confirmation=limit_confirmation)}],
            }
            result = self.post(path, {**recipient, "msg_type": "interactive", "uuid": reply_uuid,
                                      "content": json.dumps(card, ensure_ascii=False)},
                               {"Authorization": "Bearer " + token})
            code = result.get("code")
            if type(code) is int and code == 0:
                return
            if attempt or type(code) is not int or code not in TOKEN_EXPIRED:
                raise ShadowPMError("飞书拒绝卡片回复", 3)
            token = self.get_tenant_access_token(rejected=token)


class Fragments:
    def __init__(self):
        self.pending = OrderedDict()

    def add(self, headers, payload, now):
        while self.pending and next(iter(self.pending.values()))[0] + 60 <= now:
            self.pending.popitem(last=False)
        total, index = headers.get("sum", "1"), headers.get("seq", "0")
        if not re.fullmatch(r"[0-9]{1,2}", total) or not re.fullmatch(r"[0-9]{1,2}", index):
            return None
        total, index = int(total), int(index)
        if not 1 <= total <= 32 or not 0 <= index < total or len(payload) > MAX_FRAME_BYTES:
            return None
        if total == 1:
            return payload
        message_id = headers.get("message_id")
        if not valid_id(message_id):
            return None
        entry = self.pending.get(message_id)
        if entry is None:
            if len(self.pending) >= 16:
                self.pending.popitem(last=False)
            entry = (now, [None] * total, 0)
        created, parts, size = entry
        if len(parts) != total or (parts[index] is not None and parts[index] != payload):
            self.pending.pop(message_id, None)
            return None
        if parts[index] is None:
            parts[index] = payload
            size += len(payload)
        if size > MAX_FRAME_BYTES:
            self.pending.pop(message_id, None)
            return None
        if all(part is not None for part in parts):
            self.pending.pop(message_id, None)
            return b"".join(parts)
        self.pending[message_id] = (created, parts, size)
        return None


class Deduplication:
    def __init__(self):
        self.seen = OrderedDict()

    @staticmethod
    def keys(event_id, message_id):
        keys = [("message", message_id)]
        if valid_id(event_id):
            keys.append(("event", event_id))
        return keys

    def contains(self, event_id, message_id, now):
        while self.seen and next(iter(self.seen.values())) <= now - 600:
            self.seen.popitem(last=False)
        return any(key in self.seen for key in self.keys(event_id, message_id))

    def add(self, event_id, message_id, now):
        if self.contains(event_id, message_id, now):
            return False
        for key in self.keys(event_id, message_id):
            self.seen[key] = now
        while len(self.seen) > 1024:  # Up to 512 events with two identifiers each.
            self.seen.popitem(last=False)
        return True

    def discard(self, event_id, message_id):
        for key in self.keys(event_id, message_id):
            self.seen.pop(key, None)


class Heartbeat:
    def __init__(self, ws, endpoint, stop_event):
        self.ws = ws
        self.endpoint = endpoint
        self.stop_event = stop_event
        self.closed = threading.Event()
        self.last_pong = time.monotonic()
        self.thread = threading.Thread(target=self.run, name="feishu-heartbeat", daemon=True)

    def pong(self, payload):
        self.last_pong = time.monotonic()
        if payload:
            try:
                self.endpoint.timing.update(json_object(payload))
            except (ValueError, RecursionError):
                return

    def run(self):
        ping = Frame(service=self.endpoint.service_id, headers=[("type", "ping")]).encode()
        next_ping_from = time.monotonic() - self.endpoint.timing.ping
        while not self.stop_event.is_set() and not self.closed.is_set():
            interval = self.endpoint.timing.ping
            wait = next_ping_from + interval - time.monotonic()
            if wait > 0:
                # Recheck the per-connection state and any interval update from pong.
                self.stop_event.wait(min(wait, 0.25))
                continue
            next_ping_from = time.monotonic()
            if next_ping_from - self.last_pong > 2 * interval + IO_TIMEOUT:
                self.ws.interrupt()
                return
            try:
                self.ws.send(2, ping)
            except WebSocketError:
                self.ws.interrupt()
                return

    def close(self):
        self.closed.set()
        self.ws.interrupt()
        self.thread.join()


class ReplyWorkers:
    def __init__(self):
        # The bot's admission semaphore bounds running and queued work together.
        self.queue = SimpleQueue()
        self.threads = [threading.Thread(target=self.run, name=f"feishu-reply-{index}", daemon=True)
                        for index in range(2)]
        for worker in self.threads:
            worker.start()

    def submit(self, function, *args):
        self.queue.put((function, args))

    def run(self):
        while True:
            job = self.queue.get()
            if job is None:
                return
            function, args = job
            function(*args)

    def close(self, timeout):
        # Drain accepted jobs in order. Daemon workers cannot hold interpreter exit
        # if an external service or a local operation outlives the shutdown budget.
        deadline = time.monotonic() + timeout
        for _ in self.threads:
            self.queue.put(None)
        for worker in self.threads:
            worker.join(max(0, deadline - time.monotonic()))
        return all(not worker.is_alive() for worker in self.threads)


class FeishuBot:
    def __init__(self, cfg, repo_root=ROOT, *, discover=False, shutdown_timeout=5):
        self.cfg = bot_config(cfg, discover=discover)
        self.repo_root = repo_root
        self.discover = discover
        self.client = FeishuClient(self.cfg, repo_root)
        self.memory = SessionMemory(self.cfg["context_ttl"], self.cfg["context_max_turns"])
        self.dedup = Deduplication()
        self.slots = threading.BoundedSemaphore(16)
        self.stop_event = threading.Event()
        self.conn_lock = threading.Lock()
        self.connecting_sock = None
        self.active_ws = None
        self.shutdown_timeout = shutdown_timeout

    @staticmethod
    def _interrupt_socket(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError as exc:
            if exc.errno == errno.ENOTCONN:
                try:
                    sock.close()
                except OSError:
                    pass

    def set_connecting_socket(self, sock):
        with self.conn_lock:
            self.connecting_sock = sock
            stop = self.stop_event.is_set()
        if stop and sock is not None:
            self._interrupt_socket(sock)

    def request_stop(self, *_):
        self.stop_event.set()
        with self.conn_lock:
            ws = self.active_ws
            sock = self.connecting_sock
        if sock is not None:
            self._interrupt_socket(sock)
        if ws is not None:
            ws.interrupt()

    def dispatch(self, event, workers, respond=lambda _: None):
        if self.stop_event.is_set():
            return
        identity = event_identity(event)
        if self.discover:
            respond(200)
            if identity is not None:
                chat_type, open_id, chat_id, _ = identity
                print(mask_secrets(f"chat_type={chat_type} open_id={open_id} chat_id={chat_id}",
                                   self.cfg, self.client.secrets()), flush=True)
            return
        if not is_authorized(event, self.cfg):
            respond(200)
            return
        _, open_id, _, message_id = identity
        event_id = event["header"].get("event_id")
        now = time.monotonic()
        if self.dedup.contains(event_id, message_id, now):
            respond(200)
            return
        if not self.slots.acquire(blocking=False):
            respond(429)
            return
        self.dedup.add(event_id, message_id, now)
        try:
            respond(200)
        except Exception:
            self.dedup.discard(event_id, message_id)
            self.slots.release()
            raise
        clear_admitted = is_clear_event(event, self.client.get_bot_open_id)
        generation = self.memory.clear(open_id) if clear_admitted else self.memory.generation(open_id)
        workers.submit(self.reply, event, open_id, message_id, generation, clear_admitted)

    def reply(self, event, open_id, message_id, generation=None, clear_admitted=False):
        if generation is None:
            generation = self.memory.generation(open_id)
        try:
            result = handle_event(event, self.cfg, self.repo_root, notify=True, bot_open_id=self.client.get_bot_open_id,
                                  client=self.client, memory=self.memory, generation=generation,
                                  clear_admitted=clear_admitted)
            if result is not None:
                direct = result["delivery_target"] == "direct_dm"
                send = self.client.send_direct_card if direct else self.client.reply_card
                send(open_id if direct else message_id, result["title"], result["markdown_body"],
                     result["header_color"], limit_confirmation=result.get("_limit_confirmation", False))
        except Exception:
            print("飞书卡片回复发送失败，请检查应用配置或网络连接", file=sys.stderr)
        finally:
            self.slots.release()

    def handle_event_frame(self, ws, frame, payload, workers):
        def respond(code):
            headers = [(key, value) for key, value in frame.headers if key != "biz_rt"]
            ack = Frame(frame.SeqID, frame.LogID, frame.service, frame.method,
                        headers + [("biz_rt", "0")], payload=b'{"code":%d}' % code, LogIDNew=frame.LogIDNew)
            ws.send(2, ack.encode())

        try:
            event = json_object(payload)
        except (ValueError, RecursionError):
            event = None
        self.dispatch(event, workers, respond)

    def read_events(self, ws, endpoint, workers):
        fragments = Fragments()
        heartbeat = Heartbeat(ws, endpoint, self.stop_event)
        heartbeat.thread.start()
        try:
            while not self.stop_event.is_set():
                message = ws.receive()
                if message is None or self.stop_event.is_set():
                    return
                opcode, data = message
                if opcode != 2:
                    continue
                try:
                    frame = Frame.decode(data)
                except ValueError:
                    continue
                headers = dict(frame.headers)
                if any(sum(key == name for key, _ in frame.headers) > 1
                       for name in ("type", "sum", "seq", "message_id")):
                    continue
                if frame.method == 0 and headers.get("type") == "pong":
                    heartbeat.pong(frame.payload)
                if frame.method != 1 or headers.get("type") != "event":
                    continue
                payload = fragments.add(headers, frame.payload, time.monotonic())
                if payload is None:
                    continue
                self.handle_event_frame(ws, frame, payload, workers)
        finally:
            heartbeat.close()

    def run(self):
        timing = Timing()
        failures = 0
        handlers = {}
        workers = ReplyWorkers()
        try:
            if threading.current_thread() is threading.main_thread():
                signals = [signal.SIGINT, signal.SIGTERM]
                # Windows 没有 SIGTERM：控制台关闭 / 任务计划程序停止靠 SIGBREAK 收口。
                if hasattr(signal, "SIGBREAK"):
                    signals.append(signal.SIGBREAK)
                for sig in signals:
                    handlers[sig] = signal.signal(sig, self.request_stop)
            while not self.stop_event.is_set():
                try:
                    endpoint = self.client.discover_endpoint()
                    timing = endpoint.timing
                    if self.stop_event.is_set():
                        break
                    ws = WebSocket.connect(endpoint.url, self.cfg,
                                           stop_event=self.stop_event, on_socket=self.set_connecting_socket)
                    with self.conn_lock:
                        self.active_ws = ws
                        stopped = self.stop_event.is_set()
                    if stopped:
                        ws.close()
                        break
                    failures = 0
                    if not self.discover:
                        try:
                            drain_dm_deferred(self.client, self.cfg, self.repo_root)
                        except (ShadowPMError, OSError):
                            print("晨间私聊队列投递失败，将在下次重连或工作时段重试", file=sys.stderr, flush=True)
                    try:
                        self.read_events(ws, endpoint, workers)
                    finally:
                        with self.conn_lock:
                            self.active_ws = None
                        ws.close()
                except (ShadowPMError, OSError):
                    pass
                if self.stop_event.is_set():
                    break
                if timing.count >= 0 and failures >= timing.count:
                    raise ShadowPMError("飞书长连接已断开，重连次数已用尽", 3)
                failures += 1
                print("飞书长连接已断开，等待重连", file=sys.stderr, flush=True)
                self.stop_event.wait(timing.reconnect + random.uniform(0, timing.nonce))
        finally:
            self.request_stop()
            try:
                if not workers.close(self.shutdown_timeout):
                    print("等待飞书卡片回复超时，部分已接收任务未完成", file=sys.stderr, flush=True)
            finally:
                for sig, previous in handlers.items():
                    signal.signal(sig, previous)


def check_pipeline(cfg, repo_root):
    token_path = user_token_path(cfg, repo_root)
    if token_path is not None:
        load_user_token_file(token_path)
    url, *_ = mouthpiece.api_settings(cfg)
    active, _ = mouthpiece.proxy_config(cfg, url)
    mouthpiece.validate_route_security(url, active, cfg)
    bridge = cfg.get("_feishu_bridge")
    if bridge is not None:
        attach_bridge(cfg, bridge)
        bridge.transport_env()
        for script in sorted(feishu_api_bridge.ALLOWED_SCRIPTS):
            bridge.script_path(script)
        mouthpiece.reference_redactor(repo_root, cfg)
    mouthpiece.prepare(repo_root, cfg)


def stdin_event():
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    data = stream.read(MAX_FRAME_BYTES + 1)
    if isinstance(data, str):
        data = data.encode()
    return json_object(local_files.decode_text(data, MAX_FRAME_BYTES))


def main(argv=None, repo_root=ROOT):
    mouthpiece.configure_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="离线检查配置")
    mode.add_argument("--stdin-event", action="store_true", help="从 stdin 渲染一条消息事件")
    parser.add_argument("--discover", action="store_true", help="只打印配对 ID")
    args = parser.parse_args(argv)
    if args.stdin_event and args.discover:
        parser.error("--stdin-event 与 --discover 不能同时使用")
    cfg = {}
    try:
        cfg = mouthpiece.load_env(repo_root)
        cfg = bot_config(cfg, discover=args.discover)
        if args.check:
            check_pipeline(cfg, repo_root)
            if args.discover:
                print("飞书发现模式配置检查通过（未校验白名单，仅限 --discover 配对）")
            else:
                print("飞书应用、白名单与 LLM 脱敏配置检查通过")
        elif args.stdin_event:
            token_path = user_token_path(cfg, repo_root)
            extra_secrets = FeishuClient(cfg, repo_root).secrets() if token_path is not None else ()
            result = handle_event(stdin_event(), cfg, repo_root, extra_secrets=extra_secrets)
            if result is not None:
                result.pop("_limit_confirmation", None)
            print(json.dumps(result, ensure_ascii=False))
        else:
            FeishuBot(cfg, repo_root, discover=args.discover).run()
    except KeyboardInterrupt:
        return 0
    except ShadowPMError as exc:
        print(mask_secrets(str(exc), cfg), file=sys.stderr)
        return exc.code
    except (OSError, ValueError, RecursionError):
        print("飞书机器人无法读取本地配置或输入", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
