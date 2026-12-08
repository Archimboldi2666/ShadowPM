"""Read-only adapter for the locally installed public-cloud Feishu skill."""

from __future__ import annotations

from collections import OrderedDict, deque
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
from threading import Event, Lock, Thread
from time import monotonic
from urllib.parse import urlsplit

IS_WINDOWS = os.name == "nt"
REPARSE_POINT = 0x400
O_BINARY = getattr(os, "O_BINARY", 0)

if __package__:
    from .mouthpiece import ShadowPMError, credential_masker, proxy_config, reject_duplicate_keys
else:
    from mouthpiece import ShadowPMError, credential_masker, proxy_config, reject_duplicate_keys


ALLOWED_SCRIPTS = frozenset({
    "wiki/get_node.cjs", "docx/list_blocks.cjs", "docx/read_embedded_bitable.cjs",
    "docx/read_embedded_sheet.cjs", "bitable/list_tables.cjs", "bitable/list_fields.cjs",
    "bitable/search_records.cjs", "sheet/query_sheets.cjs", "sheet/read_range.cjs", "board/list_nodes.cjs",
})
SCRIPT_ENV = {
    "wiki/get_node.cjs": {"TOKEN"},
    "docx/list_blocks.cjs": {"DOC_ID"},
    "docx/read_embedded_bitable.cjs": {"DOC_ID", "BLOCK_ID"},
    "docx/read_embedded_sheet.cjs": {"DOC_ID", "BLOCK_ID", "VALUE_RENDER", "CELL_RANGE"},
    "bitable/list_tables.cjs": {"APP_TOKEN"},
    "bitable/list_fields.cjs": {"APP_TOKEN", "TABLE_ID"},
    "bitable/search_records.cjs": {"APP_TOKEN", "TABLE_ID"},
    "sheet/query_sheets.cjs": {"SPREADSHEET_TOKEN"},
    "sheet/read_range.cjs": {"SPREADSHEET_TOKEN", "RANGE", "VALUE_RENDER"},
    "board/list_nodes.cjs": {"WHITEBOARD_ID"},
}
# Node.js 在 Windows 上初始化 DNS/TLS/Crypto 需要这些系统变量，缺一即启动失败。
SYSTEM_ENV = ("PATH", "HOME", "LANG", "LC_ALL",
              "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR",
              "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP",
              "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
              "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE")
PROXY_NAMES = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
PROXY_ERROR = ("飞书技能无法遵循当前代理设置。若有意直连，请将飞书域名加入 NO_PROXY；"
               "否则请升级技能传输层，或取消 FEISHU_API_SKILL_DIR 以使用内置 Python REST 客户端")
MAX_CREDENTIAL_BYTES = 64 * 1024
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
DEFAULT_API_DOMAIN = "https://" + "open.feishu.cn"
MAX_STDOUT_BYTES = 2 * 1024 * 1024
MAX_BRIDGE_CHARS = 24000
MAX_TABLE_ROWS = 51
MAX_TABLE_COLS = 26
MAX_TABLE_CELLS = 1500
MAX_CELL_CHARS = 500
MAX_BOARD_NODES = 200
RUN_TIMEOUT = 20.0
TRUNCATED = "[飞书实时内容已截断]"
READ_FAILED = "飞书只读桥接读取失败，请检查本机技能配置及资源权限"
TIMEOUT = "飞书只读桥接读取超时"
RESOURCE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
RECORD_PAGE = {"page_size": 50}
LOCAL_REQUIRE = re.compile(r"""\brequire\s*\(\s*(['"])(\.{1,2}/[^'"\\\r\n]+)\1\s*\)""")
LOCAL_SCRIPT_REF = re.compile(r"""(['"])((?:\.{1,2}/)?(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:cjs|js))\1""")
PROXY_RESET = re.compile(
    r"""(?:process\s*\.\s*env\s*(?:\.\s*(?:https?|all)_proxy\b|\[\s*(?:['"](?:https?|all)_proxy['"]|\w+)\s*\]))"""
    r"""\s*=\s*(?:''|""|null\b|undefined\b)|\bdelete\s+process\s*\.\s*env\s*(?:\.\s*(?:https?|all)_proxy\b|\[)""",
    re.I,
)
PROXY_BYPASS_WRITE = re.compile(
    r"""process\s*\.\s*env\s*(?:\.\s*no_proxy\b|\[\s*['"]no_proxy['"]\s*\])\s*(?:\+|\|\||\?\?)?=(?!=)""", re.I
)
PROXY_AWARE_TRANSPORT = re.compile(
    r"""\b(?:HttpsProxyAgent|HttpProxyAgent|ProxyAgent|EnvHttpProxyAgent|NODE_USE_ENV_PROXY|getProxyForUrl|proxyAgent)\b"""
    r"""|['"](?:https?-proxy-agent|proxy-agent|global-agent|undici)['"]""",
)
_SKILL_SECRET_LOCK = Lock()
_SKILL_SECRET_CACHE = {}
_SKILL_RECENT_SECRETS = {}


@dataclass(frozen=True)
class FeishuReference:
    title: str
    kind: str
    token: str
    content: str
    fetched_at: float


class FeishuBridgeCache:
    def __init__(self, ttl=300, max_entries=32, clock=monotonic):
        if not 10 <= ttl <= 3600 or not 1 <= max_entries <= 32:
            raise ValueError("飞书实时引用缓存设置无效")
        self.ttl = ttl
        self.max_entries = max_entries
        self.clock = clock
        self.entries = OrderedDict()
        self.lock = Lock()
        self.generation = 0
        self.owner_generations = {}

    @staticmethod
    def _owner(key):
        return key[0] if isinstance(key, tuple) and key else None

    def _get(self, key):
        entry = self.entries.get(key)
        if entry is not None:
            if self.clock() - entry.fetched_at < self.ttl:
                self.entries.move_to_end(key)
                return entry
            del self.entries[key]
        return None

    def age(self, key):
        with self.lock:
            entry = self._get(key)
            return None if entry is None else int(self.clock() - entry.fetched_at)

    def fetch(self, key, load, *, fresh=False):
        owner = self._owner(key)
        with self.lock:
            entry = None if fresh else self._get(key)
            if entry is not None:
                return entry
            generation = self.generation
            owner_generation = self.owner_generations.get(owner, 0)
        title, kind, token, content = load()
        entry = FeishuReference(title, kind, token, content, self.clock())
        with self.lock:
            if self.generation == generation and self.owner_generations.get(owner, 0) == owner_generation:
                current = None if fresh else self._get(key)
                if current is not None:
                    return current
                self.entries[key] = entry
                if len(self.entries) > self.max_entries:
                    self.entries.popitem(last=False)
        return entry

    def clear_owner(self, owner):
        with self.lock:
            for key in [key for key in self.entries if self._owner(key) == owner]:
                del self.entries[key]
            self.owner_generations[owner] = self.owner_generations.get(owner, 0) + 1

    def clear(self):
        with self.lock:
            self.entries.clear()
            self.generation += 1
            self.owner_generations.clear()


def valid_id(value):
    return isinstance(value, str) and RESOURCE_ID.fullmatch(value) is not None


def obj(value):
    return value if isinstance(value, dict) else {}


def items(value, *keys):
    if isinstance(value, dict):
        value = next((value[key] for key in keys if isinstance(value.get(key), list)), None)
    return value if isinstance(value, list) else []


def objects(value, *keys):
    return [item for item in items(value, *keys) if isinstance(item, dict)]


def flatten(value):
    if value is None:
        return ""
    if isinstance(value, list):
        return "、".join(filter(None, map(flatten, value)))
    if isinstance(value, dict):
        link = value.get("link") or value.get("url")
        label = value.get("text")
        if isinstance(link, str) and isinstance(label, str) and label and label != link:
            return f"{label} ({link})"
        for key in ("name", "en_name", "text", "label", "content", "name_cn"):
            if value.get(key):
                return flatten(value[key])
        if any(key in value for key in ("id", "open_id", "user_id", "union_id", "email")):
            return "@[成员]"
        for key in ("link", "url", "value"):
            if value.get(key) is not None:
                return flatten(value[key])
        return ""
    return str(value)


def rich_text(block):
    parts = []
    for element in objects(block, "elements"):
        if "mention_user" in element:
            parts.append("@[成员]")
        else:
            for key in ("text_run", "mention_doc", "equation"):
                segment = obj(element.get(key))
                if segment:
                    parts.append(flatten(segment.get("content") or segment.get("title")
                                         or segment.get("text") or segment.get("url")
                                         or segment.get("token")))
                    break
    return "".join(parts)


def markdown_table(rows):
    rows = [cells[:MAX_TABLE_COLS] for cells in rows[:MAX_TABLE_ROWS]]
    width = max(map(len, rows), default=0)
    if not width:
        return ""
    rows = rows[:MAX_TABLE_CELLS // width]

    def row(cells):
        escaped = ["<br>".join(flatten(cell)[:MAX_CELL_CHARS].splitlines())
                   .replace("\\", "\\\\").replace("|", "\\|") for cell in cells]
        return "| " + " | ".join(escaped + [""] * (width - len(cells))) + " |"

    return "\n".join([row(rows[0]), row(["---"] * width), *(row(cells) for cells in rows[1:])])


def render_records(fields, records):
    rows = [obj(record.get("fields")) for record in records[:MAX_TABLE_ROWS - 1]]
    names = {}
    for keys in ((field.get("field_name") for field in fields), *rows):
        for key in keys:
            if isinstance(key, str):
                names[key] = None
            if len(names) == MAX_TABLE_COLS:
                break
        if len(names) == MAX_TABLE_COLS:
            break
    names = list(names)
    return markdown_table([names, *([row.get(name) for name in names] for row in rows)])


def render_sheet(data):
    values = obj(obj(data).get("valueRange", data)).get("values")
    rows = [row[:MAX_TABLE_COLS] for row in items(values)[:MAX_TABLE_ROWS] if isinstance(row, list)]
    return markdown_table([row for row in rows if any(map(flatten, row))])


def render_board(data):
    labels = ((flatten(node.get("text")) or flatten(node.get("label"))
               or flatten(obj(node.get("text_shape")).get("text")))
              for node in items(data, "nodes", "items")[:MAX_BOARD_NODES] if isinstance(node, dict))
    return "\n".join("- " + label for label in labels if label.strip())


def limited_content(text):
    if len(text) <= MAX_BRIDGE_CHARS:
        return text
    limit = MAX_BRIDGE_CHARS - len(TRUNCATED) - 1
    end = text.rfind("\n", 0, limit + 1)
    return (text[:end].rstrip() + "\n" if end >= 0 else "") + TRUNCATED


def invalid_constant(_value):
    raise ValueError


def validate_strings(value):
    pending = [value]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            if "\0" in value:
                raise ValueError
            value.encode("utf-8")
        elif isinstance(value, dict):
            pending.extend(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)


def mask_json_strings(value, mask):
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, list):
        return [mask_json_strings(item, mask) for item in value]
    if isinstance(value, dict):
        return {mask(key): mask_json_strings(item, mask) for key, item in value.items()}
    return value


def _reparse(info):
    """True when metadata describes a Windows reparse point (symlink / junction / mount)."""
    return bool(getattr(info, "st_file_attributes", 0) & REPARSE_POINT)


def protected(info, kind, *, ancestor=False):
    if IS_WINDOWS:
        # NTFS 权限位在 os.stat 里只反映只读标志，逐位比对无意义；
        # 这里改为「类型正确 + 不是重解析点」，并在 skill_root 处追加信任目录校验。
        if not kind(info.st_mode) or _reparse(info):
            raise ValueError
        return
    writable = info.st_mode & 0o022
    sticky_root = ancestor and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
    if not kind(info.st_mode) or info.st_uid not in (0, os.geteuid()) or (writable and not sticky_root):
        raise ValueError


def check_ancestors(paths):
    for parent in paths:
        info = parent.lstat()
        if IS_WINDOWS:
            protected(info, stat.S_ISDIR, ancestor=True)
        elif stat.S_ISLNK(info.st_mode) and info.st_uid == 0:
            protected(parent.stat(), stat.S_ISDIR, ancestor=True)
        else:
            protected(info, stat.S_ISDIR, ancestor=True)


def windows_trusted_location(path):
    """Windows 版「目录必须由本用户或系统拥有」的等价校验。

    用户配置目录、Program Files、ProgramData 与 Windows 目录默认由 NTFS ACL 保护，
    其它位置（如共享盘、公开目录）一律拒绝，避免加载他人可写的 Node 脚本。
    """
    roots = []
    for name in ("USERPROFILE", "LOCALAPPDATA", "APPDATA", "PROGRAMDATA",
                 "PROGRAMFILES", "PROGRAMFILES(X86)", "WINDIR", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value:
            roots.append(os.path.normcase(os.path.normpath(value)))
    target = os.path.normcase(os.path.normpath(str(path)))
    if not roots:
        # 环境变量被完全清空（如最小子进程夹具）时无从判定信任目录；
        # 逐级 reparse point 拒绝与祖先链校验仍然生效。
        return True
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def skill_root(raw_dir):
    path = Path(raw_dir).expanduser().absolute()
    if ".." in path.parts:
        raise ValueError
    protected(path.lstat(), stat.S_ISDIR)
    resolved = path.resolve(strict=True)
    check_ancestors(set(path.parents) | set(resolved.parents))
    if IS_WINDOWS and not windows_trusted_location(resolved):
        raise ValueError
    return resolved


def check_skill_tree(path):
    # Reject symlinks without following them, including files not used by this bridge.
    with os.scandir(path) as entries:
        for entry in entries:
            if entry.is_symlink():
                raise ValueError
            info = entry.stat(follow_symlinks=False)
            if _reparse(info):
                raise ValueError
            if entry.is_dir(follow_symlinks=False):
                protected(info, stat.S_ISDIR)
                check_skill_tree(entry.path)


def checked_node(link):
    link = Path(link).absolute()
    if ".." in link.parts:
        raise ValueError
    if IS_WINDOWS:
        protected(link.lstat(), stat.S_ISREG)
    elif link.lstat().st_uid not in (0, os.geteuid()):
        raise ValueError
    binary = link.resolve(strict=True)
    check_ancestors(set(link.parents) | set(binary.parents))
    protected(binary.lstat(), stat.S_ISREG)
    return str(binary)


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size


@contextmanager
def skill_file(root, path, limit):
    relative = path.relative_to(root)
    if not relative.parts or ".." in relative.parts:
        raise ValueError
    if IS_WINDOWS:
        with _windows_skill_file(root, relative, limit) as value:
            yield value
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(root, flags)
    try:
        protected(os.fstat(parent), stat.S_ISDIR)
        for part in relative.parts[:-1]:
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
            protected(os.fstat(parent), stat.S_ISDIR)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(relative.name, flags, dir_fd=parent), "rb") as handle:
            info = os.fstat(handle.fileno())
            protected(info, stat.S_ISREG)
            if info.st_size > limit:
                raise ValueError
            yield handle, fingerprint(info)
    finally:
        os.close(parent)


@contextmanager
def _windows_skill_file(root, relative, limit):
    anchor = Path(root)
    for part in relative.parts[:-1]:
        anchor = anchor / part
        protected(anchor.lstat(), stat.S_ISDIR)
    target = Path(anchor) / relative.name
    # Windows 的 os.open 会跟随符号链接，打开后 fstat 只看到目标文件；
    # 必须在 open 之前用 lstat 拒绝 reparse point。
    protected(os.lstat(target), stat.S_ISREG)
    handle = os.fdopen(os.open(target, os.O_RDONLY | O_BINARY), "rb")
    try:
        info = os.fstat(handle.fileno())
        protected(info, stat.S_ISREG)
        if info.st_size > limit:
            raise ValueError
        yield handle, fingerprint(info)
    finally:
        handle.close()


def read_skill_bytes(handle, key, limit):
    data = handle.read(limit + 1)
    if len(data) > limit or fingerprint(os.fstat(handle.fileno())) != key:
        raise ValueError
    return data


def seconds_left(deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise ShadowPMError(TIMEOUT, 3)
    return remaining


def terminate(child):
    """Kill the whole invocation tree: POSIX 用进程组，Windows 用 taskkill /T。"""
    if IS_WINDOWS:
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(child.pid)], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            child.kill()
        return
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def extract_skill_secrets(config, tokens):
    return tuple(dict.fromkeys(value for source, keys in (
        (config, ("appId", "app_id", "appSecret", "app_secret")),
        (tokens, ("access_token", "refresh_token", "tenant_access_token")),
    ) for key in keys if isinstance(value := source.get(key), str) and value))


def read_skill_secrets(raw_dir) -> tuple[str, ...]:
    """Read-only, rotation-aware secret loader shared by all entry points."""
    if not isinstance(raw_dir, str) or not raw_dir.strip() or re.search(r"[\x00-\x1f\x7f]", raw_dir):
        return ()
    try:
        root = skill_root(raw_dir.strip())
    except (OSError, ValueError, RuntimeError):
        return ()
    with _SKILL_SECRET_LOCK:
        config, tokens = {}, {}

        def load_json(path, *, is_config):
            cache_key = (root, path, is_config)
            try:
                with skill_file(root, path, MAX_CREDENTIAL_BYTES) as (handle, key):
                    cached = _SKILL_SECRET_CACHE.get(cache_key)
                    if cached is not None and cached[0] == key:
                        return cached[1]
                    data = read_skill_bytes(handle, key, MAX_CREDENTIAL_BYTES)
                parsed = json.loads(data.decode("utf-8"), parse_constant=invalid_constant,
                                    object_pairs_hook=reject_duplicate_keys if is_config else None)
                value = obj(parsed) if isinstance(parsed, dict) else {}
                if len(_SKILL_SECRET_CACHE) >= 16 and cache_key not in _SKILL_SECRET_CACHE:
                    _SKILL_SECRET_CACHE.clear()
                _SKILL_SECRET_CACHE[cache_key] = (key, value)
                return value
            except (OSError, ValueError, ShadowPMError, RecursionError):
                _SKILL_SECRET_CACHE.pop(cache_key, None)
                return {}

        config = load_json(root / "config.json", is_config=True)
        token_name = config.get("userAccessTokenFile")
        if not isinstance(token_name, str) or not token_name.strip():
            token_name = ".user_access_token.json"
        try:
            tokens = load_json(root / token_name, is_config=False)
        except (OSError, ValueError, TypeError):
            tokens = {}
        secrets = extract_skill_secrets(config, tokens)
        history = _SKILL_RECENT_SECRETS.setdefault(root, deque(maxlen=32))
        if secrets and (not history or history[-1] != secrets):
            history.append(secrets)
        return tuple(dict.fromkeys(secret for group in history for secret in group))


class FeishuAPIBridge:
    def __init__(self, raw_dir, cfg=None):
        self.cfg = os.environ if cfg is None else cfg
        self.raw_dir = Path(raw_dir).expanduser().absolute()
        self.credentials_lock = Lock()
        self.credentials_cache = {}
        self.recent_secrets = deque(maxlen=32)
        self.integrity_lock = Lock()
        self.script_digests = {}
        self.script_dependencies = {}
        try:
            self.skill_dir = skill_root(self.raw_dir)
            self.scripts_dir = self.skill_dir / "scripts"
            protected(self.scripts_dir.lstat(), stat.S_ISDIR)
            check_skill_tree(self.skill_dir)
        except (OSError, ValueError, RuntimeError):
            raise ShadowPMError("FEISHU_API_SKILL_DIR 路径不安全或缺少 scripts 目录", 2) from None
        self.node_link = shutil.which("node", path=self.cfg.get("PATH"))
        if not self.node_link:
            raise ShadowPMError("FEISHU_API_SKILL_DIR 已配置，请安装 Node.js 并加入 PATH", 2)
        try:
            self.node_bin = checked_node(self.node_link)
        except (OSError, ValueError, RuntimeError):
            raise ShadowPMError("飞书桥接 Node.js 路径不安全", 2) from None
        self.transport_env()
        self._pin_initial_scripts()

    def _pin_initial_scripts(self):
        try:
            with self.integrity_lock:
                for script in sorted(ALLOWED_SCRIPTS):
                    candidate = self.scripts_dir / script
                    try:
                        candidate.lstat()
                    except FileNotFoundError:
                        continue
                    digests = self.script_tree(candidate)
                    self.script_digests.update(digests)
                    self.script_dependencies[candidate] = frozenset(digests)
        except (OSError, ValueError, RuntimeError):
            raise ShadowPMError("飞书只读脚本缺失或路径不安全", 2) from None

    def credential_file(self, path, *, config):
        with skill_file(self.skill_dir, path, MAX_CREDENTIAL_BYTES) as (handle, key):
            cached = self.credentials_cache.get((path, config))
            if cached is not None and key == cached[0]:
                return cached
            data = read_skill_bytes(handle, key, MAX_CREDENTIAL_BYTES)
        try:
            parsed = json.loads(data.decode("utf-8"), parse_constant=invalid_constant,
                                object_pairs_hook=reject_duplicate_keys if config else None)
            if config and not isinstance(parsed, dict):
                raise ValueError
        except (ValueError, ShadowPMError, RecursionError):
            if config:
                raise ValueError from None
            parsed = {}
        return key, obj(parsed)

    def read_credentials(self, path, *, config=False):
        cache_key = (path, config)
        try:
            record = self.credential_file(path, config=config)
        except FileNotFoundError:
            self.credentials_cache.pop(cache_key, None)
            return {}
        if cache_key not in self.credentials_cache and len(self.credentials_cache) >= 3:
            self.credentials_cache.clear()
        self.credentials_cache[cache_key] = record
        return record[1]

    def credential_config(self, *, strict=False):
        with self.credentials_lock:
            config, tokens = {}, {}
            try:
                config = self.read_credentials(self.skill_dir / "config.json", config=True)
                token_path = self.skill_dir / (config.get("userAccessTokenFile") or ".user_access_token.json")
                tokens = self.read_credentials(token_path)
            except (OSError, TypeError, ValueError, RecursionError):
                if strict:
                    raise ShadowPMError("飞书技能配置无效或用户令牌文件路径不安全", 2) from None
            secrets = extract_skill_secrets(config, tokens)
            if secrets and (not self.recent_secrets or self.recent_secrets[-1] != secrets):
                self.recent_secrets.append(secrets)
            return config, tuple(dict.fromkeys(secret for group in self.recent_secrets for secret in group))

    def runtime_secrets(self) -> tuple[str, ...]:
        return self.credential_config()[1]

    def transport_env(self):
        config, _ = self.credential_config(strict=True)
        api_base = self.cfg.get("FEISHU_API_BASE", "").strip()
        https_api_base = api_base if api_base.startswith("https://") else ""
        domain = config.get("domain") or self.cfg.get("FEISHU_BASE_URL") or https_api_base or DEFAULT_API_DOMAIN
        effective = {}
        for source in (os.environ, self.cfg):
            for key in PROXY_NAMES:
                value = source.get(key, source.get(key.upper()))
                if value is not None:
                    effective[key] = effective[key.upper()] = value
        try:
            target = urlsplit(domain)
            if target.scheme != "https" or not target.hostname or target.username is not None or target.port == 0:
                raise ValueError
            active, proxies = proxy_config(effective, domain)
            if active:
                if not proxies.get(target.scheme, "").strip():
                    raise ValueError
                client = self.scripts_dir / "lib/client.cjs"
                with skill_file(self.skill_dir, client, MAX_SCRIPT_BYTES) as (handle, key):
                    source = read_skill_bytes(handle, key, MAX_SCRIPT_BYTES).decode("utf-8")
                bypass_hosts = ("feishu.cn", "larkoffice.com", target.hostname)
                if (PROXY_RESET.search(source)
                        or (PROXY_BYPASS_WRITE.search(source)
                            and any(host in source.lower() for host in bypass_hosts))
                        or not PROXY_AWARE_TRANSPORT.search(source)):
                    raise ValueError
                for scheme, proxy in active.items():
                    effective[scheme + "_proxy"] = effective[scheme.upper() + "_PROXY"] = proxy
        except (ShadowPMError, OSError, TypeError, ValueError, AttributeError):
            raise ShadowPMError(PROXY_ERROR, 2) from None
        effective["FEISHU_DOMAIN"] = domain
        return effective

    def _script_helper_targets(self, path, source):
        targets = []
        for _, target in LOCAL_REQUIRE.findall(source):
            candidate = Path(os.path.normpath(path.parent / target))
            if not candidate.is_relative_to(self.skill_dir):
                raise ValueError
            # Node tries the exact filename, then .js, then .json.
            for helper in (candidate, Path(str(candidate) + ".js"), Path(str(candidate) + ".json")):
                try:
                    helper.lstat()
                except FileNotFoundError:
                    continue
                if helper.suffix not in (".cjs", ".js", ".json"):
                    raise ValueError
                targets.append(helper)
                break
            else:
                raise ValueError
        for _, ref in LOCAL_SCRIPT_REF.findall(source):
            for base in (path.parent, self.scripts_dir, self.scripts_dir / "auth", self.scripts_dir / "lib"):
                candidate = Path(os.path.normpath(base / ref))
                if not candidate.is_relative_to(self.skill_dir):
                    continue
                try:
                    candidate.lstat()
                except FileNotFoundError:
                    continue
                if candidate.suffix in (".cjs", ".js") and candidate != path:
                    targets.append(candidate)
                    break
        return targets

    def script_tree(self, entry):
        pending = [entry]
        digests = {}
        while pending:
            path = pending.pop()
            if path in digests:
                continue
            with skill_file(self.skill_dir, path, MAX_SCRIPT_BYTES) as (handle, key):
                data = read_skill_bytes(handle, key, MAX_SCRIPT_BYTES)
            digests[path] = hashlib.sha256(data).digest()
            if path.suffix == ".json":
                continue
            source = data.decode("utf-8")
            pending.extend(self._script_helper_targets(path, source))
        return digests

    def script_path(self, script):
        if script not in ALLOWED_SCRIPTS:
            raise ShadowPMError("飞书桥接仅支持预置只读脚本")
        candidate = self.scripts_dir / script
        try:
            if skill_root(self.raw_dir) != self.skill_dir or checked_node(self.node_link) != self.node_bin:
                raise ValueError
            with self.integrity_lock:
                digests = self.script_tree(candidate)
                dependencies = frozenset(digests)
                if (self.script_dependencies.get(candidate, dependencies) != dependencies
                        or any(self.script_digests.get(path, digest) != digest for path, digest in digests.items())):
                    raise ValueError
                self.script_digests.update(digests)
                self.script_dependencies[candidate] = dependencies
        except (OSError, ValueError, RuntimeError):
            raise ShadowPMError("飞书只读脚本缺失或路径不安全", 2) from None
        return candidate

    def run(self, script, payload=None, *, deadline=None, **variables):
        cutoff = monotonic() + RUN_TIMEOUT
        if deadline is not None:
            cutoff = min(cutoff, deadline)
        seconds_left(cutoff)
        if script in ALLOWED_SCRIPTS and not variables.keys() <= SCRIPT_ENV[script]:
            raise ShadowPMError("飞书桥接脚本参数无效")
        env = {name: os.environ[name] for name in SYSTEM_ENV if name in os.environ}
        env.update(self.transport_env())
        env.update(variables, FEISHU_AUTH_MODE="auto")
        path = self.script_path(script)
        try:
            stdin = json.dumps(payload).encode("utf-8") if payload is not None else b""
            if len(stdin) > 512:
                raise ValueError
            stdout = self.read_stdout(path, env, stdin, cutoff)
            data = json.loads(stdout.decode("utf-8"), object_pairs_hook=reject_duplicate_keys,
                              parse_constant=invalid_constant)
            if isinstance(data, dict) and "success" in data:
                if data["success"] is not True or "data" not in data:
                    raise ValueError
                data = data["data"]
            if not isinstance(data, (dict, list)):
                raise ValueError
            validate_strings(data)
            # Mask before rendering can truncate or insert Markdown escapes inside a credential.
            mask = credential_masker(self.cfg, self.runtime_secrets())
            data = mask_json_strings(data, mask)
            seconds_left(cutoff)
            return data
        except subprocess.TimeoutExpired:
            raise ShadowPMError(TIMEOUT, 3) from None
        except (ValueError, OSError, RecursionError):
            raise ShadowPMError(READ_FAILED, 3) from None
        except ShadowPMError as exc:
            if exc.code == 3 and str(exc) == TIMEOUT:
                raise
            raise ShadowPMError(READ_FAILED, 3) from None

    def read_stdout(self, path, env, payload, deadline):
        seconds_left(deadline)
        # Windows 没有 start_new_session；改用新进程组 + 无窗口，配合 taskkill /T 收树。
        options = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW}
                   if IS_WINDOWS else {"start_new_session": True})
        with subprocess.Popen([self.node_bin, str(path)], cwd=self.skill_dir, env=env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              shell=False, **options) as child:
            try:
                try:
                    child.stdin.write(payload)
                    child.stdin.close()
                except BrokenPipeError:
                    pass
                output = bytearray()
                overflow = Event()

                def pump():
                    # Windows 的 selectors 不支持子进程管道，统一用读线程 + 字节上限实现。
                    # os.read 只返回「当前可用」字节；BufferedReader.read(n) 会一直阻塞到读满 n。
                    try:
                        while True:
                            chunk = os.read(child.stdout.fileno(), 65536)
                            if not chunk:
                                return
                            output.extend(chunk)
                            if len(output) > MAX_STDOUT_BYTES:
                                overflow.set()
                                return
                    except (OSError, ValueError):
                        return

                reader = Thread(target=pump, daemon=True)
                reader.start()
                reader.join(seconds_left(deadline))
                if overflow.is_set():
                    raise ValueError
                if reader.is_alive():
                    raise subprocess.TimeoutExpired(child.args, RUN_TIMEOUT)
                status = child.wait(timeout=seconds_left(deadline))
            except BaseException:
                # The skill can spawn a token-refresh helper. Cancel the whole invocation.
                terminate(child)
                child.wait()
                raise
            if status:
                raise ValueError
            return output

    def fetch(self, kind, token, sub_id=None, *, deadline=None):
        if deadline is None:
            deadline = monotonic() + RUN_TIMEOUT
        seconds_left(deadline)
        if not valid_id(token) or (sub_id is not None and not valid_id(sub_id)):
            raise ShadowPMError("飞书资源标识无效")
        title = ""
        if kind == "wiki":
            node = obj(obj(self.run("wiki/get_node.cjs", TOKEN=token, deadline=deadline)).get("node"))
            kind, token = node.get("obj_type"), node.get("obj_token")
            if kind not in ("docx", "bitable", "sheet") or not valid_id(token):
                raise ShadowPMError("该知识库节点类型暂不支持读取")
            title = flatten(node.get("title"))
        if kind == "docx":
            resource_title, content = self.docx(token, deadline=deadline)
        elif kind in ("base", "bitable"):
            resource_title, content = self.bitable(token, sub_id, deadline=deadline)
        elif kind in ("sheets", "sheet"):
            resource_title, content = self.sheet(token, sub_id, deadline=deadline)
        elif kind == "board":
            data = self.run("board/list_nodes.cjs", WHITEBOARD_ID=token, deadline=deadline)
            resource_title, content = "飞书画板", render_board(data)
        else:
            raise ShadowPMError("该飞书资源类型暂不支持读取")
        seconds_left(deadline)
        if not content.strip():
            raise ShadowPMError("飞书资源暂无可读取的正文")
        title = " ".join((title or resource_title).split())
        if len(title) > 512:
            title = "飞书资源"
        return title, limited_content(content), token, "飞书技能只读"

    def bitable(self, token, sub_id, *, deadline):
        tables = self.targets(self.run("bitable/list_tables.cjs", APP_TOKEN=token, deadline=deadline),
                              "table_id", sub_id, "items", "tables")
        sections = []
        for table in tables:
            env = {"APP_TOKEN": token, "TABLE_ID": table["table_id"], "deadline": deadline}
            fields = objects(self.run("bitable/list_fields.cjs", **env), "items", "fields")
            records = objects(self.run("bitable/search_records.cjs", RECORD_PAGE, **env), "items", "records")
            sections.append((flatten(table.get("name")) or "数据表", render_records(fields, records)))
        return self.sections(sections, "飞书多维表格")

    def sheet(self, token, sub_id, *, deadline):
        sheets = self.targets(self.run("sheet/query_sheets.cjs", SPREADSHEET_TOKEN=token, deadline=deadline),
                              "sheet_id", sub_id, "sheets", "items")
        sections = []
        for sheet in sheets:
            data = self.run("sheet/read_range.cjs", SPREADSHEET_TOKEN=token,
                            RANGE=f"{sheet['sheet_id']}!A1:Z50", VALUE_RENDER="ToString", deadline=deadline)
            sections.append((flatten(sheet.get("title")) or "工作表", render_sheet(data)))
        return self.sections(sections, "飞书电子表格")

    @staticmethod
    def targets(data, key, sub_id, *collection_keys):
        targets = [item for item in objects(data, *collection_keys) if valid_id(item.get(key))]
        if sub_id is not None:
            targets = [item for item in targets if item[key] == sub_id]
            if not targets:
                raise ShadowPMError("飞书链接指定的表不存在或不可读")
        return targets[:3]

    @staticmethod
    def sections(sections, title):
        if len(sections) == 1:
            title = sections[0][0]
        return title, "\n\n".join(f"## {name}\n\n{body}" for name, body in sections)

    def docx(self, token, *, deadline):
        blocks = objects(self.run("docx/list_blocks.cjs", DOC_ID=token, deadline=deadline), "blocks", "items")
        return DocxRenderer(self, token, blocks, deadline=deadline).render()


TEXT_BLOCKS = {
    1: "page", 2: "text", **{kind: f"heading{kind - 2}" for kind in range(3, 12)},
    12: "bullet", 13: "ordered", 14: "code", 15: "quote", 17: "todo", 19: "callout",
}


class DocxRenderer:
    def __init__(self, bridge, token, blocks, *, deadline):
        self.bridge = bridge
        self.token = token
        self.deadline = deadline
        self.blocks = {block["block_id"]: block for block in blocks if valid_id(block.get("block_id"))}
        self.visited = set()
        self.embeds = {"table": 3, "board": 2}

    def children(self, block):
        return [key for key in items(block.get("children")) if valid_id(key) and key in self.blocks]

    def render(self):
        roots = [key for key, block in self.blocks.items() if block.get("block_type") == 1]
        if not roots:
            children = {child for block in self.blocks.values() for child in self.children(block)}
            roots = [key for key in self.blocks if key not in children] or list(self.blocks)
        title = rich_text(obj(self.blocks[roots[0]].get("page"))) if roots else ""
        try:
            content = "\n\n".join(body for key in roots if (body := self.render_block(key)))
        except RecursionError:
            raise ShadowPMError("飞书文档层级过深，无法安全读取") from None
        return title or "飞书云文档", content

    def render_block(self, key):
        seconds_left(self.deadline)
        if key in self.visited:
            return ""
        self.visited.add(key)
        block = self.blocks[key]
        kind = block.get("block_type")
        if type(kind) is not int:
            return ""
        if kind == 31:
            return self.table(block)
        if kind in (18, 30, 43):
            return self.embedded(key, kind, block)
        payload = obj(block.get(TEXT_BLOCKS.get(kind)))
        text = rich_text(payload)
        child_lines = [body for child in self.children(block) if (body := self.render_block(child))]
        if kind == 19:
            body = "\n\n".join(["[提示] " + text, *child_lines])
            return "\n".join("> " + line if line else ">" for line in body.split("\n"))
        if kind == 14 and text:
            fence = "`" * max(3, 1 + max(map(len, re.findall(r"`+", text)), default=0))
            text = f"{fence}\n{text}\n{fence}"
        elif kind in (1, *range(3, 12)) and text:
            text = ("#" if kind == 1 else "#" * min(kind - 1, 6)) + " " + text
        elif kind == 17:
            text = ("- [x] " if obj(payload.get("style")).get("done") is True else "- [ ] ") + text
        elif kind in (12, 13, 15) and text:
            prefix = {12: "- ", 13: "1. ", 15: "> "}[kind]
            text = prefix + text.replace("\n", "\n" + ("> " if kind == 15 else "   "))
        if kind in (12, 13, 17):
            child_lines = ["   " + line.replace("\n", "\n   ") for line in child_lines]
        return "\n\n".join(filter(None, [text, *child_lines]))

    def table(self, block):
        payload = obj(block.get("table"))
        prop = obj(payload.get("property"))
        rows, columns = prop.get("row_size"), prop.get("column_size")
        if (type(rows) is not int or type(columns) is not int or rows <= 0 or columns <= 0
                or rows > MAX_TABLE_ROWS or columns > MAX_TABLE_COLS or rows * columns > MAX_TABLE_CELLS):
            return "[飞书原生表格尺寸无效或超过读取上限]"
        cells = items(payload.get("cells")) or self.children(block)
        values = [self.render_block(key) if valid_id(key) and key in self.blocks else ""
                  for key in cells[:rows * columns]]
        values.extend([""] * (rows * columns - len(values)))
        return markdown_table([values[start:start + columns] for start in range(0, len(values), columns)])

    def embedded(self, key, kind, block):
        label = {18: "多维表格", 30: "电子表格", 43: "画板"}[kind]
        token = obj(block.get("board")).get("token")
        if kind == 43 and not valid_id(token):
            return "[嵌入画板暂无可读内容]"
        group = "board" if kind == 43 else "table"
        if not self.embeds[group]:
            return f"[已达到嵌入{label}的读取上限]"
        self.embeds[group] -= 1
        env = {"DOC_ID": self.token, "BLOCK_ID": key, "deadline": self.deadline}
        try:
            if kind == 18:
                data = self.bridge.run("docx/read_embedded_bitable.cjs", RECORD_PAGE, **env)
                body = render_records(objects(data, "fields"), objects(data, "records", "items"))
            elif kind == 30:
                body = render_sheet(self.bridge.run("docx/read_embedded_sheet.cjs", CELL_RANGE="A1:Z50",
                                                  VALUE_RENDER="ToString", **env))
            else:
                body = render_board(self.bridge.run("board/list_nodes.cjs", WHITEBOARD_ID=token,
                                                   deadline=self.deadline))
        except ShadowPMError:
            seconds_left(self.deadline)
            body = ""
        return f"**嵌入{label}**\n\n{body}" if body else f"[嵌入{label}暂无可读内容]"
