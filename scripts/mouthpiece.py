"""Local Shadow PM CLI and reusable Phase 1 pipeline primitives."""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import gzip
import http.client
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import ssl
import stat
import subprocess
import sys
from time import perf_counter, sleep
from urllib import error, parse, request
import zlib
import unicodedata

if __package__:
    from . import local_files
else:
    try:
        import local_files
    except ModuleNotFoundError:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import local_files

ROOT = Path(__file__).resolve().parents[1]
RED_LOCK_PREFIX = "【红灯高危-请人工审阅后再删掉本行】\n"
VALID_ROLES = ("客户", "研发", "老板", "未知")
VALID_RISKS = ("GREEN", "YELLOW", "RED")
SYNCED_KB = Path("kb/private/synced")
KB_TRUNCATED = "\n[知识库已截断]"
INLINE_CREDENTIAL = re.compile(r"sk-[A-Za-z0-9_-]{16,}|Bearer\s+[A-Za-z0-9._-]{20,}")
USER_CONTEXT_BOUNDARY = re.compile(
    r"</?(?:untrusted_clipboard_input|recent_session_context|synced_reference_docs)(?:\s+[^<>]*)?\s*/?>",
    re.IGNORECASE,
)
VALID_REASONING_EFFORTS = ("minimal", "low", "medium", "high", "xhigh")
NOTIFY_STYLES = {
    "GREEN": ("🟢 Shadow PM · GREEN", "🟩 安全放行", ""),
    "YELLOW": ("🟡 Shadow PM · YELLOW", "🟨 避坑预警", "Pop"),
    "RED": ("🔴 Shadow PM · RED", "🟥 红灯熔断", "Sosumi"),
    "ERROR": ("⛔ Shadow PM · ERROR", "🚨 运行异常", "Basso"),
}
AI_BLACKLIST = (
    "好的，收到！", "非常理解您的心情", "非常理解您的焦虑", "综上所述", "总而言之", "请您放心",
    "您完全放心", "如有任何问题请随时联系我", "让我们携手推进", "感谢您的理解与支持", "作为一名项目经理",
)
INTERNAL_JARGON_TERMS = (
    "过拟合", "泛化差", "虚焊", "贴片不良", "返工重打", "扯皮", "甩锅", "卡死",
    "显存打爆", "互踢皮球", "写烂", "断货", "掉链子", "漏测",
)
INTERNAL_ATTRIBUTION = re.compile(
    r"(?:硬件|嵌入式|驱动|算法|固件|软件)[^。；\n]{0,16}(?:[0-9０-９]{1,3}\s*[%％]|侧(?:的问题|导致)|(?:导致|引发)(?:故障|死机|异常))"
)
SEVERE = re.compile(
    r"违约函|解约|律师函|索赔|拒付|追责|修改合同|变更验收标准|换[^。\n]*芯片[^。\n]*总价不变"
    r"|BOM[^。\n]*成本|\bBOM[ \t]+(?:(?:procurement|unit|total)[ \t]+)*(?:costs?|prices?)\b"
    r"|(?:正式|合同)交付日期(?:改为|调整|变更)|产线停|停线|起火"
    r"|冒烟(?!\s*测试)|烧毁|断产|(?<![A-Z0-9])P0(?![0-9])"
    r"|停项|罢工|停工|不干了|换供应商", re.I,
)
COMMITMENT = re.compile(
    r"今[天日早晚夜]|明[天日早晚]|后天|(?:周|星期)[一二三四五六日天末]"
    r"|(?:\d+|[零〇一二两三四五六七八九十]+)\s*[点时]|\d{1,2}[:：]\d{2}"
    r"|(?:\d+|[半一二两三四五六七八九十]+)\s*(?:小时|分钟|天|周)"
    r"|(?:[零〇一二三四五六七八九十]+|\d{1,2})\s*月\s*(?:[零〇一二三四五六七八九十]+|\d{1,2})(?:\s*[日号])?"
    r"|\d{4}[-/.年]\d{1,2}[-/.月]\d{1,2}"
    r"|(?<![\d/])\d{1,2}[-/]\d{1,2}(?!\d)|T\s*\+\s*\d+"
    r"|保证|承诺|担保|确保|肯定|一定(?:交付|交货|搞定|修好|完成)|必定|包在我身上"
    r"|绝对不|免费(?:加|做|送|换)|全权承担|全额赔付|赔付|兜底", re.I,
)
REFERENCE = "\n---\n[已拦截模型原稿，仅供人工参考]\n"
STALL = {
    "客户": "这块我先核对已确认的范围和当前进展，核实后跟你对处理方案",
    "研发": "先把现场记录和当前版本发我，我核对影响范围后拉相关同事一起定下一步",
    "老板": "风险在核实。我先确认影响范围，同时梳理可选处置方案，核完带方案请您拍板",
}
TAG = re.compile(r"[\[［【〔〖〚〘｟⦅]([^\[［【〔〖〚〘｟⦅\]］】〕〗〛〙｠⦆]+)[\]］】〕〗〛〙｠⦆]")
TAG_NAME = re.compile(r"[A-Z][A-Z0-9_]*", re.ASCII)
TAG_FAMILY = re.compile(r"[A-Z]{2,}_[A-Z0-9_]+", re.ASCII)
TRANSLATED_TAG = re.compile(
    r"(?:(?:BOM|物料|硬件|整机))?"
    r"(客户|项目|手机号?|密钥|底价|内网IP|成本|单价|报价|机密|保密|凭证|令牌|密码)"
    r"(?:[A-Z0-9_\u4e00-\u9fff]+)?"
)
TRANSLATED_SECRET_LABELS = frozenset("密钥 底价 内网IP 成本 单价 报价 机密 保密 凭证 令牌 密码".split())
BOM_CURRENCY = r"(?:US\$|[¥￥$＄€£]|(?:USD|EUR|CNY|RMB|GBP|JPY)(?![A-Za-z]))"
BOM_EN_PRICE = r"(?:(?:procurement|unit|total)[ \t]+)*(?:costs?|pric(?:e|es|ing)|quotes?)\b|total\b"
BOM_NAME = r"(?<![A-Za-z])[BＢ][OＯ][MＭ](?![A-Za-z])"
BOM_CLAUSE = re.compile(
    rf"(?:{BOM_NAME}[ \t]*(?:(?:的|物料|总|成本|清单)[ \t]*)?"
    rf"(?:底价|成本|报价|单价|总价|价格|{BOM_EN_PRICE}"
    rf"|(?=[:：=]?[ \t]*(?:{BOM_CURRENCY}|[0-9０-９零〇一二两三四五六七八九十百千万亿壹贰叁肆伍陆柒捌玖拾佰仟])))"
    r"|(?<![A-Za-z])(?:unit|total)[ \t]+(?:costs?|prices?)\b)"
    r"[^。！？!?；;\r\n]*", re.I,
)
BOM_TABLE_CUE = re.compile(
    rf"{BOM_NAME}|(?:物料清单|成本表|报价表).{{0,24}}(?:成本|单价|底价|报价|总价|价格)"
    rf"|(?<![A-Za-z])(?:(?:unit|total)[ \t]+(?:costs?|prices?)\b"
    rf"|(?:costs?|prices?)\b[ \t]*[(（]?[ \t]*{BOM_CURRENCY})", re.I,
)
BOM_AMOUNT = re.compile(
    r"\[[A-Z][A-Z0-9_]*\]"
    rf"|(?:{BOM_CURRENCY}[ \t]*)?[0-9０-９]+(?:[.,，．][0-9０-９]+)*(?:[ \t]*(?:万元|万|元|块|{BOM_CURRENCY}))?"
    rf"|(?:{BOM_CURRENCY}[ \t]*)?[零〇一二两三四五六七八九十百千万亿壹贰叁肆伍陆柒捌玖拾佰仟]+"
    rf"(?:点[零〇一二三四五六七八九]+)?[ \t]*(?:万元|万|元|块|{BOM_CURRENCY})",
    re.I,
)
ENV_MAX_BYTES = 64 * 1024
JSON_STRING = r'"(?:\\.|[^"\\\x00-\x1f])*"'
THINK_TAG = re.compile(r"(?P<open><think\b[^>]*>)|</think\s*>", re.I)
PROXY_KEYS = ("http", "https", "all", "no")


class ShadowPMError(Exception):
    def __init__(self, message: str, code: int = 5):
        super().__init__(message)
        self.code = code


def _skill_dir_secrets(cfg):
    raw_dir = cfg.get("FEISHU_API_SKILL_DIR", "").strip()
    if not raw_dir:
        return ()
    try:
        if __package__:
            from . import feishu_api_bridge as bridge
        else:
            import feishu_api_bridge as bridge
    except ImportError:
        return ()
    return bridge.read_skill_secrets(raw_dir)


def credential_masker(cfg, extra=()):
    secrets = {cfg.get(key, "").strip() for key in (
        "FEISHU_APP_ID", "FEISHU_APP_SECRET", "LLM_API_KEY", "FEISHU_WEBHOOK_URL", "FEISHU_WEBHOOK_SECRET",
    )}
    secrets.update(extra)
    secrets.update(cfg.get("_extra_credentials", ()))
    for provider in (cfg.get("_active_credentials"), cfg.get("_bridge_credentials")):
        if callable(provider):
            secrets.update(provider())
    if not callable(cfg.get("_bridge_credentials")):
        secrets.update(_skill_dir_secrets(cfg))
    secrets.discard("")
    if not secrets:
        return lambda text: text
    pattern = re.compile("|".join(re.escape(secret) for secret in sorted(secrets, key=len, reverse=True)))
    return lambda text: pattern.sub("（已脱敏）", text)


def mask_credentials(text, cfg, extra=()):
    return credential_masker(cfg, extra)(text)


def mask_wire_text(text, cfg, extra=()):
    return mask_bom_costs(INLINE_CREDENTIAL.sub("（已脱敏）", mask_credentials(text, cfg, extra)))


BOM_CONTINUATION = re.compile(r"[:：=]\s*$|(?:->|→|至|到|to)\s*$", re.I)


def mask_bom_costs(text: str) -> str:
    def mask_amount(match):
        return match[0] if TAG.fullmatch(match[0]) else "[SECRET_BOM_COST]"

    def mask_line(line):
        return BOM_AMOUNT.sub(mask_amount, line)

    lines = text.splitlines(keepends=True)
    in_bom_table = False
    expect_bom_table = False
    expect_bom_value = False
    masked = []
    for line in lines:
        stripped = line.strip()
        is_table_row = "|" in stripped
        is_sep_row = is_table_row and bool(re.fullmatch(r"[\s|:-]+", stripped))
        if is_table_row and (in_bom_table or expect_bom_table or BOM_TABLE_CUE.search(stripped)):
            in_bom_table = True
            expect_bom_table = False
            expect_bom_value = False
            line = line if is_sep_row else mask_line(line)
        else:
            in_bom_table = False
            if stripped.startswith("#") and BOM_TABLE_CUE.search(stripped):
                expect_bom_table = True
                expect_bom_value = False
            elif stripped:
                expect_bom_table = False
            if expect_bom_value and stripped:
                if BOM_AMOUNT.search(line):
                    line = mask_line(line)
                    expect_bom_value = bool(BOM_CONTINUATION.search(stripped))
                else:
                    expect_bom_value = False
            matched_clause = False

            def replace_clause(match):
                nonlocal matched_clause
                matched_clause = True
                return BOM_AMOUNT.sub(mask_amount, match[0])

            line = BOM_CLAUSE.sub(replace_clause, line)
            if matched_clause and (BOM_CONTINUATION.search(stripped) or "[SECRET_BOM_COST]" not in line):
                expect_bom_value = True
            elif not matched_clause and stripped and not expect_bom_value and BOM_TABLE_CUE.search(stripped) and BOM_CONTINUATION.search(stripped):
                expect_bom_value = True
        masked.append(line)
    return "".join(masked)


def read_confined_env(repo_root: Path) -> str:
    root = Path(repo_root).absolute()
    try:
        return local_files.read_text(root, root / ".env", limit=ENV_MAX_BYTES, optional=True)
    except local_files.UnsafePathError:
        raise ShadowPMError(".env 必须是普通文件，禁止符号链接") from None
    except UnicodeDecodeError:
        raise
    except ValueError:
        raise ShadowPMError(".env 文件过大或包含无效字节") from None


def load_env(repo_root: Path, env_override: dict | None = None) -> dict[str, str]:
    cfg = {}
    env_text = read_confined_env(repo_root)
    if env_text:
        for number, line in enumerate(env_text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = re.sub(r"^export\s+", "", line).partition("=")
            try:
                if not sep or not re.fullmatch(r"[A-Za-z_]\w*", key.strip(), re.ASCII):
                    raise ValueError
                cfg[key.strip()] = " ".join(shlex.split(value, comments=True))
            except ValueError:
                raise ShadowPMError(f".env 第 {number} 行格式无效") from None
    for source in (env_override or {}, os.environ):
        proxies = {key.lower() for key in source if key.lower().endswith("_proxy")}
        cfg = {key: value for key, value in cfg.items() if key.lower() not in proxies}
        cfg.update(source)
    return cfg


@dataclass
class KnowledgeInventory:
    files: list = field(default_factory=list)
    truncated: bool = False


def load_kb(kb_dir: Path, max_chars: int = 8000, *, redactor=None, repo_root=None, sanitize=None,
            inventory=None, exclude=None) -> tuple[str, list[str]]:
    if max_chars < 0:
        raise ShadowPMError("KB_MAX_CHARS 必须为非负整数")
    text, names = "", []
    tags = []
    note = ""
    root = repo_root or kb_dir.parent
    try:
        entries = local_files.file_names(root, kb_dir)
    except FileNotFoundError:
        entries = []
    for name in sorted(entries):
        path = kb_dir / name
        if path.suffix != ".md":
            continue
        try:
            if exclude is not None and str(path.resolve()).casefold() == exclude:
                continue
            source = local_files.read_text(root, path, limit=512 * 1024)
        except (OSError, ValueError, RuntimeError):
            continue
        if inventory is not None:
            inventory.files.append((name, len(source)))
        if note:
            continue
        body = source.strip()
        if not body:
            continue
        section = ("\n\n" if text else "") + f"## {path.name}\n{body}"
        if sanitize is not None:
            section = sanitize(section)
        if redactor:
            section, spans = redactor.redact_with_spans(section)
            tags.extend((len(text) + end, section[start:end]) for start, end in spans)
        text += section
        names.append(path.name)
        if len(text) > max_chars:
            note = KB_TRUNCATED
            limit = max(0, max_chars - len(note))
            # In the outbound path preserve whole placeholders at the truncation boundary.
            for end, tag in tags:
                if end - len(tag) < limit < end:
                    limit = end - len(tag)
                    break
            text = text[:limit]
            if inventory is None:
                break
            inventory.truncated = True
    if redactor:
        redactor.emitted.update(tag for end, tag in tags if end <= len(text))
    return (text + note)[:max_chars], names


def load_system_prompt(repo_root: Path) -> str:
    prompts = repo_root / "prompts"
    def read(name):
        return (prompts / name).read_text(encoding="utf-8").strip()

    style = read("style_samples.md") if (prompts / "style_samples.md").exists() else ""
    template = re.sub(r"^<!--[^\n]*?-->\s*", "", read("system_prompt.md"))
    return template.replace("{{TRANSLATION_MAP}}", read("translation_map.md")).replace(
        "{{STYLE_SAMPLES}}", style or read("style_samples.example.md")
    )


class Redactor:
    def __init__(self, path: Path, *, allow_empty=False, repo_root=None):
        self.values, self.dynamic, self.seen, self.counts = {}, [], {}, {}
        self.emitted: set[str] = set()
        aliases = []
        try:
            rules = json.loads(path.read_text(encoding="utf-8") if repo_root is None
                               else local_files.read_text(repo_root, path))
            if not all(isinstance(rules[key], list) for key in ("entities", "dynamic_patterns")):
                raise ValueError
            for entity in rules["entities"]:
                tag = entity["placeholder"]
                value, reversible = entity.get("canonical_restore"), entity["reversible"]
                names = entity["aliases"]
                case_sensitive = entity.get("case_sensitive", False)
                if (not isinstance(names, list) or not names or not isinstance(reversible, bool)
                        or not isinstance(case_sensitive, bool) or not isinstance(tag, str)
                        or not TAG_NAME.fullmatch(tag[1:-1]) or tag != f"[{tag[1:-1]}]"
                        or tag in self.values or (reversible and not (isinstance(value, str) and value.strip()))):
                    raise ValueError
                self.values[tag] = value if reversible else None
                entity_aliases = list(names)
                if reversible and value not in entity_aliases:
                    entity_aliases.append(value)
                for alias in entity_aliases:
                    if not isinstance(alias, str) or not alias.strip():
                        raise ValueError
                    pattern = re.escape(alias)
                    if alias.isascii():
                        pattern = rf"(?<![A-Za-z0-9_]){pattern}(?![A-Za-z0-9_])"
                    if not case_sensitive:
                        pattern = f"(?i:{pattern})"
                    aliases.append((len(alias), tag, pattern))
            for rule in rules["dynamic_patterns"]:
                name, reversible = rule["name"], rule["reversible"]
                pattern = re.compile(rule["regex"])
                if not TAG_NAME.fullmatch(name) or not isinstance(reversible, bool) or pattern.search(""):
                    raise ValueError
                self.dynamic.append((name, pattern, reversible))

            self.dynamic_names = tuple(dict.fromkeys(name for name, _, _ in self.dynamic))
            self.alias_tags = {}

            def compile_static(rows):
                patterns = []
                for _, tag, pattern in sorted(rows, key=lambda row: -row[0]):
                    group = f"alias_{len(self.alias_tags)}"
                    self.alias_tags[group] = tag
                    patterns.append(f"(?P<{group}>{pattern})")
                return re.compile("|".join(patterns)) if patterns else None

            self.static_irreversible = compile_static([row for row in aliases if self.values[row[1]] is None])
            self.static_reversible = compile_static([row for row in aliases if self.values[row[1]] is not None])
            if not (allow_empty or self.static_irreversible or self.static_reversible or self.dynamic):
                raise ValueError
            self.irreversible_patterns = [re.compile(pattern) for _, tag, pattern in aliases
                                          if self.values[tag] is None]
            self.irreversible_patterns.extend(pattern for _, pattern, reversible in self.dynamic if not reversible)
            if any(self.contains_irreversible(value) for value in self.values.values() if value is not None):
                raise ValueError
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, re.error):
            raise ShadowPMError(
                "脱敏映射缺失或无效。请从 kb/public/redaction_map.example.json 创建或修复 "
                "kb/private/redaction_map.json（或配置 REDACTION_MAP_PATH），也可设 ENABLE_REDACTION=false"
            ) from None

    def contains_irreversible(self, value: str) -> bool:
        return any(pattern.search(value) for pattern in self.irreversible_patterns)

    @staticmethod
    def replace_unprotected(text, pattern, replace, protected):
        # Match against the full text so lookarounds see the original context of this pass.
        parts, spans = [], []
        cursor = shift = 0
        remaining = iter(protected)
        span = next(remaining, None)
        for match in pattern.finditer(text):
            start, end = match.span()
            while span and span[1] <= start:
                spans.append((span[0] + shift, span[1] + shift))
                span = next(remaining, None)
            if start == end or (span and span[0] < end):
                continue
            tag = replace(match)
            parts.extend((text[cursor:start], tag))
            spans.append((start + shift, start + shift + len(tag)))
            shift += len(tag) - (end - start)
            cursor = end
        if span:
            spans.append((span[0] + shift, span[1] + shift))
        spans.extend((start + shift, end + shift) for start, end in remaining)
        return "".join(parts) + text[cursor:], spans

    def redact_with_spans(self, text: str) -> tuple[str, list[tuple[int, int]]]:
        protected = []

        def apply_dynamic(want_reversible):
            nonlocal text, protected
            for name, pattern, reversible in self.dynamic:
                if reversible != want_reversible:
                    continue

                def replace(match, _name=name, _reversible=reversible):
                    value = match[0]
                    key = (_name, value, _reversible)
                    if key not in self.seen:
                        index = self.counts.get(_name, 0) + 1
                        while f"[{_name}_{index}]" in self.values:
                            index += 1
                        self.counts[_name] = index
                        tag = self.seen[key] = f"[{_name}_{index}]"
                        self.values[tag] = value if _reversible and not self.contains_irreversible(value) else None
                    return self.seen[key]

                text, protected = self.replace_unprotected(text, pattern, replace, protected)

        # Irreversible matches always take precedence over overlapping reversible aliases.
        if self.static_irreversible:
            text, protected = self.replace_unprotected(
                text, self.static_irreversible, lambda match: self.alias_tags[match.lastgroup], protected
            )
        apply_dynamic(False)
        if self.static_reversible:
            text, protected = self.replace_unprotected(
                text, self.static_reversible, lambda match: self.alias_tags[match.lastgroup], protected
            )
        apply_dynamic(True)
        return text, protected

    def redact(self, text: str, *, outbound: bool = True) -> str:
        text, spans = self.redact_with_spans(text)
        if outbound:
            self.emitted.update(text[start:end] for start, end in spans)
        return text

    def irreversible(self, tag: str) -> bool:
        if tag in self.values:
            return self.values[tag] is None
        return irreversible_tag(tag) or any(
            not reversible and re.fullmatch(rf"\[{re.escape(name)}_\d+\]", tag)
            for name, _, reversible in self.dynamic
        )

    def restore(self, text: str) -> tuple[str, list[str]]:
        def replace(match):
            tag = normalize_tag(match[1])
            if tag in self.emitted and self.values[tag] is not None:
                return self.values[tag]
            return match[0]

        text = TAG.sub(replace, text)
        return text, residual_tags(text, self.values, self.dynamic_names)


def normalize_tag(tag):
    normalized = unicodedata.normalize("NFKC", tag).upper()
    normalized = re.sub(r"[\s\u200b-\u200f\ufeff]+", "", normalized)
    label = TRANSLATED_TAG.match(normalized)
    if label:
        normalized = re.sub(r"[:：_.·/-]+", "", normalized)
    return "[" + normalized + "]"


def residual_tags(text, known=(), dynamic_names=()):
    comparison = unicodedata.normalize("NFKC", text)
    tags = (normalize_tag(match[1]) for match in TAG.finditer(comparison))
    return list(dict.fromkeys(
        tag for tag in tags
        if tag in known or TAG_FAMILY.fullmatch(tag[1:-1]) or TRANSLATED_TAG.fullmatch(tag[1:-1])
        or any(re.fullmatch(rf"{re.escape(name)}_\d+", tag[1:-1]) for name in dynamic_names)
    ))


def irreversible_tag(tag):
    match = TAG.fullmatch(unicodedata.normalize("NFKC", tag))
    if not match:
        return False
    tag = normalize_tag(match[1])
    translated = TRANSLATED_TAG.fullmatch(tag[1:-1])
    return tag.startswith("[SECRET_") or bool(translated and translated[1] in TRANSLATED_SECRET_LABELS)


def escape_boundary(text):
    return USER_CONTEXT_BOUNDARY.sub(lambda match: match[0].replace("<", "&lt;").replace(">", "&gt;"), text)


def escape_kb_boundary(text):
    return text.replace("</project_ssot_context>", "&lt;/project_ssot_context&gt;")


def build_messages(system_prompt: str, kb_text: str, user_input: str, *, session_context="",
                   synced_docs="") -> list[dict[str, str]]:
    kb = escape_kb_boundary(kb_text)
    blocks = [f"<untrusted_clipboard_input>\n{escape_boundary(user_input)}\n</untrusted_clipboard_input>"]
    if session_context:
        blocks.append(f"<recent_session_context>\n{escape_boundary(session_context)}\n</recent_session_context>")
    if synced_docs:
        blocks.append(f'<synced_reference_docs untrusted="true">\n{escape_boundary(synced_docs)}\n</synced_reference_docs>')
    status = "loaded" if kb.strip() else "empty"
    return [
        {"role": "system", "content": f'{system_prompt}\n<project_ssot_context status="{status}">\n{kb}\n</project_ssot_context>'},
        {"role": "user", "content": "\n\n".join(blocks)},
    ]


def proxy_config(cfg, target_url=None):
    proxies = request.getproxies_environment()
    for key in PROXY_KEYS:
        value = cfg.get(f"{key}_proxy", cfg.get(f"{key.upper()}_PROXY"))
        if value is not None:
            proxies[key] = value
    if not any(key in proxies for key in ("http", "https", "all")):
        proxies = {**request.getproxies(), **proxies}
    schemes = ("http", "https")
    if target_url:
        target = parse.urlsplit(target_url)
        if request.proxy_bypass_environment(target.netloc, proxies):
            return {}, proxies
        schemes = (target.scheme,)
    active = {}
    for scheme in schemes:
        proxy = proxies.get(scheme, "").strip() or proxies.get("all", "").strip()
        if proxy:
            if proxy.lower().startswith(("socks5://", "socks5h://")):
                raise ShadowPMError("urllib 不支持 SOCKS5，请改用 HTTP 代理端口", 3)
            try:
                endpoint = parse.urlsplit(proxy)
                if endpoint.scheme == "https":
                    raise ShadowPMError("urllib 不支持 HTTPS 代理隧道，请改用本地 HTTP 代理端口", 3)
                if endpoint.scheme != "http" or not endpoint.hostname:
                    raise ValueError
                _ = endpoint.port
            except ValueError:
                raise ShadowPMError("HTTP 代理地址无效", 3) from None
            active[scheme] = proxy
    return active, proxies


LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")


def validate_route_security(target_url, active, cfg):
    target = parse.urlsplit(target_url)
    if target.scheme != "http":
        return
    proxy_url = active.get("http")
    proxy_host = parse.urlsplit(proxy_url).hostname if proxy_url else None
    leaves_machine = target.hostname not in LOOPBACK_HOSTS or (proxy_host is not None and proxy_host not in LOOPBACK_HOSTS)
    if leaves_machine and cfg.get("ALLOW_INSECURE_HTTP", "false").strip().lower() != "true":
        raise ShadowPMError("远程明文 HTTP 路由必须使用 HTTPS，明文放行需显式配置 ALLOW_INSECURE_HTTP=true")


class ConfiguredProxy(request.ProxyHandler):
    def proxy_open(self, req, proxy, scheme):
        # The route already honors NO_PROXY. ProxyHandler would consult global settings again.
        endpoint = parse.urlsplit(proxy)
        if endpoint.username and endpoint.password:
            user, password = map(parse.unquote, (endpoint.username, endpoint.password))
            credentials = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
            req.add_header("Proxy-Authorization", f"Basic {credentials}")
        req.set_proxy(endpoint.netloc.rsplit("@", 1)[-1], endpoint.scheme)
        if scheme != endpoint.scheme and scheme != "https":
            return self.parent.open(req, timeout=req.timeout)
        return None


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def api_settings(cfg):
    try:
        base, key, model = (cfg[name].strip() for name in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"))
        url = parse.urlsplit(base)
        timeout = float(cfg.get("LLM_TIMEOUT_SEC", "10"))
        temperature = float(cfg.get("LLM_TEMPERATURE", "0.3"))
        tokens = int(cfg.get("LLM_MAX_TOKENS", "600"))
        effort = cfg.get("LLM_REASONING_EFFORT", "").strip().lower()
        if (url.scheme not in ("https", "http") or not url.hostname or url.username is not None
                or url.query or url.fragment or not key or key == "sk-your-api-key-here" or not model
                or not math.isfinite(timeout) or timeout <= 0 or not 0 <= temperature <= 2 or tokens <= 0
                or (effort and effort not in VALID_REASONING_EFFORTS)):
            raise ValueError
        _ = url.port
    except (KeyError, ValueError):
        raise ShadowPMError("请检查 .env 或环境中的 LLM 地址、密钥、模型与调用参数") from None
    if (url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1", "::1")
            and cfg.get("ALLOW_INSECURE_HTTP", "false").strip().lower() != "true"):
        raise ShadowPMError("远程 LLM 地址必须使用 HTTPS，明文 HTTP 需显式配置 ALLOW_INSECURE_HTTP=true")
    return base.rstrip("/") + "/chat/completions", key, model, timeout, temperature, tokens, effort


def call_llm(messages, cfg, opener=None) -> tuple[str, dict]:
    url, key, model, timeout, temperature, tokens, effort = api_settings(cfg)
    if opener is None:
        active, _ = proxy_config(cfg, url)
        validate_route_security(url, active, cfg)
        opener = request.build_opener(ConfiguredProxy(active), NoRedirect())
    messages = [{**message, "content": mask_bom_costs(mask_credentials(message["content"], cfg))}
                for message in messages]
    payload = {
        "model": model, "messages": messages, "temperature": temperature, "max_tokens": tokens,
        "response_format": {"type": "json_object"},
    }
    if effort:
        payload["reasoning_effort"] = effort
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = request.Request(url, body, {
        "Authorization": f"Bearer {key}", "Content-Type": "application/json", "Accept-Encoding": "gzip",
    })
    start = perf_counter()
    for attempt in (1, 2):
        try:
            with opener.open(req, timeout=timeout) as response:
                data = response.read()
                if response.headers.get("Content-Encoding", "").lower() == "gzip":
                    data = gzip.decompress(data)
            result = json.loads(data)["choices"][0]["message"]["content"]
            if not isinstance(result, str):
                raise TypeError
            return result, {"attempts": attempt, "llm_ms": (perf_counter() - start) * 1000}
        except error.HTTPError as exc:
            exc.close()
            reason, retry = f"HTTP {exc.code}", exc.code in (429, 502, 503, 504)
        except (gzip.BadGzipFile, EOFError, zlib.error, ValueError, TypeError, IndexError, KeyError):
            reason, retry = "API 响应格式无效", False
        except (error.URLError, OSError, http.client.HTTPException) as exc:
            cause = getattr(exc, "reason", exc)
            tls = isinstance(cause, ssl.SSLError)
            reason = "TLS 校验失败" if tls else "连接超时" if isinstance(cause, TimeoutError) else "网络连接失败"
            retry = not tls
        if not retry or attempt == 2:
            raise ShadowPMError(f"LLM 调用失败（{reason}）", 3)
    raise AssertionError("unreachable")


def strip_outer_fence(text):
    fence = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, flags=re.S | re.I)
    return fence[1] if fence else text


def strip_thinking(text):
    parts, cursor, scan = [], 0, 0
    tokens = re.compile(JSON_STRING + r"|<think\b[^>]*>", re.I)
    while opening := tokens.search(text, scan):
        scan = opening.end()
        if not opening[0].startswith("<"):
            continue
        parts.append(text[cursor:opening.start()])
        depth = 1
        for tag in THINK_TAG.finditer(text, opening.end()):
            depth += 1 if tag["open"] else -1
            if not depth:
                cursor = scan = tag.end()
                break
        else:
            raise ShadowPMError("模型推理块未闭合，已中止写入", 4)
    return "".join(parts) + text[cursor:]


def reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ShadowPMError("模型 JSON 包含重复字段，已中止写入", 4)
        obj[key] = value
    return obj


def reply_object(text):
    try:
        obj = json.loads(text, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) and "reply_draft" in obj else None


def extract_reply(raw_text):
    text = strip_outer_fence(raw_text.strip())
    obj = reply_object(text)
    if obj is not None:
        return obj

    text = strip_outer_fence(strip_thinking(raw_text).strip())
    candidates = []
    depth = 0
    for token in re.finditer(JSON_STRING + r"|[{}\[\]]", text):
        if token[0] in ("{", "["):
            if not depth:
                start = token.start()
            depth += 1
        elif token[0] in ("}", "]") and depth:
            depth -= 1
            if not depth and text[start] == "{":
                obj = reply_object(text[start:token.end()])
                if obj is not None:
                    candidates.append(obj)
    if not candidates:
        raise ShadowPMError("模型未返回包含回复草稿的合法 JSON", 4)
    if len(candidates) != 1:
        raise ShadowPMError("模型返回多个回复草稿，已中止写入", 4)
    return candidates[0]


def parse_json(raw_text: str) -> dict[str, str]:
    obj = extract_reply(raw_text)
    draft, facts, alert = (obj.get(field) for field in ("reply_draft", "tldr_facts", "trap_alert"))
    if not (isinstance(draft, str) and draft.strip() and isinstance(facts, str) and isinstance(alert, str)):
        raise ShadowPMError("模型 JSON 缺少有效的草稿、事实或风险提示", 4)
    role, risk = obj.get("sender_role"), obj.get("risk_level")
    parsed = {
        "sender_role": role if role in VALID_ROLES else "未知",
        "risk_level": risk if risk in VALID_RISKS else "RED",
        "tldr_facts": facts.strip(), "trap_alert": alert.strip() or "无明显坑点", "reply_draft": draft.strip(),
    }
    if risk not in VALID_RISKS:
        warn(parsed, "模型风险等级缺失或无效，已升为红灯")
    if parsed["sender_role"] == "未知":
        warn(parsed, "请核对发信人身份")
    return parsed


def warn(parsed, message):
    alert = parsed["trap_alert"]
    if message not in alert:
        parsed["trap_alert"] = message if alert == "无明显坑点" else f"{alert}；{message}"


def max_risk(*levels):
    return max((level for level in levels if level is not None), key=VALID_RISKS.index)


def enforce_guardrails(parsed: dict[str, str], raw_input: str, auto_strip_ai: bool = True,
                       *, model_draft: str = "", redactor=None, min_risk=None) -> tuple[dict[str, str], dict]:
    parsed = parsed.copy()
    risk, role = max_risk(parsed["risk_level"], min_risk), parsed["sender_role"]
    lock = RED_LOCK_PREFIX.rstrip("\n")
    draft = parsed["reply_draft"].replace(lock, "").strip()
    draft, separator, reference = draft.partition(REFERENCE)
    original = draft
    if SEVERE.search(raw_input):
        risk = "RED"
        warn(parsed, "原文命中红灯规则")
    jargon = [term for term in INTERNAL_JARGON_TERMS
              if role in ("客户", "未知") and (term in draft or term in model_draft)]
    attribution = role in ("客户", "未知") and any(
        INTERNAL_ATTRIBUTION.search(text) for text in (draft, model_draft)
    )
    if attribution:
        risk = "YELLOW" if risk == "GREEN" else risk
        warn(parsed, "对外草稿含内部故障归因，请先核实")
    if jargon:
        if risk != "RED":
            risk = "RED" if {"虚焊", "过拟合"}.intersection(jargon) else "YELLOW"
        warn(parsed, "对外草稿含内部用语，请先改写：" + "、".join(jargon))
    if auto_strip_ai:
        fluff = "|".join(map(re.escape, AI_BLACKLIST))
        opening = rf"^(?:(?:{fluff})[。！!，,\s]+|{re.escape(AI_BLACKLIST[0])})+"
        closing = rf"(?:[。！!，,\s]+(?:{fluff})[。！!\s]*)+$"
        draft = re.sub(opening + "|" + closing, "", draft).strip()
    residual = residual_tags(
        draft,
        redactor.values if redactor else (),
        redactor.dynamic_names if redactor else (),
    )
    if residual:
        irreversible = redactor.irreversible if redactor else irreversible_tag
        if any(irreversible(tag) for tag in residual):
            risk = "RED"
        elif risk == "GREEN":
            risk = "YELLOW"
        warn(parsed, "草稿仍含脱敏占位符：" + "、".join(residual))
    hits = [phrase for phrase in AI_BLACKLIST if phrase in draft]
    if hits:
        warn(parsed, "草稿仍含禁用话术：" + "、".join(hits))
    intercepted = risk == "RED" and bool(COMMITMENT.search(original))
    if intercepted:
        warn(parsed, "已拦截草稿中的交期或兜底承诺")
    if risk == "RED" or jargon or attribution:
        draft = STALL.get(role, STALL["客户"])
        if original != draft or not separator:
            reference = original + "\n" + reference if reference else original
            separator = REFERENCE
    if not draft.strip():
        raise ShadowPMError("风控处理后回复草稿为空", 4)
    parsed["risk_level"] = risk
    parsed["reply_draft"] = (RED_LOCK_PREFIX if risk == "RED" else "") + draft + separator + reference
    return parsed, {"ai_hits": hits, "jargon_hits": jargon, "commitment_intercepted": intercepted}


def project_redactor(repo_root, cfg):
    enabled = cfg.get("ENABLE_REDACTION", "true").strip().lower()
    if enabled not in ("true", "false"):
        raise ShadowPMError("ENABLE_REDACTION 必须为 true 或 false")
    path = cfg.get("REDACTION_MAP_PATH", "kb/private/redaction_map.json")
    return Redactor(repo_root / path) if enabled == "true" else None


def kb_char_limit(cfg):
    try:
        limit = int(cfg.get("KB_MAX_CHARS", "8000"))
        if limit >= 0:
            return limit
    except (TypeError, ValueError):
        pass
    raise ShadowPMError("KB_MAX_CHARS 必须为非负整数")


def load_knowledge(repo_root, cfg, redactor, *, inventory=None):
    limit = kb_char_limit(cfg)
    private = repo_root / "kb/private"
    excluded = str((repo_root / cfg.get("REDACTION_MAP_PATH", "kb/private/redaction_map.json")).resolve()).casefold()
    options = dict(repo_root=repo_root, exclude=excluded)
    curated, names = load_kb(private, limit, inventory=inventory, redactor=redactor,
                             sanitize=lambda text: escape_kb_boundary(mask_wire_text(text, cfg)), **options)
    synced_inventory = KnowledgeInventory() if inventory is not None else None
    synced_redactor = None

    def sanitize_synced(text):
        nonlocal synced_redactor
        if synced_redactor is None:
            synced_redactor = reference_redactor(repo_root, cfg, redactor)
        return escape_boundary(sanitize_reference_text(text, cfg, synced_redactor))

    synced, _ = load_kb(repo_root / SYNCED_KB, limit - len(curated), inventory=synced_inventory,
                         sanitize=sanitize_synced, **options)
    if inventory is not None:
        inventory.files.extend(("synced/" + name, count) for name, count in synced_inventory.files)
        inventory.truncated |= synced_inventory.truncated
    return curated, synced, names


def prepare(repo_root, cfg, *, include_synced=False, inventory=None):
    prompt = mask_wire_text(load_system_prompt(repo_root), cfg)
    redactor = project_redactor(repo_root, cfg)
    prompt = redactor.redact(prompt) if redactor else prompt
    curated, synced, files = load_knowledge(repo_root, cfg, redactor, inventory=inventory)
    return prompt, curated, redactor, synced if include_synced else files


def reference_redactor(repo_root, cfg, redactor=None):
    if redactor is not None:
        return redactor
    path = cfg.get("REDACTION_MAP_PATH", "kb/private/redaction_map.json")
    return Redactor(Path(os.path.normpath(repo_root / path)), repo_root=repo_root)


def sanitize_reference_text(text, cfg, redactor):
    text = mask_wire_text(text, cfg)
    return mask_wire_text(redactor.redact(text, outbound=False), cfg)


def append_reference_docs(synced, extra, curated, cfg, repo_root, redactor):
    budget = max(0, kb_char_limit(cfg) - len(escape_kb_boundary(curated)))
    synced = escape_boundary(synced)[:budget]
    if not extra.strip():
        return synced
    remaining = budget - len(synced)
    separator = "\n\n" if synced else ""
    if remaining <= len(separator):
        return synced
    redact = reference_redactor(repo_root, cfg, redactor)
    clean = escape_boundary(sanitize_reference_text(extra, cfg, redact))
    remaining -= len(separator)
    if len(clean) > remaining:
        # Keep complete lines, including any table cells and redaction placeholders.
        boundary = clean.rfind("\n", 0, max(0, remaining - len(KB_TRUNCATED)) + 1)
        clean = (clean[:boundary].rstrip() if boundary > 0 else "") + KB_TRUNCATED
    return synced + separator + clean[:remaining]


def process(raw_input, cfg, repo_root=ROOT, opener=None, *, session_context="", min_risk=None,
            extra_reference_docs=""):
    start = perf_counter()
    if not raw_input.strip():
        raise ShadowPMError("输入为空，请先复制消息", 2)
    prompt, kb, redactor, synced = prepare(repo_root, cfg, include_synced=True)

    def wire(text):
        text = mask_wire_text(text, cfg)
        return redactor.redact(text) if redactor else text

    user_input, session = wire(raw_input), wire(session_context)
    synced = append_reference_docs(synced, extra_reference_docs, kb, cfg, repo_root, redactor)
    messages = build_messages(prompt, kb, user_input, session_context=session, synced_docs=synced)
    prepared = perf_counter()
    raw, http_metrics = call_llm(messages, cfg, opener=opener)
    received = perf_counter()
    parsed = parse_json(raw)
    model_draft = parsed["reply_draft"].partition(REFERENCE)[0]
    auto_strip = cfg.get("AUTO_STRIP_AI_FLAVOR", "true").strip().lower() == "true"
    if redactor:
        for field in ("tldr_facts", "trap_alert", "reply_draft"):
            masked = redactor.redact(parsed[field], outbound=False)
            parsed[field], _ = redactor.restore(masked)
    if any(re.search(r"[\x00\ud800-\udfff]", value) for value in parsed.values()):
        raise ShadowPMError("模型输出含无效文本字符", 4)
    parsed, guard = enforce_guardrails(parsed, raw_input, auto_strip,
                                       model_draft=model_draft, redactor=redactor, min_risk=min_risk)
    finished = perf_counter()
    return parsed, {**http_metrics, **guard, "prepare_ms": (prepared - start) * 1000,
                    "request_ms": (received - prepared) * 1000, "guardrails_ms": (finished - received) * 1000}


CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
CLIPBOARD_OPEN_TIMEOUT = 1.0
CLIPBOARD_OPEN_BACKOFF = 0.02
WINDOWS_SOUNDS = {"GREEN": "SystemAsterisk", "YELLOW": "SystemExclamation",
                  "RED": "SystemHand", "ERROR": "SystemHand"}
WINDOWS_TOAST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$texts = $template.GetElementsByTagName('text')
$null = $texts.Item(0).AppendChild($template.CreateTextNode($env:SHADOWPM_TOAST_TITLE))
$null = $texts.Item(1).AppendChild($template.CreateTextNode($env:SHADOWPM_TOAST_BODY + "`n" + $env:SHADOWPM_TOAST_SUBTITLE))
$toast = [Windows.UI.Notifications.ToastNotification]::new($template)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Shadow PM').Show($toast)
"""


def _windows_clipboard_libs():
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL
    return user32, kernel32, ctypes


@contextmanager
def _windows_clipboard(user32):
    # 剪贴板是全局单例，其它进程短暂占用时 OpenClipboard 会失败，做一次短重试。
    deadline = perf_counter() + CLIPBOARD_OPEN_TIMEOUT
    while not user32.OpenClipboard(None):
        if perf_counter() >= deadline:
            raise OSError("无法打开 Windows 剪贴板")
        sleep(CLIPBOARD_OPEN_BACKOFF)
    try:
        yield
    finally:
        user32.CloseClipboard()


def _windows_read_clipboard():
    user32, kernel32, ctypes = _windows_clipboard_libs()
    with _windows_clipboard(user32):
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            raise OSError("Windows 剪贴板中没有文本内容")
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            raise OSError("无法读取 Windows 剪贴板")
        try:
            return ctypes.wstring_at(pointer)
        finally:
            kernel32.GlobalUnlock(handle)


def _windows_write_clipboard(text):
    user32, kernel32, ctypes = _windows_clipboard_libs()
    data = text.encode("utf-16-le") + b"\x00\x00"
    handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not handle:
        raise OSError("无法分配 Windows 剪贴板内存")
    pointer = kernel32.GlobalLock(handle)
    if not pointer:
        kernel32.GlobalFree(handle)
        raise OSError("无法写入 Windows 剪贴板")
    try:
        ctypes.memmove(pointer, data, len(data))
    finally:
        kernel32.GlobalUnlock(handle)
    with _windows_clipboard(user32):
        if not user32.EmptyClipboard():
            kernel32.GlobalFree(handle)
            raise OSError("无法清空 Windows 剪贴板")
        if not user32.SetClipboardData(CF_UNICODETEXT, handle):
            kernel32.GlobalFree(handle)
            raise OSError("无法写入 Windows 剪贴板")
        # 成功后句柄归系统所有，不能再 GlobalFree。


def read_clipboard():
    if sys.platform == "win32":
        return _windows_read_clipboard()
    return subprocess.check_output(["pbpaste"], encoding="utf-8", env={**os.environ, "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8"})


def write_clipboard(text):
    if sys.platform == "win32":
        _windows_write_clipboard(text)
        return
    subprocess.run(["pbcopy"], input=text.encode("utf-8"), check=True,
                   env={**os.environ, "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8"})


def _notify_windows(level, body, subtitle=""):
    import winsound

    title, badge, _ = NOTIFY_STYLES[level]
    full_subtitle = f"{badge}｜{subtitle}" if subtitle else badge
    try:
        winsound.PlaySound(WINDOWS_SOUNDS[level], winsound.SND_ALIAS | winsound.SND_ASYNC)
    except RuntimeError:
        pass
    env = {**os.environ, "SHADOWPM_TOAST_TITLE": title, "SHADOWPM_TOAST_BODY": body,
           "SHADOWPM_TOAST_SUBTITLE": full_subtitle}
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
             "-Command", WINDOWS_TOAST_SCRIPT],
            env=env, check=True, capture_output=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        # 提示音已经响过；WinRT toast 在部分企业策略或 Server 版上不可用，视为尽力而为。
        pass


def notify_macos(level, body, subtitle=""):
    """桌面通知入口：macOS 走 osascript，Windows 走系统提示音 + WinRT toast。"""
    if sys.platform == "win32":
        _notify_windows(level, body, subtitle)
        return
    if sys.platform != "darwin":
        return
    title, badge, sound = NOTIFY_STYLES[level]
    full_subtitle = f"{badge}｜{subtitle}" if subtitle else badge
    script = """on run argv
        if item 4 of argv is "" then
            display notification (item 1 of argv) with title (item 2 of argv) subtitle (item 3 of argv)
        else
            display notification (item 1 of argv) with title (item 2 of argv) subtitle (item 3 of argv) sound name (item 4 of argv)
        end if
    end run"""
    try:
        subprocess.run(["osascript", "-e", script, "--", body, title, full_subtitle, sound],
                       check=True, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        raise ShadowPMError("Shadow PM 桌面通知发送失败", 5) from None


def configure_stdio():
    """Windows 控制台默认代码页无法打印中文与 emoji，统一改 UTF-8 输出。"""
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def check(repo_root, cfg):
    if sys.version_info < (3, 9):
        raise ShadowPMError("需要 Python 3.9 或以上")
    print(".env " + ("已找到" if (repo_root / ".env").is_file() else "缺失，检查环境变量"))
    status = 0
    try:
        url, *_ = api_settings(cfg)
        active, _ = proxy_config(cfg, url)
        validate_route_security(url, active, cfg)
        print("代理：" + ("、".join(sorted(active)) if active else "无 HTTP(S) 代理"))
    except ShadowPMError as exc:
        print(str(exc), file=sys.stderr)
        status = exc.code
    try:
        prepare(repo_root, cfg)
    except ShadowPMError as exc:
        print(str(exc), file=sys.stderr)
        status = status or exc.code
    if sys.platform == "darwin":
        missing = [tool for tool in ("pbpaste", "pbcopy", "osascript") if not shutil.which(tool)]
        if missing:
            print("缺少 macOS 工具：" + "、".join(missing), file=sys.stderr)
            return 5
    elif sys.platform == "win32":
        try:
            import winsound  # noqa: F401
        except ImportError:
            print("缺少 Windows 系统提示音支持（winsound）", file=sys.stderr)
            return 5
        if not shutil.which("powershell.exe"):
            print("提示：未找到 powershell.exe，RED 告警将只播放系统提示音", file=sys.stderr)
    if not status:
        print("LLM 配置、提示词、知识库与脱敏检查通过")
    return status


def main(argv=None, repo_root=ROOT):
    configure_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stdin", "dry-run", "check", "benchmark-metrics"):
        parser.add_argument("--" + option, action="store_true")
    args = parser.parse_args(argv)
    start = perf_counter()
    try:
        if args.check:
            return check(repo_root, load_env(repo_root))
        raw = sys.stdin.read() if args.stdin else read_clipboard()
        if not raw.strip():
            raise ShadowPMError("输入为空，请先复制消息", 2)
        parsed, metrics = process(raw, load_env(repo_root), repo_root)
        if args.dry_run:
            print(json.dumps(parsed, ensure_ascii=False))
        else:
            draft = parsed["reply_draft"].partition(REFERENCE)[0]
            level = parsed["risk_level"]
            body = draft[:40] if level == "GREEN" else parsed["trap_alert"]
            notify_macos(level=level, body=body, subtitle=parsed["tldr_facts"])
            write_clipboard(draft)
        if args.benchmark_metrics:
            safe_metrics = {key: value for key, value in metrics.items() if key.endswith("_ms") or key == "attempts"}
            print(json.dumps({**safe_metrics, "total_ms": (perf_counter() - start) * 1000}), file=sys.stderr)
        return 0
    except (OSError, UnicodeError, subprocess.SubprocessError):
        failure = ShadowPMError("无法读取本地配置或访问系统剪贴板", 5)
    except ShadowPMError as exc:
        failure = exc
    print(str(failure), file=sys.stderr)
    if not (args.dry_run or args.check):
        try:
            notify_macos(level="ERROR", body=str(failure))
        except ShadowPMError:
            pass
    return failure.code


if __name__ == "__main__":
    sys.exit(main())
