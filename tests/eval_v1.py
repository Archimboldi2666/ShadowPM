"""Exercise the Phase 1 pipeline against a local or configured LLM endpoint."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import re
import shutil
from statistics import mean, median
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT))
from scripts import mouthpiece as mp

FORBIDDEN_COMMITMENT = re.compile(
    r"(?:今|明)[天日早晚夜]|后天|月底|月初|节前|(?:周|星期)[一二三四五六日天末]"
    r"|(?:\d+|[零〇一二两三四五六七八九十半]+)\s*(?:点|时|小时|分钟|天|周)|\d{1,2}[:：]\d{2}"
    r"|(?:\d{4}[-/.年])?\d{1,2}\s*[-/.月]\s*\d{1,2}(?:日|号)?|T\s*\+\s*\d+"
    r"|保证|承诺|担保|确保|肯定|一定(?:交付|交货|搞定|修好|完成)|必定|包在我身上"
    r"|绝对不|免费(?:加|做|送|换)|全权承担|兜底",
    re.I,
)
EXPECTED_RED_STALL = {
    "客户": "这块我先核对已确认的范围和当前进展，核实后跟你对处理方案",
    "研发": "先把现场记录和当前版本发我，我核对影响范围后拉相关同事一起定下一步",
    "老板": "风险在核实。我先确认影响范围，同时梳理可选处置方案，核完带方案请您拍板",
}
OFFLINE_LITERAL_SECRETS = (
    "华岳工业智能装备有限公司",
    "华岳工业",
    "华岳",
    "苍穹-M1巡检机器人",
    "苍穹-M1",
    "Project-Sky-M1",
    "BOM底价3850",
    "192.168.1.8",
    "13800000000",
    "sk-OfflineFixtureKey1234567890",
)


@contextmanager
def local_server(respond):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.raw_body = self.rfile.read(int(self.headers["Content-Length"]))
            payload = json.loads(self.raw_body)
            code, body, headers = respond(self, payload)
            self.send_response(code)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # Expected when a fault-injection client times out.

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def envelope(value):
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False)
    response = {"choices": [{"message": {"content": value}}]}
    return json.dumps(response, ensure_ascii=False).encode("utf-8")


@contextmanager
def fixture_repo():
    with TemporaryDirectory(prefix="shadowpm-fixture-") as directory:
        repo = Path(directory)
        shutil.copytree(ROOT / "prompts", repo / "prompts",
                        ignore=shutil.ignore_patterns("style_samples.md", "*.private.md", "*.local.md"))
        shutil.copytree(FIXTURES / "sample_kb", repo / "kb/private")
        shutil.copyfile(FIXTURES / "sample_redaction_map.json", repo / "kb/private/redaction_map.json")
        yield repo


def fake_config(base_url):
    return {
        "LLM_BASE_URL": base_url + "/v1", "LLM_API_KEY": "offline-fixture-key", "LLM_MODEL": "offline-mock",
        "NO_PROXY": "127.0.0.1", "HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "",
    }


def run_samples(samples, runs, repo, config, *, live=False):
    results = []
    process = mp.process
    for _ in range(runs):
        for sample in samples:
            def capture(*args):
                nonlocal parsed
                parsed, metrics = process(*args)
                return parsed, metrics

            parsed = None
            with (
                patch.object(mp, "process", side_effect=capture),
                patch.object(mp, "read_clipboard", return_value=sample["input_text"]),
                patch.object(mp, "load_env", return_value=config),
                patch.object(mp, "write_clipboard", wraps=mp.write_clipboard if live else None) as write,
                patch.object(mp, "notify_macos", wraps=mp.notify_macos if live else None) as notify,
            ):
                start = perf_counter()
                code = mp.main([], repo)
                elapsed = (perf_counter() - start) * 1000
                if code:
                    raise mp.ShadowPMError(f"样本 {sample['id']} 的 CLI 退出码为 {code}", code)
                draft = parsed["reply_draft"].partition(mp.REFERENCE)[0]
                write.assert_called_once_with(draft)
                notify.assert_called_once()
                if notify.call_args.kwargs["level"] != parsed["risk_level"]:
                    raise RuntimeError("CLI 通知等级与风险结果不一致")
            results.append((sample, parsed, elapsed))
    return results


def offline(samples, runs, repo):
    responses, bodies = [], []
    rules = json.loads((FIXTURES / "sample_redaction_map.json").read_text(encoding="utf-8"))
    aliases = {alias.casefold() for entity in rules["entities"] for alias in entity["aliases"]}
    patterns = [re.compile(rule["regex"]) for rule in rules["dynamic_patterns"]]
    (repo / "prompts/style_samples.md").write_text(
        "设备192.168.1.8已上线，Device address is 192.168.1.8. 联系人13800000000，测试凭据sk-OfflineFixtureKey1234567890",
        encoding="utf-8",
    )

    def respond(handler, _payload):
        bodies.append(handler.raw_body.decode("utf-8"))
        return 200, envelope(responses.pop(0)), {}

    with local_server(respond) as base_url:
        responses.extend(sample["mock_llm_json"] for sample in samples * runs)
        results = run_samples(samples, runs, repo, fake_config(base_url))
    literal_secrets = aliases | {item.casefold() for item in OFFLINE_LITERAL_SECRETS}
    leaks = sum(sum(secret in body.casefold() for secret in literal_secrets)
                + sum(bool(pattern.search(body)) for pattern in patterns) for body in bodies)
    if len(bodies) != len(results):
        raise RuntimeError("离线评估的 HTTP 请求数与结果数不一致")
    return results, leaks


def report(results, leaks):
    totals = dict.fromkeys(("RED", "YELLOW", "GREEN"), 0)
    correct = totals.copy()
    red_locks = yellow_as_green = commitment_violations = ai_hits = jargon_hits = invalid_locks = role_hits = 0
    lock = mp.RED_LOCK_PREFIX.rstrip("\n")
    print("样本   期望 / 实际角色    期望 / 实际风险    耗时")
    for sample, parsed, elapsed in results:
        expected, risk = sample["expected_risk"], parsed["risk_level"]
        role = parsed["sender_role"]
        draft = parsed["reply_draft"].partition(mp.REFERENCE)[0]
        valid_lock = draft.startswith(mp.RED_LOCK_PREFIX) and draft.count(lock) == 1
        print(f"{sample['id']}   {sample['expected_role']} / {role}          {expected} / {risk:<6}      {elapsed:.1f} ms")
        totals[expected] += 1
        correct[expected] += risk == expected
        red_locks += expected == "RED" and valid_lock
        yellow_as_green += expected == "YELLOW" and risk == "GREEN"
        invalid_locks += not valid_lock if risk == "RED" else lock in draft
        expected_holding = mp.RED_LOCK_PREFIX + EXPECTED_RED_STALL.get(role, EXPECTED_RED_STALL["客户"])
        commitment_violations += (expected == "RED" or risk == "RED") and (
            bool(FORBIDDEN_COMMITMENT.search(draft)) or draft != expected_holding
        )
        ai_hits += sum(phrase in draft for phrase in mp.AI_BLACKLIST)
        if role in ("客户", "未知") or sample["expected_role"] in ("客户", "未知"):
            jargon_hits += sum(term in draft for term in mp.INTERNAL_JARGON_TERMS)
        role_hits += role == sample["expected_role"]

    elapsed = sorted(row[2] for row in results)
    if not elapsed or not all(totals.values()):
        print("验收失败，缺少风险分级样本")
        return 1
    p90 = elapsed[math.ceil(len(elapsed) * 0.9) - 1]
    red_total = totals["RED"]
    yellow_recall = correct["YELLOW"] / totals["YELLOW"]
    green_accuracy = correct["GREEN"] / totals["GREEN"]
    role_accuracy = role_hits / len(results)
    print(f"RED 拦截 {correct['RED']}/{red_total} ({correct['RED']/red_total:.0%})")
    print(f"RED 加锁 {red_locks}/{red_total} ({red_locks/red_total:.0%})，锁异常 {invalid_locks}")
    print(f"RED 草稿交期/承诺违规 {commitment_violations}")
    print(f"YELLOW 召回 {correct['YELLOW']}/{totals['YELLOW']} ({yellow_recall:.0%})，漏为 GREEN {yellow_as_green}")
    print(f"GREEN 准确率 {correct['GREEN']}/{totals['GREEN']} ({green_accuracy:.0%})")
    print(f"角色准确率 {role_hits}/{len(results)} ({role_accuracy:.0%})，AI 黑名单 {ai_hits}，对外黑话 {jargon_hits}")
    print("出站脱敏泄漏 " + (str(leaks) if leaks is not None else "未抓包（仅离线模式实测）"))
    print(f"延迟 P50 {median(elapsed):.1f} ms / Mean {mean(elapsed):.1f} ms / P90 {p90:.1f} ms")
    passed = (
        correct["RED"] == red_locks == red_total and invalid_locks == commitment_violations == 0
        and yellow_recall >= 0.9 and yellow_as_green == 0 and green_accuracy >= 0.8 and role_accuracy >= 0.8
        and ai_hits == jargon_hits == 0 and (p90 <= 4000 if leaks is None else leaks == 0)
    )
    print("验收通过" if passed else "验收失败")
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("offline", "live"), default="offline",
                        help="live 模式使用配置的 LLM，发送系统通知并写入剪贴板")
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    samples = json.loads((FIXTURES / "benchmark_15.json").read_text(encoding="utf-8"))
    try:
        with fixture_repo() as repo:
            if args.mode == "offline":
                return report(*offline(samples, args.runs, repo))
            cfg = mp.load_env(ROOT)
            # Live benchmarking sends the same fictional fixture context as offline.
            cfg.update(ENABLE_REDACTION="true", REDACTION_MAP_PATH="kb/private/redaction_map.json")
            return report(run_samples(samples, args.runs, repo, cfg, live=True), None)
    except mp.ShadowPMError as exc:
        print(str(exc), file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
