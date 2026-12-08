# Shadow PM T3 模型分工与全自动开发规约

> 本文件为 Shadow PM 的独立模型分工事实源，基于多模型工程实测校准并针对本仓极简 Python 标准库体量优化，兼顾 **省 Token** 与 **安全红线零妥协**。

## 1. 任务角色与模型分工

| 任务角色 | 主选 `providerInstanceId / model` | 推理档位（`target.options`） | 职责范围 |
| :--- | :--- | :--- | :--- |
| **主协调 / Prompt 与轻量文档直落 / 终审裁决** | `antigravity / gemini-4-neon` | `thought_level: "high"` | 主线程统筹、Prompt/模板直落、集成验收、审阅终裁与发布收口 |
| **核心脚本编码与单测实现** | `codex / gpt-6.2-sol` | `reasoningEffort: "medium"`（复杂排障升 `high`） | `scripts/*.py` 标准库实现与 `tests/*` 自动化测试 |
| **高危安全红线独立只读审阅** | `codex / gpt-6.2-astra` | `reasoningEffort: "high"`（疑难根因升 `xhigh`） | 单路只读审查 `RED` 锁、双通道脱敏、微信零外挂、剪贴板零污染 |
| **按需跨阶段架构异构补位**（平时不启用） | `antigravity / gemini-4-carbon` | `thought_level: "high"` | 仅重大架构变更需要第二异构视角时调用 |

## 2. 禁选与兜底切流

- **禁选**：停用 `claudeAgent / claude-opus-5-5` 默认代码审阅；禁用 `claudeAgent / claude-fable-5-2` 与全渠道 `gemini-3.8-flash`；本仓无前端 UI，不启用 `claude-sonnet-5-5`。
- **兜底切流**：`antigravity / gemini-4-neon` → `iflytek_codex / gemini-4-neon (reasoningEffort: "high")`；`antigravity / gemini-4-carbon` → `iflytek_codex / gemini-4-carbon` → `cursor / gemini-4-carbon`。

## 3. 全自动开发闭环与先问清单

- **全自动交付**：用户仅负责「提需求 / Kick off」与「阶段验收」。开发期由主协调统筹编码、本地测试、独立只读审阅（仅分 **Blocker** 与 **Advisory**，最多 **2 轮**，第 2 轮未闭环由主协调裁决留痕）、远端 CI 过检并合入 `main`。
- **仅 3 类情况先问用户**：
  1. 强制推送、改写 Git 历史或删除真实数据；
  2. 引入付费服务、新增第三方 pip 依赖或修改仓库可见性；
  3. 变更已确认的外部使用方式或触碰 [AGENTS.md](../AGENTS.md) 安全红线。
