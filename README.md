# Shadow PM

> **整机（硬件 / 嵌入式 / 软件 / 算法）项目经理的个人自动化控制面（Autonomous PM Control Plane）**  
> 替人类 PM 接管 85% 的高频信息搬运、跨栈翻译与情绪消耗，将全天候吸水的“海绵”重塑为低功耗、高杠杆的“异步决策开关”。

---

## 核心设计原则

1. **零求人优先（Zero-Dependency Rollout）**：核心本地脚本基于 Python 3.9+ 标准库零第三方依赖实现，不依赖公司 IT 审批、不申请企业级敏感权限、不强制研发改变现有协作习惯。
2. **情绪防弹衣优先于重资产基建**：先落地微信/飞书高保真数字嘴替与语义防火墙（V1.0），再演进至定时多视角汇总与异步审批熔断（V1.5）、跨栈 Bug 定界与变更冲击波雷达（V2.0）。
3. **内外物理隔离**：内部原始群聊、技术吐槽与未收敛缺陷绝不直通对外输出，强制经过外交辞令编译与双向正则脱敏层。
4. **控制权归属人类**：AI 始终是藏在个人工作流中的影子参谋；微信侧严格采用「剪贴板复制 + 本地快捷键处理 + 人工 `Cmd+V`」零封号模式，严禁任何 Hook 或模拟键鼠外挂。

---

## 支持平台

| 平台 | 状态 | 系统原语适配 |
| :--- | :--- | :--- |
| **macOS 13+** | 完整支持 | `pbpaste`/`pbcopy`、`osascript` 通知、`launchd`、`flock`、`dir_fd` 受限读写 |
| **Windows 10/11** | 完整支持 | Win32 剪贴板、WinRT toast + 系统提示音、任务计划程序、`msvcrt` 锁、reparse point 拦截 |
| **Linux** | 可运行（未做桌面级适配） | 与 macOS 共用 POSIX 后端；无桌面通知与快捷键流程 |

核心逻辑只有一份：LLM 协议、语义防火墙、`GREEN/YELLOW/RED` 风控、脱敏、飞书 WS/REST、知识库编排在两个平台上行为一致，差异仅限上表的系统原语。适配细节与分支策略见 [docs/03-windows-port-plan.md](./docs/03-windows-port-plan.md)。

---

## 演进路线

| 阶段 | 版本 | 核心能力 | 周期 |
| :--- | :--- | :--- | :--- |
| **Phase 1 (MVP)** | `v1.0` | 剪贴板一键嘴替（`Cmd+C -> Hotkey -> Cmd+V`）、语义防火墙、胆小鬼保险丝（`GREEN/YELLOW/RED` 物理防误发锁）、SSOT 上下文挂载与双向正则脱敏 | 第 1–2 周 |
| **Phase 2** | `v1.5` | `digest_push.py` 老板/客户/内部三视角定时汇总（`08:52` / `17:45`）、飞书单人群 Webhook、10:00/17:00 异步折叠队列与 `21:00–08:30` 下班熔断（三条核弹白名单穿透） | 第 3–4 周 |
| **Phase 3** | `v2.0` | Bug 无日志退回门禁、软硬算预归因与 10 分钟三方直连议程卡、温和私聊 SLA 看门狗、`change_radar.py` ECN/PR/算法基线爆炸半径雷达（≤150 字确认卡） | 第 2 个月 |
| **Phase 4 (远期)** | `v3.0` | HIL 硬件测试台自愈排障闭环、项目动力学风险沙盘（本期不纳入开发范围） | 远期规划 |

---

## 核心文档导航

- [AGENTS.md](./AGENTS.md) — 全局架构契约、风控红线、人机边界与 Coding Agent 规范
- [workflows/macos/SETUP.md](./workflows/macos/SETUP.md) — macOS 全三阶段零求人上手手册（快捷键、`crontab` 定时摘要、飞书单人群 Webhook、自建应用双向机器人与变更雷达）
- [docs/01-prd.md](./docs/01-prd.md) — 产品需求文档（PRD v1.0）：痛点分析、目标场景、功能需求、5 字段 JSON 契约与验收标准
- [docs/02-dev-plan.md](./docs/02-dev-plan.md) — 2.0 人天（16 小时）极致极简研发规划与全三阶段发布门禁 DoD
- [docs/model-routing.md](./docs/model-routing.md) — T3 模型分工与全自动开发规约

---

## 安全与隐私提醒

本仓库为 **Public** 仓库，`.gitignore` 已强制隔离所有敏感路径。切勿将以下内容提交至 Git：

- `.env` 及任何 API Key / Webhook Secret
- `kb/private/` 下的真实项目 SOW、WBS、进度日志、BOM 成本与源码日志
- `prompts/style_samples.md` 宿主真实聊天语料
- 本地脱敏映射表（`*redaction_map*`）与运行日志（`logs/`、`state/`）
