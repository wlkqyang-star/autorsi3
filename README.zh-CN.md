<p align="center">
  <img src="assets/autorsi-wordmark.svg" alt="AutoRSI——携带证明的进化搜索" width="640">
</p>

<h1 align="center">🧬 AutoRSI——携带证明的进化搜索</h1>

<p align="center"><strong>面向有界软件改进的携带证明进化搜索。</strong></p>

<p align="center">
  <a href="pyproject.toml"><img src="assets/badges/python.svg" alt="Python 3.11+"></a>
  <a href="RELEASE_NOTES.md"><img src="assets/badges/release.svg" alt="版本 v0.1.0"></a>
  <a href="LICENSE"><img src="assets/badges/license.svg" alt="Apache-2.0 许可证"></a>
  <a href="docs/publishing.md"><img src="assets/badges/gates.svg" alt="发布门禁 G01 至 G16"></a>
</p>

<p align="center">
  <a href="#-快速开始">快速开始</a> ·
  <a href="#-工作闭环">架构</a> ·
  <a href="VISION.md">愿景</a> ·
  <a href="docs/cli.md">CLI</a> ·
  <a href="docs/threat-model.md">威胁模型</a> ·
  <a href="README.md">English</a>
</p>

![AutoRSI——携带证明的进化搜索](assets/hero.png)

> **搜索、执行、验证、记忆、再循环——但只有证据能够证明的结果才会被复用。**

AutoRSI 是一个在本地运行、可恢复、有明确边界的软件改进 harness。模型或确定
性后端负责提出代码；任务 contract、评估、证明判定、策略授权和发布结论均位
于候选写入面之外。AutoRSI 执行独立门禁、冻结结果 artifact、进行一次干净的
无模型回放，并且只允许已验证证据影响后续搜索。

AutoRSI v0.1 **不是模型权重训练**，不是通用递归自我改进，也不是榜单结果。
它只在明确预算和 fail-closed 验证规则下改进一个已声明任务中的文件。

<table>
  <tr>
    <td align="center" width="25%"><img src="assets/icons/evidence.svg" alt="证据绑定" width="52"><br><strong>证据绑定</strong></td>
    <td align="center" width="25%"><img src="assets/icons/replay.svg" alt="干净回放" width="52"><br><strong>干净回放</strong></td>
    <td align="center" width="25%"><img src="assets/icons/evolution.svg" alt="有界进化" width="52"><br><strong>有界进化</strong></td>
    <td align="center" width="25%"><img src="assets/icons/recovery.svg" alt="断点恢复" width="52"><br><strong>断点恢复</strong></td>
  </tr>
  <tr>
    <td align="center">receipt 把结论绑定到冻结 artifact。</td>
    <td align="center">无模型门禁从冻结证据重新执行。</td>
    <td align="center">四种 operator 在明确预算内搜索。</td>
    <td align="center">租约、checkpoint 与 heartbeat 支持中断恢复。</td>
  </tr>
</table>

## ✨ 为什么需要 AutoRSI？

许多代码改进循环在“命令成功退出”时就结束；AutoRSI 把这一步视为验证的开
始，而不是结论。

| 关注点 | 基础编辑—测试循环 | AutoRSI v0.1 |
| --- | --- | --- |
| 候选历史 | 可变工作目录 | 带显式谱系的冻结 artifact |
| 评估 | 后端或包装脚本自报成功 | 控制器拥有的门禁独立重算结果 |
| 结果复用 | 看起来不错即可 | 只有 proof 绑定且回放通过的改进进入已验证记忆 |
| 搜索方式 | 单条线性尝试链 | Draft、Debug、Improve 和真正的双父 Crossover |
| 选择机制 | 单一标量分数 | 基于质量、进展、新颖性与成本的带种子 Pareto 档案 |
| 故障恢复 | 从头重启 | 原子 checkpoint、租约、heartbeat 与 resume |
| 证据不足 | 容易被误当成成功或失败 | 结构化 `INCONCLUSIVE`，绝不会成为合格成功 |

### 随项目提供

- Python 3.11+ 包与 `autorsi` CLI；
- 确定性命令后端，以及可选的本地 Codex CLI 后端；
- Draft、Debug、Improve 和基于冻结父候选的双父 Crossover；
- 严格的 `autorsi-proof-profile/1` 绑定与内置 Open Verify 适配器；
- 面向冻结 artifact 的干净无模型回放；
- 原子 checkpoint、单写者租约、heartbeat 监控与恢复；
- 有预算的 `StrategyPack` 评估、提升与精确回滚；
- 三个可执行案例，以及确定性的发布与隐私扫描工具。

## 🚀 快速开始

从源码仓库安装并运行真实案例套件：

```bash
python -m pip install .
autorsi --help

OUT="$(mktemp -d)/autorsi-examples"
python scripts/run_examples.py --all --output "$OUT"
python -m json.tool "$OUT/summary.json"
```

案例套件写出 `autorsi-example-suite/1`。同一命令再次运行时会校验完成摘要，并
保持已有输出逐字节不变。

| 案例 | 实际谱系 | 验证内容 |
| --- | --- | --- |
| `counter` | Draft → Debug → Improve | 复现错误、修复回归，再增加有界创新 |
| `parser-crossover` | Draft → Debug → Crossover | 合并两个不同且已物化证据的父 artifact |
| `pareto-optimizer` | Draft → Improve → Debug | 同时保留便宜的部分解与较慢的精确解 |

三个最终候选都会基于冻结证据完成 proof 验证和 replay。结果 JSON 记录真实执
行语义，不包含编造的 benchmark 数字。`final_candidate` 是稳定显示标签
（`s1`、`s2`……）；使用 `final_candidate_state_index` 在对应 workspace 的
`state.json` 中解析本次运行的真实控制器 ID。

## 🧬 工作闭环

```mermaid
flowchart LR
    A["任务与不可变门禁"] --> B["选择操作符和父候选"]
    B --> C["后端修改候选副本"]
    C --> D["回收进程并运行私有评估快照"]
    D --> E["冻结 artifact 并生成证明"]
    E --> F["一次干净的无模型回放"]
    F --> G["Pareto 档案与已验证记忆"]
    G --> B
```

Draft 没有父候选；Debug 和 Improve 各有一个；Crossover 必须绑定两个不同父
ID 和两个不同 artifact digest，并为两者物化只读 manifest 与有界 diff。后端
退出码只表示编辑过程结束，不能提供 reward 或 PASS 判定。

<p align="center">
  <img src="assets/proof-carrying-evolution.png" alt="候选路径依次通过证明门禁" width="860">
</p>

详细可信边界与数据流参见[架构](docs/architecture.md)、
[证明配置](docs/proof-profile.md)和[威胁模型](docs/threat-model.md)。

## 🛠️ 在项目中使用 AutoRSI

门禁使用 JSON 对象；`argv` 始终是参数数组，绝不是 shell 命令。下面的示例
初始化一个有界 workspace；请替换为你自己的路径、任务和门禁：

```bash
PYTHON_BIN="$(command -v python)"
WORKSPACE="$(mktemp -d)/task"

autorsi init "$WORKSPACE" \
  --source examples/counter/project \
  --mission "Repair subtraction and add batch increment" \
  --replica-gate "{\"name\":\"subtraction\",\"argv\":[\"$PYTHON_BIN\",\"-m\",\"tests.replica_gate\"],\"timeout\":20}" \
  --innovation-gate "{\"name\":\"batch\",\"argv\":[\"$PYTHON_BIN\",\"-m\",\"innovation_tests.batch_gate\"],\"timeout\":20}"

BACKEND="$(pwd)/examples/counter/backend.py"
autorsi run "$WORKSPACE" \
  --backend-command-json "[\"$PYTHON_BIN\",\"$BACKEND\"]" \
  --max-steps 3
autorsi status "$WORKSPACE"
```

对运行返回的携带证明候选执行：

```text
autorsi verify WORKSPACE --candidate ID
autorsi replay WORKSPACE --candidate ID
autorsi export WORKSPACE --format openai-sft --output trajectories.jsonl
```

省略 `--candidate` 时，`autorsi verify WORKSPACE` 会解析最新候选。Replay 使用
冻结 artifact、evaluator、manifest 与 oracle，不会要求后端重新生成代码。

## 🔐 证据先于复用

Open Verify 提供可移植证据 envelope 和 seal，但不是 reward oracle。AutoRSI
独立重算门禁与奖励，并将 artifact、父候选、操作符、任务 contract、
evaluator、metric、seed、预算、评估 epoch 和 replay manifest 绑定到控制器
拥有的 verification receipt。

只有 PASS、receipt 绑定且干净回放成功的改进，才能成为可复用长期记忆。可评
分失败仍保留审计轨迹，也可为有界 Debug 提供信息；证据缺失或不一致时结论是
`INCONCLUSIVE`，绝不会成为合格成功。

## 💓 监控与恢复

每个 workspace 保存 state、checkpoint、候选、按内容寻址的 artifact、日志、
receipt、experience、`heartbeat.json` 和可读的 `heartbeat.md`。Heartbeat 记录
真实 run ID、step、PID、argv、日志、近期速度、可测 ETA 与健康状态。Resume
会在继续前回收身份匹配的孤儿后端。

```bash
autorsi status WORKSPACE
autorsi doctor WORKSPACE
autorsi doctor WORKSPACE --recover
autorsi doctor WORKSPACE --reset-breaker --reason "fixed missing executable"
```

连续三次基础设施无效会触发断路器；普通测试失败不会。

## ⚠️ 安全边界与真实范围

v0.1 唯一可执行模式是 `trusted-local`。它会清除类似凭据的环境变量，并强制
wall-time 与输出上限，但 **trusted-local 不是安全边界**。内置本地执行器不会
强制 CPU、内存、PID、磁盘、文件系统或网络隔离。只运行可信代码，或将整个
AutoRSI 放进你自己控制的隔离环境。

内置 `--executor container` 有意不可用：它会在启动 Docker、Podman 或调用者
提供的 runtime 之前返回 `INCONCLUSIVE`。

三个必测案例只使用 CPU。**RTX 3090 不是必需条件**，因为 AutoRSI 不做模型
权重训练。24 GB RTX 3090 可以服务合适量化后的生成模型，但能否装下取决于
参数规模、上下文、并发与推理框架；该服务与 AutoRSI 的本地评估预算相互独立。

AutoRSI 借鉴执行反馈驱动的 agent 与 AI-for-AI 研究，但**不隶属于 Frontis**、
OpenMLE、Prime Intellect、OpenAI 或 Open Verify 维护团队，也**不声称复现其榜单成绩**。
它没有声称达到 Frontis-MA1、Prime Agent、ARC-AGI、MLE-Bench 或
任何闭源模型的 benchmark parity。

v0.1 不提供 RL、模型微调、多机调度、Web UI 或可执行容器隔离。项目原则和路
线图参见 [VISION.md](VISION.md)，精确发布边界参见
[RELEASE_NOTES.md](RELEASE_NOTES.md)。

## 📚 文档导航

| 文档 | 适合从这里了解…… |
| --- | --- |
| [愿景](VISION.md) | 原则、非目标与路线图 |
| [架构](docs/architecture.md) | 可信边界、组件与数据流 |
| [CLI 参考](docs/cli.md) | 精确命令面与退出结果解释 |
| [证明配置](docs/proof-profile.md) | 证据 schema 与验证顺序 |
| [威胁模型](docs/threat-model.md) | 可信与不可信表面 |
| [Publishing checklist](docs/publishing.md) | 仓库与包元数据发布步骤 |
| [贡献指南](CONTRIBUTING.md) | 开发流程与审查要求 |
| [安全策略](SECURITY.md) | 私密漏洞报告流程 |

## 📦 开发与发布检查

```bash
python -m unittest discover -s tests -v
python scripts/run_examples.py --all --output /tmp/autorsi-examples
python scripts/build_release.py --root . --output /tmp/AutoRSI-v0.1.0.zip
python scripts/scan_release.py --archive /tmp/AutoRSI-v0.1.0.zip
```

公开包采用 allowlist 构建，剥离图片元数据，扫描隐私，并要求两次构建逐字节一
致。Apache-2.0 与内置 Open Verify 的来源记录位于 [LICENSE](LICENSE)、
[NOTICE](NOTICE)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和
[`vendor/open-verify/PROVENANCE.md`](vendor/open-verify/PROVENANCE.md)。

## 🤝 贡献、引用与发布

提交改动前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，安全问题请按
[SECURITY.md](SECURITY.md) 中的私密流程报告。引用本版本时请使用
[CITATION.cff](CITATION.cff)。

源码包不会写入准备时尚不存在的仓库 URL。创建公开仓库或发布包元数据前，请
按 [Publishing checklist](docs/publishing.md) 仅添加真实 canonical URL，并启用
GitHub private vulnerability reporting。
