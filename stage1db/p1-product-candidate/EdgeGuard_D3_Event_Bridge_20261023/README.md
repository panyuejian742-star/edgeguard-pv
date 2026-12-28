# EdgeGuard — D2 新迁移 → D3 候选解释（2026-10-23）

此页保留该组件形成时的说明。当前完整项目的安装、六页界面和验收入口见 [项目交付](../../../README.md)。

**性质：** 独立候选集成，不是生产部署证明。基于你已交付并经核对的 `EdgeGuard_Unified_V01_Source.zip`、D3 历史适配器和已恢复的 D2 控制台。旧冻结源码、账本、Gateway、Docker 项目都不修改。

## 工程目标

* 从实际 `EdgeGuard_D2_Resident_Normal_*/d2_live_ledger.sqlite3` 读取 **初始化以后新产生的** `transition`，不读取/重放旧的冻结历史事件。
* 核实 `observation` 证据 ID 在同设备、非 late、时间有效，FC03+JOURNAL 跨层证据齐全才允许模型解读停更关联。
* `GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS` 为唯一模型触发状态。单次 FC03 读取失败和恢复只保存规则结果，不反复请求 LLM。
* 模型端点仅允许 `http://127.0.0.1:<port>/api/chat`，不使用代理、工具或自动重试，最多 3 次已授权请求/独立存储生命周期。默认不调用模型，须明确在 watch 命令中授权。保留原适配器的 JSON 约束和中文模板规则。
* 一切模型结果 `PENDING_REVIEW`。模型自由文本保持未核实状态，不在界面上直接展示；规则可信度不升级为物理根因。
* 新记录仅写独立 `d3_event_bridge.sqlite3`，D2 源账本仅以 SQLite `mode=ro` 查询。HTML+JS 只请求 GET。

## 在你的 WSL 安装

将 `EdgeGuard_D3_Event_Bridge_20261023.zip` 放到 WSL 当前用户的 `Downloads` 目录。以下命令用于历史独立组件包的结构核对和解包。

```bash
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile
name='EdgeGuard_D3_Event_Bridge_20261023'
src=Path.home()/'Downloads'/(name+'.zip')
dst=Path.home()/'projects/edgeguard/stage1db/p1-product-candidate'
if not src.is_file(): print('ZIP_NOT_FOUND:',src)
elif (dst/name).exists(): print('ALREADY_EXISTS_NO_OVERWRITE')
else:
    with ZipFile(src) as z:
        ns=z.namelist()
        if z.testzip() is not None or not ns or any(not n.startswith(name+'/') or '..' in Path(n).parts for n in ns):
            print('BLOCKED_ARCHIVE_INVALID')
        else: z.extractall(dst);print('D3_BRIDGE_PACKAGE_INSTALLED=PASS')
PY
```

## 首次只读检查、独立初始化

已在你先前的终端输出中确认以下 D2 账本路径，但它不证明此刻 Gateway 仍在线。绝不将历史记录伪装成新故障。

```bash
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023
BASE="$HOME/projects/edgeguard/stage1db/p1-product-candidate"
LEDGER="${EDGEGUARD_LIVE_LEDGER:?Set the path to your D2 ledger}"
STORE="$BASE/EdgeGuard_D3_Event_Bridge_20261023/state/d3_event_bridge.sqlite3"
python3 -B edgeguard_d3_event_bridge.py inspect --ledger "$LEDGER"
mkdir -p state
python3 -B edgeguard_d3_event_bridge.py init --ledger "$LEDGER" --store "$STORE"
```

`init` 会把当前最大 transition ID 记录为初始水位，**不会对已有故障再调用模型**。只执行一次；已存在存储时必须用 `status`，不要删除重建。

## 启动新的桥接观察（无模型，安全默认）

只在 D2 写入程序已由用户单独正常启动且有新增记录的情况下才会产生新诊断。单独执行不会启动 Gateway 或模拟故障。

```bash
python3 -B edgeguard_d3_event_bridge.py watch --ledger "$LEDGER" --store "$STORE" --max-seconds 900
```

如果**明确授权**本地 Qwen 在发现后续 `ASSOCIATED` 新迁移时执行最多 3 次非重试请求，才改用以下命令（替代上面无模型的 watch，不能两个 watch 并发）：

```bash
python3 -B edgeguard_d3_event_bridge.py watch --ledger "$LEDGER" --store "$STORE" --max-seconds 900 \
  --with-model --model 'edgeguard-qwen3-4b:2507-q4km' \
  --confirm AUTHORIZE_D3_SINGLE_ATTEMPT_LOCAL_LLM_FOR_NEW_D2_EVENTS
```

如果没有新增有效迁移，输出新记录数为零是**正确状态**，不允许为了触发模型再运行旧故障注入。若没有运行中的 D2 事件生产者，需要后续实现正常模式的常驻管理；这是本阶段没有解决的独立问题。

## 在独立候选界面浏览（不干扰已经恢复的 18770）

在另一个 WSL 终端：

```bash
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023
BASE="$HOME/projects/edgeguard/stage1db/p1-product-candidate"
python3 -B bridge_view.py \
  --live-ledger "${EDGEGUARD_LIVE_LEDGER:?Set the path to your D2 ledger}" \
  --bridge-store "$BASE/EdgeGuard_D3_Event_Bridge_20261023/state/d3_event_bridge.sqlite3" \
  --port 18771
```

浏览器**手动复制原始地址**，避免聊天链接自动追加字符：

```text
http://127.0.0.1:18771/
```

新增只读 API: `GET /api/v1/live/d3-events`。未处理新事件时，显示空列表；历史 D3 结果仍按既有冻结 SHA 单独展示。 `18771` 是候选浏览端口，验收后可在独立窗口有计划地替换旧 18770，不强制关闭现有控制台。

## 停止与删除候选（可逆）

按 Ctrl+C 停止桥接器和候选控制台。原有 18770、Gateway、ThingsBoard 不受影响。确需回退时，只移走或归档整个 `EdgeGuard_D3_Event_Bridge_20261023` 候选目录；**不能删除任何旧 Gateway 运行目录或 D2 原始账本**。

## 实际完成边界

* 已完成：新事件过滤、证据核查、单次模型授权与去重、独立持久化、HTTP 查询和浏览器面板代码。
* 未完成/未宣称：已在你 WSL 上出现新故障、完整 D2 → Ollama 现场推理通过、开机自启的 Gateway/D2 常驻管理、真实设备生产部署。
* 停止测试：只需要针对首次出现的实际集成问题做最小核查，不再重放原版 E2E、D3 历史推理或故障注入。
