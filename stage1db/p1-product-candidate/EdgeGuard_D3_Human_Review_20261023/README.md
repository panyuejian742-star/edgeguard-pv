# EdgeGuard · D3 人工审核与审计候选（Local Review）

此页保留该组件形成时的安装指纹和授权范围。当前完整项目入口及已验证的审核范围见 [项目交付](../../../README.md)。

**结论：只允许安装一个新增审核 CLI；是否向真实 D3 store 增表、写入审核决定由用户单独授权。**

## 与项目既有基线的关系

- 必须使用已应用 P0 恢复修复的 `EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_event_bridge.py`，SHA256 为 `9e13dcc4cf0f9a9c0c07247924ec04572abe600df520000e281cb9afeb2e10e7`。
- 不覆盖 P0 Bridge、Integrated Runtime、Operator、18770/18771 控制台、任何冻结证据或 D2 账本。
- 只在 D3 Bridge 的目录**新增** `edgeguard_review.py`，现有启动器不引用它；安装和卸载均不启动 Gateway、D2 或 Ollama。
- 使用原 D3 store 的 SQLite 文件，并在独立、显式授权的 `setup` 事务中添加三张表 `review_meta`、`review_decision`、`review_audit`。首次改动前使用 SQLite 在线备份 API 创建 `0600` 权限的备份。
- 审核以**本机 Linux 账户**为权限界限，拒绝 root、不同 UID、权限过宽的数据库文件或会话目录。本方案不是 Web 登录、不是多用户 RBAC；现有 HTTP 不开放任何写入动作。
- **已认证**只代表本机 Linux 登录账户；相同 Unix 账号的其他使用者无法区分。SQLite 哈希链是意外篡改发现手段，不具备外部不可抵赖性；如需合规审计，必须外部不可变备份与额外签名。

## 安装（不触碰真实数据库）

将历史组件包 `EdgeGuard_D3_Human_Review_20261023.zip` 放到 WSL 当前用户的 `Downloads` 目录，再执行：

```bash
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile
name='EdgeGuard_D3_Human_Review_20261023'
src=Path.home()/'Downloads'/(name+'.zip')
base=Path.home()/'projects/edgeguard/stage1db/p1-product-candidate'
out=base/name
if out.exists():print('REVIEW_PACKAGE_ALREADY_PRESENT_NO_OVERWRITE')
elif not src.is_file():print('REVIEW_ZIP_NOT_FOUND')
else:
    with ZipFile(src) as z:
        items=z.namelist()
        if not items or z.testzip() is not None or any(not n.startswith(name+'/') or '..' in Path(n).parts or Path(n).is_absolute() for n in items):
            print('REVIEW_ZIP_UNSAFE')
        else:
            z.extractall(base)
            print('REVIEW_PACKAGE_EXTRACTED=PASS')
PY
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023
python3 -B install.py inspect
```

若结果 `SAFE_NEW_FILE_ONLY`，在明确授权此文件被添加到 D3 Bridge 目录后执行：

```bash
python3 -B install.py install --confirm AUTHORIZE_EDGEGUARD_ADD_LOCAL_REVIEW_CLI
```

## 对已有成功会话仅做**只读**核对

将环境变量 EDGEGUARD_REVIEW_SESSION 设为自己的已结束会话报告路径。

在 WSL 终端执行：

```bash
BASE="$HOME/projects/edgeguard/stage1db/p1-product-candidate"
SESSION="${EDGEGUARD_REVIEW_SESSION:?Set the path to your session report}"
# 只从原始成功会话报告读出已经绑定的 ledger 和 store 路径
readarray -t PAIR < <(python3 - "$SESSION" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]);d=json.loads(p.read_text())
assert d.get('result')=='PASS_INTEGRATED_BOUNDED_STOP', 'SESSION_NOT_ACCEPTED'
for field in ('d2_ledger','d3_store'):
    x=d.get(field)
    assert isinstance(x,str) and Path(x).is_absolute(),f'INVALID_{field}'
    print(x)
PY
)
[ "${#PAIR[@]}" -eq 2 ] || { echo SESSION_INPUT_BLOCKED; return 1 2>/dev/null || exit 1; }
LEDGER="${PAIR[0]}"
STORE="${PAIR[1]}"
python3 -B "$BASE/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_review.py" inspect \
  --ledger "$LEDGER" --store "$STORE"
```

如果 `REVIEW_ELIGIBLE_DRAFTS=0` 且 `UNKNOWN_OR_FAILED=0`，代表此会话没有模型候选需要审核或升级处理。**不必在这个已结束且没有审核任务的会话上执行 `setup`，更不要为了产生一条待审核记录制造故障或重跑模型。**

## 有待审核记录时才授权启用 SQLite 审核表

先确保此 session 的 Bridge `watch` 已停止，原数据库有独立备份空间。此操作会改变 D3 store，属于需授权的数据结构修改，**不是只读操作**。

```bash
REVIEW="$BASE/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_review.py"
python3 -B "$REVIEW" setup --ledger "$LEDGER" --store "$STORE" \
  --confirm AUTHORIZE_EDGEGUARD_LOCAL_REVIEW_SCHEMA_AND_BACKUP
python3 -B "$REVIEW" list --ledger "$LEDGER" --store "$STORE"
```

对想审核的事件：

```bash
python3 -B "$REVIEW" show --ledger "$LEDGER" --store "$STORE" --transition-id 123
```

从 `show` 输出复制 `record_sha256`，根据实际证据和操作权限进行人工审核（`123` 换为真实迁移 ID，先将 64 位哈希赋值给变量 `HASH`）：

```bash
HASH="在这里粘贴show实际输出的64位record_sha256"
```

```bash
python3 -B "$REVIEW" decide --ledger "$LEDGER" --store "$STORE" \
  --transition-id 123 --decision APPROVE_FOR_REFERENCE \
  --expected-record-sha256 "$HASH" \
  --confirm AUTHORIZE_EDGEGUARD_LOCAL_REVIEW_DECISION
```

操作理由会由程序从真实终端交互读取，不会作为命令行参数写入 shell history。选项 `APPROVE_FOR_REFERENCE` / `REJECT` 只适用于 `MODEL_DRAFT_PENDING_HUMAN_REVIEW`；`ESCALATE` 可用于模型未知/失败或待审核草稿。批准只表示**参考性模型候选被人工接受**，不表示物理故障根因已确认或允许自动控制设备。

读审计结果：

```bash
python3 -B "$REVIEW" verify --ledger "$LEDGER" --store "$STORE"
```

## 回滚和已知边界

- CLI 新文件可在没有其他修改时通过 `install.py uninstall --confirm AUTHORIZE_EDGEGUARD_REMOVE_ONLY_REVIEW_CLI` 删除；不会动现有业务文件。
- `setup` 的增表一旦执行不可当作普通代码回滚。**无审核决定、Bridge 已停止、已核对数据库备份时**才可研究恢复方案；已有审核决定时不能直接用旧备份覆盖并丢失审计记录。默认保留历史表。
- 不会修改 D3 `record.body_json` 的旧 `human_review_status` 字段；**已有 18771 控制台仍可能显示历史 PENDING_REVIEW，不能把其当成正式审核状态**。此阶段审核最终状态只能以本 CLI 的 `show/list/verify` 为准。下一阶段需要在不破坏固定 SHA 链路的情况下给原界面增加只读审核状态投影。
- 仅针对新 D3 store 中可验证的迁移审核，不审核旧的冻结 D3_RUN_RESULT.json，也不改上游、冻结 SQLite 或 ThingsBoard。
- 只能在用户交互式 WSL shell 执行审批；不开放 HTTP 写入端点、不生成新模型调用。
