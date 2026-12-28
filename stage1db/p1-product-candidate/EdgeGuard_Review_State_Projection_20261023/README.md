# EdgeGuard · D3 审核状态只读投影（正式交付基线的受控增量）

**范围**：仅将 18771 控制台“新增事件诊断”区域的数据源改为经过审核审计验证的权威状态；无 HTTP 写操作、不改变模型产物、不修改 D2/SQLite、无额外后台服务。现有 HTML/JS、原始 Bridge（P0）、Local Review CLI 都不改变。

## 显示契约

已有 `GET /api/v1/live/d3-events` 返回的每条记录会携带 `review_state`、`human_review_status`（中文，供既有页面直接展示）、`review_authority`、`review_audit_seq`。旧 `human_review_status` 不再作为输出权威来源。`model_brief_unverified`、`model_failure_code` 不返回，`physical_root_cause_verified` 始终保持 `false`。

- 无 D3 record：`empty_state=NO_DIAGNOSIS`，页面仍显示原有“暂无新增 D2 迁移记录”。
- `MODEL_DRAFT_PENDING_HUMAN_REVIEW` 且无审核决定：待人工审核。
- `APPROVE_FOR_REFERENCE` + 有效审核链：已批准（仅供参考，**非物理根因**）。
- `REJECT` + 有效审核链：已驳回。
- 模型调用状态不确定或失败：需人工核对（不自动重试）。
- `ESCALATE` + 有效审核链：已升级人工处理。
- 规则记录、模型未启用／不需要／预算耗尽：仅规则诊断，不误标记待审核。
- 审核表未初始化：使用原始 `record.status` 保守推导，不建立表，不返回误导性“已批准”。
- 审核表不完整、审计链不一致、已审核记录哈希/D2 证据不一致：`503`，不回退旧 `PENDING_REVIEW`。

页面顶部 **历史 D3 冻结诊断** 模块与 **新增 D3 事件** 独立；本补丁只对后者修正展示，历史冻结材料不会被改写。

## 修改范围（6 个自有工程文件）

1. `EdgeGuard_D3_Event_Bridge_20261023/bridge_view.py`：只读审计链和证据核对后投影权威状态；所有数据库使用 `mode=ro` + `PRAGMA query_only=ON`。
2. `EdgeGuard_Integrated_Runtime_20261023/edgeguard_integrated.py`：仅更新 `VIEW_SHA`。
3. `EdgeGuard_Integrated_Runtime_20261023/edgeguard_operator.py`：仅更新 `ORIGINAL_SHA256`，保持唯一操作入口可用。
4. `EdgeGuard_Delivery_Baseline_20261023/BASELINE_MANIFEST.json`：更新上述 3 项的 SHA（仍为 25 项）。
5. `EdgeGuard_Delivery_Baseline_20261023/baseline_check.py`：将旧的固定 UI 缺陷标记更新为“只读投影候选，现场待验证”。
6. `EdgeGuard_Delivery_Baseline_20261023/FILE_HASHES.json`：同步交付清单内 `BASELINE_MANIFEST.json` 与 `baseline_check.py` 哈希。

**没有**修改 `edgeguard_d3_event_bridge.py`、`edgeguard_review.py`、`assets/app.js`、`assets/index.html`、历史数据、冻结 Gateway 源码或 SQLite 的任何一条记录。原交付包不动；六文件原件在受控补丁目录内私有备份，回滚时使用原始 SHA 审核。

## WSL 解压（仅新建补丁目录）

将历史补丁组件 ZIP 放到 WSL 当前用户的 `Downloads` 目录。当前完整项目入口见 [项目交付](../../../README.md)。

```bash
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile
import stat
name='EdgeGuard_Review_State_Projection_20261023'
src=Path.home()/'Downloads'/(name+'.zip')
base=Path.home()/'projects/edgeguard/stage1db/p1-product-candidate'
target=base/name
if target.exists() or target.is_symlink():
    print('BLOCKED_PACKAGE_DIRECTORY_ALREADY_EXISTS_NO_OVERWRITE')
elif not src.is_file():
    print('BLOCKED_ZIP_NOT_DOWNLOADED')
else:
    with ZipFile(src) as z:
        entries=z.infolist()
        safe=(bool(entries) and z.testzip() is None and
              all(x.filename.startswith(name+'/') and
                  not Path(x.filename).is_absolute() and
                  '..' not in Path(x.filename).parts and
                  not stat.S_ISLNK(x.external_attr>>16) for x in entries) and
              name+'/patch.py' in z.namelist())
        if not safe:
            print('BLOCKED_ZIP_CONTENTS_INVALID')
        else:
            z.extractall(base)
            print('EDGEGUARD_REVIEW_PROJECTION_EXTRACT=PASS')
PY
```

## 只读门禁 / 可逆应用

确保 18771 控制台已停止；若处于独立终端，以该终端 Ctrl+C 结束自己的服务，不要 `pkill`，不要终止当前 Gateway 或其他用户的进程。原 18770 历史控制台和 ThingsBoard 不需重启。

```bash
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_Review_State_Projection_20261023
python3 -B patch.py preflight
```

须见到 `EDGEGUARD_PROJECTION_PREFLIGHT=ORIGINAL_SAFE_TO_APPLY`，否则不得继续。随后在确认当前 18771 和 Integrated Runtime 均已停止的情况下：

```bash
python3 -B patch.py apply --confirm AUTHORIZE_EDGEGUARD_REVIEW_PROJECTION_SIX_FILE_UPDATE
```

预期 `EDGEGUARD_PROJECTION_APPLY=PASS_PINNED_SIX_FILES`。安装工具一次性备份六份旧源码并核对 SHA；任何不认识的字节或占用中的 18771 端口、运行器 owner lock 都会阻断。跨文件替换无法实现单笔事务；若中途退出形成混合状态，必须在服务停止后使用下面的回滚命令，不能覆盖未知版本。

### 现场最小核查（只读，无服务启动）

```bash
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023
python3 -B baseline_check.py --root ~/projects/edgeguard
```

预期 25/25、`PASS_PINNED`；`WEB_REVIEW` 应明确标示只读投影候选而不是旧字段权威。在以前 0 条迁移的历史会话，已无模型记录，**不做 `setup`，不制造故障，不调用模型**。如需直接核对历史会话的状态投影（不启动 HTTP 服务），见 `REVIEW.md` 中命令。

### 出现兼容性问题时回滚

在补丁目录内，确保 18771 和 Integrated Runtime 停止：

```bash
python3 -B patch.py rollback --confirm AUTHORIZE_EDGEGUARD_REVIEW_PROJECTION_ROLLBACK
```

预期 `EDGEGUARD_PROJECTION_ROLLBACK=PASS_ORIGINAL_SIX_FILES`。原始文件与备份的哈希逐个比对，拒绝覆盖用户后来修改过的文件。保留备份与记录以供审计。

## 限定结论

本包离线隔离测试共 **14 项 PASS**（11 项状态、证据与只读测试；3 项安装／回滚测试）。不代表本机 18771 UI 已热部署，也不代表存在已批准的真实故障案例。之前 D3 record=0，仍然是有效的“无诊断”状态。工业现场设备验证、无人值守恢复、实际新故障生成与审核业务验收仍未通过，不能宣称生产发布。
