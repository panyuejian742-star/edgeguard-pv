# EdgeGuard 产品交付基线（2026-10-23）

**当前发布类别：`SUPERVISED_BOUNDED_CANDIDATE_NOT_PRODUCTION`（可监督、有界运行的产品候选基线）。**

这不是另一个 Gateway、管理器或控制台，也不包含新的 Python 依赖。仅新增**单独存放的交付文档、固定版本清单和只读核查工具**，不覆盖已有 3.8.5 上游、D2/D3 源码、历史 SHA 清单、会话 SQLite 或冻结证据。

## 一次执行：本机交付身份核查

将组件 ZIP 放到 WSL 当前用户的 `Downloads` 目录，再执行以下命令。完整项目的当前交付入口见 [项目交付说明](../../../README.md)。

```bash
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile
name='EdgeGuard_Delivery_Baseline_20261023'
src=Path.home()/'Downloads'/(name+'.zip')
base=Path.home()/'projects/edgeguard/stage1db/p1-product-candidate'
out=base/name
if out.exists():
    print('BASELINE_PACKAGE_ALREADY_PRESENT_NO_OVERWRITE')
elif not src.is_file():
    print('BLOCKED_DELIVERY_ZIP_MISSING')
else:
    with ZipFile(src) as z:
        members=z.infolist()
        if (not members or z.testzip() is not None or any(
            m.is_dir() is False and ((m.external_attr>>16)&0o170000)==0o120000
            or not m.filename.startswith(name+'/') or '..' in Path(m.filename).parts
            or Path(m.filename).is_absolute() for m in members)):
            print('BLOCKED_DELIVERY_ZIP_INVALID')
        else:
            z.extractall(base)
            print('BASELINE_PACKAGE_EXTRACTED=PASS')
PY
```

然后只读核查：

```bash
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_Delivery_Baseline_20261023
python3 -B baseline_check.py --root ~/projects/edgeguard
```

**运行时副作用：** 不连接物理设备，不启动 Docker/Gateway，不触发 D2 tick、D3 推理或 HTTP 写请求；只对已有文件算 SHA 和读取历史报告，若对应 SQLite 无活动 WAL，可用只读 immutable 连接读取记录数量。不会创建或修复源数据库。如存在 WAL，将跳过计数，避免产生附加文件或漏读未 checkpoint 的事务。

**预期（尚待你的 WSL 输出确认）：** `EDGEGUARD_BASELINE_SOURCE_PINS=25/25`、`EDGEGUARD_BASELINE_CODE=PASS_PINNED`。任何缺文件或 SHA 不符均阻断；不自动复制、修复或删除。源码通过不等于生产验收；`EDGEGUARD_UNATTENDED_PRODUCTION=BLOCKED_NOT_YET_VERIFIED` 将始终明确显示。

## 交付物

- `BASELINE_MANIFEST.json`：25 项固定文件、来源可信度、唯一入口、历史会话来源和非目标。
- `baseline_check.py`：只读 SHA 核查 + 历史会话原始 JSON / 可安全读取的数据库记录数；可选 `--json` 输出机器可读结果。
- `PRODUCT_ARCHITECTURE.md`：现有组件职责、数据流和不可随意迁移的依赖。
- `OPERATOR_RUNBOOK.md`：唯一入口、日常操作、停止/故障隔离、凭据要求。
- `EVIDENCE_AND_RELEASE.md`：现场回执、模拟/真实平台界线、审核剩余功能和发布阻断。
- `tests/test_baseline.py`：7 项针对新只读工具的隔离测试，仅验证此工具，不代表业务 E2E。
- `FILE_HASHES.json`：本交付包文件指纹；**不替代各候选目录原有历史 `FILE_HASHES.json`**。

## 现有工作成果继承

1. ThingsBoard IoT Gateway **3.8.5** 和冻结上游 commit `c51e032432a1f9fe8fa47af9683e077da98e41c0` 不变；是否在该具体 WSL 仓库仍为该 SHA，可传可选参数 `--upstream-git /实际仓库路径` 独立检查，工具绝不自行猜测路径或 git fetch。
2. D2 的 SQLite、Modbus/SunSpec 正常双模拟设备、MQTT 与真实 TBCE 4.3.1.6 本地平台回读沿用旧成果。
3. **P0 三文件**已经由用户在 WSL 安装并报告 SHA 一致：Bridge `9e13…e10e7`、Integrated `d07d…32c68`、Operator `71ef…adfa5a`。
4. **Local review** CLI 已由用户报告新增安装成功（`8aeb…ebb97`）；既有正常会话 `REVIEW_ELIGIBLE_DRAFTS=0, UNKNOWN_OR_FAILED=0`，所以审核表仍 `NOT_INITIALIZED`，这是正确状态而非故障。
5. 旧成功会话是**P0 应用之前的运行证据**；历史 `session.json` 保存旧 Bridge SHA 是正确的，不能因为它不同于当前 P0 源码就修改、删除或“修复”历史收据。

## 使用边界

- 当前唯一操作入口仍是原位 `EdgeGuard_Integrated_Runtime_20261023/edgeguard_operator.py`；本包的核查程序**不是新运行入口**。
- 18771 仍未接入新审核表的权威状态；无新 D3 草稿时也不能假装已经完成一次真实人工审核。
- 不支持自动重新运行未知结果的外部模型请求，不承诺 LLM exactly once 或已定位物理根因。
- 没有生产凭据存储、24x7 自动重启、真实现场逆变器验证，**禁止称为工业生产正式版**。

后续开发只针对 `EVIDENCE_AND_RELEASE.md` 中的明确缺口；不得为了凑验收数再重跑既有 1800 秒实验或再建多个候选界面。
