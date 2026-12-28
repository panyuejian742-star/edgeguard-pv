# EdgeGuard — 正常采集 + D2 + D3 + 统一诊断视图（受控运行候选）

**工程性质**：面向本地隔离 ThingsBoard CE 的一次命令受控集成；**不是**开机自启、无人值守或工业现场生产部署。使用用户已经验证的现有组件，不修改它们的源码，不重复 E2E 故障注入或 D3 历史实验。

## 接入的真实模块

- `EdgeGuard_Normal_Runtime_20261023/edgeguard_normal_runtime.py`，SHA256 `6a3dcd66e157637f0733044b46a673cb37bb32df39478d13238192e9c239ba29`：有界正常双设备采集、真实本地 TBCE、D2 持续 tick、退出时 D2 drain 与凭据配置清理。
- `EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_event_bridge.py`，SHA256 `18034e95a9408cc43c07859f43664bdf0b76ffec90aabddf44c111561058cc13`：对新 D2 状态迁移建立单次候选诊断，独立 SQLite 存储；Qwen 默认关闭，需要双重明确授权。
- 同一 D3 包的 `bridge_view.py`，SHA256 `574f04d7a93321e66956f8254b0b2f2df3feb38cf919d4104e8693039924f901`：GET-only 浏览器视图，显示 D2 新运行账本、新 D3 候选及独立冻结的旧 D3 解释。

整个包只有新增协调器，不携带旧数据库、模型权重、访问 Token 或上游 ThingsBoard 代码。**所有核心模块需要已位于用户既有的 WSL 候选目录**。

## 安装

以下为独立组件包的历史安装步骤。将组件 ZIP 放入 WSL 当前用户的 `Downloads` 目录后执行。完整项目的当前部署与验收见 [项目交付说明](../../../README.md)。

```bash
python3 - <<'PY'
from pathlib import Path
from zipfile import ZipFile
base=Path.home()/'projects/edgeguard/stage1db/p1-product-candidate'
name='EdgeGuard_Integrated_Runtime_20261023'
p=Path.home()/'Downloads'/(name+'.zip')
if not p.is_file():print('BLOCKED_ZIP_NOT_FOUND:',p)
elif (base/name).exists():print('ALREADY_INSTALLED_NO_OVERWRITE:',base/name)
else:
    with ZipFile(p) as z:
        names=z.namelist()
        safe=bool(names) and z.testzip() is None and all(
            n.startswith(name+'/') and '..' not in Path(n).parts
            and not Path(n).is_absolute() for n in names)
        if not safe:print('BLOCKED_ARCHIVE_INVALID')
        else:z.extractall(base);print('INTEGRATED_RUNTIME_INSTALLED=PASS')
PY
```

## 一次只读环境门禁

```bash
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023
python3 -B edgeguard_integrated.py inspect
```

应显示 `INTEGRATED_INSPECT=PASS_READONLY`，仅核对现有组件 SHA/环境和可用本机端口 18769、18771。已恢复的 18770 历史控制台不受影响。`inspect` 不启动 Gateway、不创建诊断结果、不调用模型。

## 单命令正常业务集成运行

下面命令会实际启动双设备 Modbus 模拟、增强版 Gateway、D2，并向你**原有本地隔离的 ThingsBoard CE 写入新模拟遥测**。因此需用户明确执行；启动时会在原终端安全提示输入 Gateway Access Token，不要把 Token 发送到聊天或命令行。

**安全默认：新迁移形成 D3 规则候选，不调用 Qwen。**

```bash
python3 -B edgeguard_integrated.py run --max-seconds 1800 \
  --confirm AUTHORIZE_EDGEGUARD_NORMAL_TWO_DEVICE_TBCE_RUNTIME_NO_FAULT
```

如明确需要对**新产生的**跨层关联事件启用本地 Ollama Qwen 单次候选解释（全会话最多 3 次，无自动重试；无事件则调用 0 次），可选择在**这一次运行开始前**增加这两个参数；不建议为了触发模型重复运行故障实验：

```bash
python3 -B edgeguard_integrated.py run --max-seconds 1800 \
  --confirm AUTHORIZE_EDGEGUARD_NORMAL_TWO_DEVICE_TBCE_RUNTIME_NO_FAULT \
  --with-model --model-confirm AUTHORIZE_D3_SINGLE_ATTEMPT_LOCAL_LLM_FOR_NEW_D2_EVENTS
```

- 只有新运行器实际生成本会话 `SOURCE_BINDING.json` 和新 D2 账本，才会建立**独立**的 `sessions/integrated_*/d3_event_bridge.sqlite3`；不复用之前已经初始化的旧 D3 store。
- 协调器启动新 D3 watcher 和 18771 诊断视图；新故障不足证据时 fail-closed，不会伪造根因。
- 运行器内部保留 18769 旧诊断查看器；`18770` 由旧独立管理器持有，永不接管；用户最终使用 **18771** 查看带新 D3 事件的综合界面。
- 按 Ctrl+C 请求安全退出，仅向自己启动的子进程发送停止信号。**不要**使用 `kill -9`、`pkill -f`、`sudo` 或 `nohup`；强制退出或断电不能保证临时网关配置的安全删除。
- 历史 API/账本与冻结证据始终不变；新运行会真实写入本地 ThingsBoard 和新目录。

浏览器请手工复制纯地址（不要点击会附加跟踪字符的聊天链接）：

```text
http://127.0.0.1:18771/
```

## 退出与有限验收

- 新正常运行器仍为 **有界会话**：`--max-seconds` 范围 60–28800 秒（默认 1800）。这让验证有终点，尚非长期守护/开机自启。
- 一次验收只看：正常运行器是否打印 `TBCE_REAL_TELEMETRY_READBACK=PASS`，新 D2 游标是否推进，18771 控制台可访问，关闭时正常运行器报告是否 `PASS_NORMAL_RUNTIME_STOPPED`，最终 `INTEGRATED_FINAL_RESULT=PASS_INTEGRATED_BOUNDED_STOP`。
- 正常工况 `transition=0` 和 `model_requests=0` **完全正确**，不要为追求 PASS 额外故障注入；模型和规则识别此前已有独立冻结证据。
- 旧会话的原始阻断报告永久保留，不覆盖、不删改。
- 源代码已在独立容器完成 9 个新增协调逻辑的定点单元检查；这不是用户 WSL 现场运行通过的替代证据。

## 遇到 BLOCKED 怎么办

保留原控制台 18770 不动，把 `EDGEGUARD_INTEGRATED_BLOCKED=...`、`INTEGRATED_FINAL_RESULT` 和本次 `session.json`（检查不存在凭据后）反馈。只处理一次实际阻断，不重复 E2E/LLM 老实验。若输出显示子进程未正常关闭，则不要贸然再次执行 run：先核对本次自己启动的 PID、私有配置清理情况。

## 局限与剩余工作

当前是**一次运行、一个用户入口（18771）**的集成候选。D3 Bridge 在取得新账本并 `init` 时建立水位，故启动到初始化之间的极短时间产生的迁移被视为初始化前历史，不保证无缝捕获启动期全部迁移；此处不能声称 exactly-once/全事件完整覆盖。要改为真正无人值守常驻，后续必须设计崩溃恢复时的持久凭据、跨重启事件源续传、进程健康探测和安全服务化策略，而不是直接使用现有实验启动器 `nohup` 常驻。

## 停止后的历史查询（同一个管理入口）

前台正常运行结束后，若确认 `INTEGRATED_FINAL_RESULT=PASS_INTEGRATED_BOUNDED_STOP`，可以随时只读查看最近会话的结果：

```bash
python3 -B edgeguard_integrated.py status
python3 -B edgeguard_integrated.py view
```

`status` 读取最近会话的**历史审计收据**，不推断当前 PID 是否仍在线；`view` 在确认该会话已成功完成安全收尾后，在 18771 启动独立只读网页，显示该会话留下的 D2 与 D3 数据；按 Ctrl+C 退出网页，不启动 Gateway 或模型。若运行尚未结束、存在其他 18771 服务，`view` 会拒绝接管。原有 18770 仍可独立使用。
