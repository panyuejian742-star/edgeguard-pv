# EdgeGuard 操作与回退（现有 WSL 原位工程）

## 不运行时：状态查询

```bash
cd ~/projects/edgeguard/stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023
python3 -B edgeguard_operator.py status
```

- `PASS_INTEGRATED_BOUNDED_STOP`：已有会话历史收尾合格，不是当前系统在线健康。
- `NOT_VERIFIED_ACTIVE`：未验证存在受管活跃进程，不是“确定所有服务已停止”。
- 本交付基线核查由同级交付目录的 `python3 -B baseline_check.py` 完成；无需重跑 Gateway。

## 确实需要新业务数据时（不是交付核查的一部分）

首先确认 TBCE + PG 既有容器状态、18769/18771 端口归属、旧运行会话状态，不能随意删容器或卷。明确许可使用双模拟逆变器向本地 TBCE 写入新数据时，可用原 Operator：

```bash
python3 -B edgeguard_operator.py run --max-seconds 1800 \
 --confirm AUTHORIZE_EDGEGUARD_NORMAL_TWO_DEVICE_TBCE_RUNTIME_NO_FAULT
```

Gateway Token 仅在真实 WSL 终端交互输入，不向聊天发送、写进脚本、截图或命令行。默认不触发 D3 LLM。不得用 `nohup` 或自动重启冒充凭据安全治理。

```text
http://127.0.0.1:18771/
```

该页面当前只读；`PENDING_REVIEW` 不是独立新审核表的权威结果。

## 会话停止与查看

仅在 Operator 实际证明进程归属、且确有需要时：

```bash
python3 -B edgeguard_operator.py stop \
 --confirm STOP_OWNED_EDGEGUARD_INTEGRATED_RUNTIME
```

截至本次整理，**这个 stop 动作本机真实进程停止验收尚无证据**；不以曾经的 `status PASS` 推定 `stop` 已实测。不要使用 `pkill`、`kill -9`、`docker compose down -v` 等宽泛或破坏性命令。

如已完成正常有界运行且 18771 没有其他占用，`python3 -B edgeguard_operator.py view` 仅展示存量会话，不进行新的采集/推理。

## D3 跨重启恢复与审核

P0 已新增 `edgeguard_d3_event_bridge.py recover`，但这是会写入**当次 D3 独立 store** 的有界规则补录操作，必须先有真实积压需求、对应会话原 D2 与 D3 文件身份、停止 watch，并审查数据备份；不是默认一键启动。未知模型结果不得自动重试。

仅有真实待审核模型草稿或未知/失败结果时，按已交付的 `EdgeGuard_D3_Human_Review_20261023/README.md` 授权 `setup`/`decide`。当前已知会话没有待审任务，**不得为了 PASS 初始化审核表或生成事件**。

## 恢复 / 回滚

- 发现 SHA 不匹配：停止应用，不用包内代码覆盖未知改动，不自动清理旧目录；先核对文件级差异。
- P0 代码原位回滚：只在所有相关进程停止，当前三源码仍匹配候选 SHA，且确实需要旧功能时，按既有 `EdgeGuard_P0_D2_D3_Recovery_20261023/p0_patch.py rollback` 独立授权；旧 P0 语义缺陷会重新暴露，不能视作等价生产版本。
- D3 已发生审核决定时不能拿旧备份覆盖当前 SQLite 而丢失审计事实。
- 原 Gateway 上游与历史快照一直保持冻结，不属于本产品清单生成的可回滚修改范围。
