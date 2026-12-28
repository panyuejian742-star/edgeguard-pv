# EdgeGuard 产品架构与版本归属

## 唯一操作路径（不得复制搬迁已有固定相对目录）

```text
WSL 操作员
  └─ EdgeGuard_Integrated_Runtime_20261023/edgeguard_operator.py
       ├─ inspect/status/stop/view  [有界受控操作]
       └─ edgeguard_integrated.py  [源 SHA 固定的现有集成运行器]
           ├─ EdgeGuard_Normal_Runtime_20261023/edgeguard_normal_runtime.py
           │   ├─ E2E01 + E2E02A 已有启动/协议契约
           │   ├─ Modbus/SunSpec 双模拟设备 → 原 ThingsBoard IoT Gateway 3.8.5
           │   │                                  └─ MQTT → 本地真实 TBCE + PostgreSQL
           │   └─ D2-Live → 独立 D2 SQLite 账本
           ├─ EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_event_bridge.py [P0修复]
           │   ├─ 读 D2 新迁移 → D3 规则事实 / 水位 / 证据链
           │   ├─ 显式授权且满足触发条件 → 本机 Ollama Qwen (不保证恰好一次)
           │   └─ 独立 D3 SQLite；外部请求不确定则阻断自动重试
           └─ bridge_view.py → 127.0.0.1:18771 只读 D2/D3 页面

本机运维人工审核（独立命令，不由网页代写）：
  └─ EdgeGuard_D3_Event_Bridge_20261023/edgeguard_review.py
       └─ 对同会话 D2/D3 证据核验，按需建立 SQLite review_* 和审计链
```

## 版本基线

- 入口：Operator `71ef9e71…17adfa5a` → Integrated `d07dcb9e…5a32c68`。
- 正常运行器：`e8c05d19…da5b7e1a`。
- P0 Bridge：`9e13dcc4…e2e10e7`。
- D3 只读视图：`f74be74d…67edbf1`。
- Local review CLI：`8aebd3d8…79ebb97`。
- 完整的文件指纹见 `BASELINE_MANIFEST.json`（避免靠省略号判断实际版本）。
- 继承历史被冻结的上游 Github commit，并保留 18765/18766/18767/18770 作为历史/辅助只读工具，不纳入新产品的受管服务列表。

## 明确不做

不移动源码目录；不生成第二套可执行运行器；不覆盖旧 `FILE_HASHES.json`；不清空 SQLite；不嵌入 Access Token；不新增框架/数据库/持久化写进程；不增加无认证 HTTP 审核操作。

## 一致性判断

- `status` 的历史 `WATCH_RUNNING_MODEL_OPTIN` 是保存在会话报告内的历史作用域，而不是当前运行状态。
- 正式界面在没有读取 `review_decision` 之前，不能把 `body_json.human_review_status` 当成当前人工审核结论。
- `P0_PATCH_PREFLIGHT=CANDIDATE_ALREADY_APPLIED` + 三项 SHA 证明候选代码版本已应用；真实异常退出、同进程持久化到磁盘、跨重启业务恢复仍需独立受限验证。
