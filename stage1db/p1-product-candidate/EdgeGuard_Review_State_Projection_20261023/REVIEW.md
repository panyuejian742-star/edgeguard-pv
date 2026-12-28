# P1 状态一致性独立工程审查

## 风险与缓解

- **审计链污染 / 内容篡改**：直接复用经过 SHA 固定的 `edgeguard_review.verify_chain`，在每次列表响应前核查 `review_audit`、`review_decision` 与 D3 记录哈希；审核记录存在时再通过 `record_verified` 验证原 D2 source evidence。异常返回 503，不做 legacy fallback。
- **旧字段误报待审核**：`processed_item()` 对规则记录也可能输出 `human_review_status=PENDING_REVIEW`；本补丁依据 model_status + 已验证决定重新投影该字段，未修改 DB 内的原始数据。
- **数据库写入**：所有新增 SELECT 通过 SQLite URI `mode=ro`、`PRAGMA query_only=ON`；无 CREATE、UPDATE、DELETE。样本验证对 D2 与 D3 主 SQLite 文件执行前后哈希不变检查。真实繁忙 WAL 下的 `-shm` 元数据可能仍受 SQLite 内部只读连接机制影响，不承诺其字节从未变化。
- **未经认证 HTTP 审核**：不增加路由，`POST /api/v1/live/d3-events` 仍 405 READ_ONLY；审核决定只能通过已有 OS-account CLI 授权执行。页面无法触发批准/驳回。
- **隐私与根因安全**：不返回模型自由文本、不返回审核者身份、不把任何状态提升为已验证的物理根因；批准仅说明“供人工参考”。
- **线程和一致性**：每个 HTTP 读请求独立只读事务，原记录/审核决定同一 SQLite 快照；验证其他源连接时如并发变更导致哈希不一致则拒绝返回结果。
- **版本链**：`bridge_view.py` SHA 更新必须级联到集成运行器 `VIEW_SHA`、Operator 的集成源码 SHA 以及正式 25 项交付清单。冻结的 3.8.5 Gateway 上游、P0 Bridge、审核 CLI、旧会话完全不动。
- **回滚风险**：六个文件不可能跨目录原子更新；安装器先持久备份、逐文件原子替换、受限退出/回滚。中途混合版本严禁重新运行服务；由独立回滚命令核验后恢复。若用户另行修改过源码，拒绝覆盖。

## 结果与边界

合成数据离线验证：待审核、通过、驳回、模型结果未知、人工升级、无记录、未初始化审核表、部分损坏审核表、审计篡改、D2 源证据丢失、非 GET 阻断，共 11 项，通过。模拟安装、回滚及未知文件阻断 3 项，通过。此结果不是用户 WSL 现场部署结果，也不是新增真实物理故障证明。

**单次运行原有会话只读投影（可选）**：补丁应用后，可以在 WSL 执行，使用过去已经成功结束的 `session.json`，且仅读取它绑定的 D2/D3 数据：

```bash
python3 -B - "${EDGEGUARD_REVIEW_SESSION:?Set the path to your session report}" <<'PY'
from pathlib import Path
import json,sys
root=Path.home()/'projects/edgeguard'
base=root/'stage1db/p1-product-candidate'
report=Path(sys.argv[1])
info=json.loads(report.read_text('utf8'))
assert info.get('result')=='PASS_INTEGRATED_BOUNDED_STOP','HISTORICAL_SESSION_NOT_ACCEPTED'
bridge=base/'EdgeGuard_D3_Event_Bridge_20261023'
sys.path.insert(0,str(bridge))
from bridge_view import BridgeReader
ledger=Path(info['d2_ledger']);store=Path(info['d3_store'])
result=BridgeReader(root,ledger,store).list()
print('REVIEW_READ_PROJECTION='+result['review_read_authority'])
print('REVIEW_SCHEMA='+result['review_schema'])
print('REVIEW_DIAGNOSES='+str(result['count']))
print('REVIEW_EMPTY_STATE='+str(result['empty_state']))
print('HTTP_WRITES=0;MODEL_REQUESTS=0;D2_D3_SQLITE_SQL_WRITES=0')
PY
```

本会话已知 D3 records=0；预期 `REVIEW_SCHEMA=NOT_INITIALIZED`、`REVIEW_DIAGNOSES=0`、`REVIEW_EMPTY_STATE=NO_DIAGNOSIS`。这一结果不代表已验证真实批准/拒绝的网页投影；这些场景目前仅由隔离测试支持。
