# EdgeGuard（智链卫士）

EdgeGuard 是一个面向光伏设备遥测和故障证据的本地实验项目。它把采集、规则诊断、候选解释和人工审核放在同一条证据链上，并提供六页只读控制台，用于查看设备、故障、审核状态和证据。

| 部分 | 内容 |
| --- | --- |
| [`gateway/`](gateway/README.md) | 网关增量补丁、SQLite 事务、分片回执和重启交接测试 |
| `stage1db/` | 双设备演示协调、D2 增量规则、D3 事件桥、审核和相应测试 |
| `tools/product/` | 控制台、会话证据和运行状态检查 |
| `tools/opencem/` | OpenCEM 光伏数据的离线回放、规则适配和验证 |
| `deployment/` | 仅绑定本机的 ThingsBoard CE 与 PostgreSQL 演示模板 |

## 从一次断线看三个检查点

假设一台逆变器的遥测和属性分两次发布，只有第一次成功。网关应保留未完整确认的批次。重连后，成功发送的部分也可能再次出现。平台收到了多少点，还需要从独立的数据源核对。

- [发送与重启](gateway/README.md) 演示部分成功、回执缺失、事务回滚和关闭时积压的处理。
- [严格回读](tools/product/edgeguard_business_health.py) 将预期清单和完整的未聚合快照按设备、测点和时间戳配对，分开报告缺点、重复点、额外点和值冲突。仅比较总数会漏掉一缺一重。
- [诊断和审核](stage1db/p1-product-candidate/EdgeGuard_D3_Human_Review_20261023/REVIEW.md) 保存候选解释和审核记录。协议确认、平台存储和人工判断各有独立证据。

## 在 Linux 或 WSL 验证源码

进入 Git 工作副本根目录，准备 Git 和 Python 3.12 或 3.14，再运行以下命令。验证输出目录应是工作副本外的新目录。

```bash
python3 -B scripts/ci/preflight.py
python3 -B scripts/ci/isolated.py --out ../edgeguard-verification
```

测试使用临时 SQLite、合成遥测与测试替身。Node.js 24 可用于核对浏览器脚本语法。详情见 [源码检查说明](docs/CI_GATES.md)。

## 离线回放与受监督运行

从 OpenCEM 发布者取得正式数据库压缩包后，可以用 Python 3.14 运行两个离线入口，分别复现回放与留出验证。步骤、署名和数据使用范围见 [OpenCEM 实验](docs/OPENCEM_EXPERIMENT.md)。

实时采集和历史诊断视图还需要经过核对的 Gateway、平台、模拟器扩展和本地运行资产。首版的独立验证覆盖源码、隔离测试和离线实验入口。现场设备、全新机器的完整启动和生产部署仍需另行验收。见 [环境和运行范围](docs/INSTALL.md) 与 [平台模板](deployment/README.md)。

## 许可证

仓库供公开查阅。网关补丁沿用 Apache License 2.0，其余自有代码暂未另授开源许可。见 [许可范围](LICENSE) 与 [第三方署名](THIRD_PARTY_NOTICES.md)。
