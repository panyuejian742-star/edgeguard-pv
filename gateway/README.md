# 断网恢复后，什么时候能删掉本地数据？

一批数据可能拆成多次发布。例如，遥测和属性各发送一次，第二次调用中途断开。此时只收到一张回执。若直接清理整批，第二部分会丢失。若重发整批，第一部分可能重复。

[网关补丁](queue-3.8.5.patch) 在 ThingsBoard IoT Gateway 3.8.5 上改动了以下环节。

1. **写队列**。SQLite 按事务写入，显式区分回滚和提交结果不确定。批次按已读取的边界处理，读取失败不能推进清理边界。
2. **发批次**。保留计划调用数和分片确认，QoS 1 需等匹配的回执，QoS 0 只能确认本地提交。缺失、失败或重复使用同一回执都不能证明整批完成。
3. **计划停机**。关停未写完时，保存交接记录并在重启时核对写入标识。意外断电、磁盘损坏和第三方消费端幂等需分别验证。

## 在独立目录复验

在包含本仓库的父目录执行，使用 Python 3.12。先检查版本，再应用补丁。测试会创建临时数据库，MQTT SDK 由测试替身代替。不要在正在采集数据的网关上试验。

```bash
git clone https://github.com/thingsboard/thingsboard-gateway.git gateway-lab
cd gateway-lab
git switch --detach c51e032432a1f9fe8fa47af9683e077da98e41c0
git apply --check ../edgeguard-pv/gateway/queue-3.8.5.patch
git apply ../edgeguard-pv/gateway/queue-3.8.5.patch
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -B -m unittest tests.unit.service.test_gateway_batch_ack tests.unit.service.test_sqlite_handoff tests.unit.service.test_sqlite_ordered_batch tests.unit.service.test_sqlite_transactions tests.unit.service.test_sqlite_worker_latency
```

发布核对使用已有的 Python 3.12 环境，在上游固定版本的干净导出上运行了上述 5 个测试模块，共 70 项。外部依赖未锁定到本机版本，安装网关依赖和执行主仓库隔离测试是两个独立步骤。

## 来源和修改声明

上游为 [ThingsBoard IoT Gateway](https://github.com/thingsboard/thingsboard-gateway/tree/c51e032432a1f9fe8fa47af9683e077da98e41c0)，版权归 ThingsBoard, Inc. 与相应贡献者。仅分发修改差异及相关测试。改动涉及发送、连接、配置切换、SQLite 存储、停机交接及相应测试，共 13 个文件。适用 [Apache License 2.0](LICENSE)。
