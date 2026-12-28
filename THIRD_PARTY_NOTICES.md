# 第三方署名

EdgeGuard 调用下列外部软件或使用外部数据来完成隔离验证、离线实验和受监督部署。下表记录引用关系。第三方实现、镜像、数据库和模型权重由对应发布者提供，适用各自的许可条款。

| 项目与发布者 | 在 EdgeGuard 中的用途 | 许可与来源 |
| --- | --- | --- |
| ThingsBoard IoT Gateway 3.8.5，ThingsBoard, Inc. 与贡献者 | [增量补丁与改动说明](gateway/README.md)所对应的上游网关，固定提交 `c51e032432a1f9fe8fa47af9683e077da98e41c0` | Apache-2.0。见 [固定版本许可](https://github.com/thingsboard/thingsboard-gateway/blob/c51e032432a1f9fe8fa47af9683e077da98e41c0/LICENSE) |
| ThingsBoard CE 4.3.1.6，ThingsBoard, Inc. 与贡献者 | 独立部署模板引用的本机平台 | 本行仅对应 4.3.1.6，Apache-2.0。见 [版本许可](https://github.com/thingsboard/thingsboard/blob/v4.3.1.6/LICENSE) |
| PostgreSQL 18，PostgreSQL Global Development Group | 独立模板的数据库与本机只读遥测查询 | PostgreSQL License。见 [官方许可](https://www.postgresql.org/about/licence/) |
| PyModbus 3.9.2，PyModbus 贡献者 | 受监督模拟器和网关环境的版本前检 | BSD-3-Clause。见 [版本许可](https://github.com/pymodbus-dev/pymodbus/blob/v3.9.2/LICENSE) |
| ThingsBoard MQTT 客户端与 Eclipse Paho，ThingsBoard 和 Eclipse Paho 贡献者 | Gateway 固定版本环境的 `tb-mqtt-client`、`tb-paho-mqtt-client`，由上游另行安装 | 各分发包随附各自的许可。Paho 上游提供 EPL-2.0 与 EDL-1.0 双许可。见 [Gateway 依赖清单](https://github.com/thingsboard/thingsboard-gateway/blob/c51e032432a1f9fe8fa47af9683e077da98e41c0/requirements.txt) 与 [Paho 上游许可](https://github.com/eclipse-paho/paho.mqtt.python/blob/v2.1.0/LICENSE.txt) |
| Python 与 SQLite，Python Software Foundation 与 SQLite 作者 | 标准库、测试和本地数据存储 | [Python 许可证](https://docs.python.org/3/license.html) 与 [SQLite 公有领域说明](https://sqlite.org/copyright.html) |
| Node.js 与 GitHub Actions，Node.js 和 GitHub 贡献者 | 前端语法检查、取出源码、设置运行环境和保存测试结果 | Node.js 主许可为 MIT，发行版同时带有其他组件许可。见 [Node.js 许可](https://github.com/nodejs/node/blob/v24.x/LICENSE)。官方 Actions 为 MIT。见 [checkout](https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/LICENSE)、[setup-python](https://github.com/actions/setup-python/blob/6d4fd22b20465ccc0f7354476588e8df7c9ca0e0/LICENSE)、[setup-node](https://github.com/actions/setup-node/blob/949feb2413d6458794dcd2491c4babbbce0c15c1/LICENSE) 与 [upload-artifact](https://github.com/actions/upload-artifact/blob/cf430e030ddbb5b0abf93d22962f4752f3646cd9/LICENSE) |
| Docker Compose，Docker 与贡献者 | 可选本机部署工具 | Apache-2.0。见 [源码许可](https://github.com/docker/compose/blob/main/LICENSE) |
| Ollama 与 Qwen，Ollama 和 Qwen 团队 | 可选回环模型接口，历史实验使用 Qwen 系列模型 | [Ollama 为 MIT](https://github.com/ollama/ollama/blob/main/LICENSE)，[Qwen3-4B-Instruct-2507 原始模型为 Apache-2.0](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507)。本地量化文件的取得和许可应按其实际来源另行核对 |
| OpenCEM v1.0.0，Tinko Sebastian Bartels、Ruixiang Wu、Xinyu Lu、Yikai Lu、Fanzeng Xia、Haoxiang Yang、Yue Chen、Tongxin Li | 离线读取公开数据，进行字段映射、质量筛查和带独立标签的合成实验 | 发布数据库等数据材料采用 CC BY 4.0，作者支持包的工具代码采用 MIT。见 [正式发布记录](https://zenodo.org/records/21436223)、[作者仓库](https://github.com/OpenCEM-platform/opencem-dataset) 与 [数据许可](https://creativecommons.org/licenses/by/4.0/) |

OpenCEM 的设备与环境数据来源归原作者。适配器生成的字段映射和合成注入属于 EdgeGuard 实验处理，具体方法见 [OpenCEM 实验](docs/OPENCEM_EXPERIMENT.md)。
