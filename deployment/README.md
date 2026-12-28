# 本机平台演示模板

模板为新建隔离演示环境准备，包含 ThingsBoard CE 4.3.1.6 与 PostgreSQL 18。HTTP 和 MQTT 绑定 `127.0.0.1`，数据库使用新项目的数据卷，示例队列为内存模式。已有数据库和项目请沿用各自的配置。镜像版本和各自的许可证见 [第三方署名](../THIRD_PARTY_NOTICES.md)。

## 核对配置

从源码目录运行。以下命令创建仅当前用户可读写的配置文件，也可以沿用已有的本机配置。

```bash
test -e deployment/.env || install -m 600 deployment/config.example.env deployment/.env
```

在本机配置文件中填写数据库密码，再执行核对。

```bash
docker compose --env-file deployment/.env -f deployment/compose.yaml config --quiet
```

`config --quiet` 只验证 Compose 配置。初次初始化请按 ThingsBoard 官方文档操作独立的新卷，事先核对端口和容器归属。此模板的完整新机启动仍待独立验收。见 [ThingsBoard Docker 安装说明](https://thingsboard.io/docs/installation/docker/)。
