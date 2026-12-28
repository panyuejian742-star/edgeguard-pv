# 环境和运行范围

## 源码和离线实验

在 Linux 或 WSL 上可使用 Python 3.12 或 3.14 运行隔离测试。Git 用于导出提交内容，Node.js 24 用于前端语法检查。测试只使用 Python 标准库、临时目录与合成输入。见 [源码检查](CI_GATES.md)。

OpenCEM 数据回放使用 Python 3.14 标准库中的 `compression.zstd`。数据由读者从正式发布地址另行取得，解压位置需预留约 4.44 GB 及结果空间。见 [OpenCEM 实验](OPENCEM_EXPERIMENT.md)。

## 受监督的本机运行

历史协议链使用 Linux Python 3.12 和独立虚拟环境，ThingsBoard IoT Gateway 固定在 3.8.5，提交为 `c51e032432a1f9fe8fa47af9683e077da98e41c0`。已验证的平台基线为 ThingsBoard CE 4.3.1.6 和 PostgreSQL 18。网关、依赖和服务镜像需按各自上游来源取得。见 [第三方署名](../THIRD_PARTY_NOTICES.md)。

实时采集依赖配套的模拟器、Gateway 扩展、受控安全预检和经授权的本机配置。历史视图和审核入口还依赖 SHA 校验绑定的 `data/D3_RUN_RESULT.json`、会话报告与账本。相关输入由操作者从自己的受控环境提供。缺少固定资产或指纹不匹配时，入口会拒绝进入对应流程。

`deployment/` 提供回环监听的单机演示配置，可先静态核对 Compose。初始化数据库、接入实际采集与复现旧冻结资产仍需在独立环境验证。见 [部署模板](../deployment/README.md)。
