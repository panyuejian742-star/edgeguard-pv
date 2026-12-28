# 源码检查

GitHub Actions 的工作流定义在 `.github/workflows/edgeguard-quality.yml`，使用只读仓库权限，官方 Actions 固定到完整提交。

| 作业 | 验证内容 |
| --- | --- |
| `source-integrity` | 源码目录、基线清单、四项源码指纹及一项网关补丁指纹、必要测试、许可证和署名文件、Python 与 JavaScript 语法、明显凭据与私人目录模式、差异空白 |
| `isolated-tests (3.12)` | 导出当前提交后校验完整文件清单并运行全部隔离测试 |
| `isolated-tests (3.14)` | 使用 Python 3.14 运行相同的检查 |

在 Linux 或 WSL 的 Git 工作副本中，从根目录运行：

```bash
python3 -B scripts/ci/preflight.py
node --check stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/assets/app.js
python3 -B scripts/ci/isolated.py --out ../edgeguard-verification
```

输出目录须位于工作副本外。隔离入口用 `git archive` 导出当前提交，生成文件清单，调用 `tools/verify_delivery.py`，并保存测试结果与源码指纹。隔离测试的交付基线是 61 项，新增测试会被自动发现。网关补丁以文本存放，五组网关测试须按[补丁说明](../gateway/README.md)单独运行。云端不上传测试产物。

这些检查覆盖临时 SQLite、合成场景和被替代的外部接口。实物设备、真实平台数据、用户审核决定和完整冷安装分别由对应环境验收。有限模式扫描是公开版本隐私检查的一部分。
