# OpenCEM 光伏数据实验

离线工具使用 OpenCEM v1.0.0 正式发布的 SQLite 数据，读取光伏、储能、负荷和设备状态等时间序列，映射到 EdgeGuard 的 D2 规则和 D3 事件桥。实测停更与人为注入的样本分别标记。注入仅修改离线构造的输入，记录注入方法和时间窗，不向设备发送控制命令。

数据来自香港中文大学（深圳）和香港中文大学的 OpenCEM 项目。发布者为 Tinko Sebastian Bartels、Ruixiang Wu、Xinyu Lu、Yikai Lu、Fanzeng Xia、Haoxiang Yang、Yue Chen 和 Tongxin Li。正式版本的 SQLite 数据、图像、文档和发布清单遵循 CC BY 4.0，作者支持包中的工具代码另有 MIT 许可。EdgeGuard 只发布自己的适配与实验入口。见 [发布记录和原始下载](https://zenodo.org/records/21436223)、[作者仓库](https://github.com/OpenCEM-platform/opencem-dataset) 与 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。

## 重放和留出验证

在 EdgeGuard 源码目录中，用 Python 3.14 运行。将 `opencem-v1.0.0.sqlite.zst` 下载到源码树外的目录，并核对发布版文件的 SHA-256：

```text
8e38f98209029367a3775799ee9a7c0757cc7e8f2742e4df4eccc45dd4b27517
```

以下示例从源码根目录运行，假设压缩文件位于上级目录。输出目录须是新的，临时解压需要约 4.44 GB 空间。

```bash
python3 -B tools/opencem/replay.py \
  --archive ../opencem-v1.0.0.sqlite.zst \
  --out ../edgeguard-opencem-december
python3 -B tools/opencem/validate_pv.py \
  --archive ../opencem-v1.0.0.sqlite.zst \
  --out ../edgeguard-opencem-january
```

结果区分真实观测、合成注入和规则输出。公开数据缺少项目现场协议链的所有证据，真实缺口仅用于数据质量筛查。模型和人工审核也有各自的验证范围。更多来源见 [第三方署名](../THIRD_PARTY_NOTICES.md)。
