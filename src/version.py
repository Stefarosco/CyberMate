"""版本与规则集版本。

为什么单独一个文件：报告要能回答"这份报告是哪一版工具、哪一版规则出的"。
规则集改动（新增/删除规则、改默认档位）必须同步 `RULESET_VERSION`——
`tests/test_provenance.py` 用规则集指纹钉住这件事：指纹变了而版本号没变，用例直接红。
"""

__version__ = "1.5.0"

# 规则集版本：任何影响判定结果的改动（增删规则、改 default_level、改判据）都要 bump。
RULESET_VERSION = "2026.12"  # v1.5：新增 header.h2-connection-specific
