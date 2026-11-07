# `tools/probe/` —— 对外可复现的探针

这些脚本回答的是**「凭什么信这个结论」**：每一条都能在本地搭一个真仓库、真跑一遍，
用退出码说话。它们**不是** CI 用例——CI 跑 `tests/`。这里是出问题时给人手工复现用的。

来源：1 BOT 在 `.worktrees/1bot-a6/probe/` 里写的 14 个脚本，收进主树时只收了下面 11 个。
三个没收：

| 没收的 | 原因 |
|---|---|
| `check_no_bare_git.py` | 判据已并入 `tests/test_no_bare_git.py`（含模块级别名）；留两份就是两个出处 |
| `eol_pin_invariance.py` | 结论已撤回（构造偏置），被 `_v2` 取代 |
| `fix_git_aliases.py` | 一次性改写脚本，会改源文件；发布目录里不该放能改自己的东西 |

## 约定

- 一律 `python tools/probe/<名字>.py`，**在仓库根目录跑**。
- 退出码只认三个：`0` 判据成立 ｜ `1` 判据被反驳（回归） ｜ `3` 判不出（本机没有能跑的 git）。
  **`3` 不是通过**——它表示这份探针在这个环境里什么都没证明。
- 探针都在 `%TEMP%` 下建实验目录，**不会自动删**（方便你事后进现场看）；
  输出末尾会打印路径与清理命令。用完自己删。

## 目录

| 探针 | 回答什么问题 | 0 / 1 / 3 | 对应的 CI 用例 |
|---|---|---|---|
| `_gitbin.py` | 公共：统一走 `gitinfo.git_bin()`，拿不到就 exit 3 | — | — |
| `porcelain_z_rename.py` | `-z` 下重命名只算**一条** dirty，不许出现无状态前缀的裸路径 | 通过 / 回归 / 判不出 | `test_v15_anchor_evidence.TestRenameEntriesAreOneThing` |
| `porcelain_xy_shapes.py` | XY 位七种形态（MM/AM/AD/UU/AA/UD…）下「谁在判脏」 | 判据成立 / 有形态反驳 | `test_v15_line_wrap`、`anchor` 相关 |
| `attack_submodule_ignore.py` | `diff.ignoreSubmodules=all` 能骗裸 `status`，能不能骗我们 | 洞在但没被骗 / **被骗（回归）** / 连洞都不在 | `088a490` 的用例 |
| `attack_submodule_three_layers.py` | 三层压制（`submodule.<n>.ignore` / `.gitmodules` / `diff.ignoreSubmodules`）各自被骗情况 | 一层都没骗过 / 至少一层骗过 / 现场搭不起 | `test_v15_anchor_evidence` 三子场景 |
| `exclude_source_probe.py` | 「谁忽略了这个文件」是否精确到 `文件:行号`（三个现场） | 三个都一致 / 有误指控 | `test_v15_anchor_evidence` 嵌套 `.gitignore` |
| `eol_pin_replay.py` | 那一夜的三行结论逐字复跑 | 见输出 | — |
| `eol_pin_refresh_probe.py` | `status` 自己会不会做行尾归一？`refresh` 有没有关系？ | 见输出 | `test_v15_eol_pin` |
| `eol_pin_invariance_v2.py` | `_eol_pin` 会不会改变 `anchor_report` 的输出 | 见输出 | `test_v15_eol_pin` |
| `eol_pin_pivot.py` | CRLF 是 `git checkout` 写出来的，还是 Python 直接写出来的 | 见输出 | — |
| `eol_shapes_end2end.py` | 两种行尾形态下端到端判决（含 pin 的实际取值） | 见输出 | — |

## 已知未解（写在这里，别当成"没问题"）

`_eol_pin` 的残余：**LF 占多数或平票的仓库仍可能假红**
（`eol_pin_pivot.py` 的 C 现场：`_eol_pin=false` 时 `anchor.dirty=' M a.txt'`）。

- 为什么没修：判据是从 `git ls-files --eol` 的统计里推的，遇到多数派不明确时没有
  "正确答案"可对；两遍 status 取交集只是把猜的位置挪了个地方，成本翻倍、结论仍不可证。
- 为什么可以接受：**假红是保守方向的错**——它说"可能有改动"，不会把真改动说成干净。
  真正危险的方向（脏说成干净）由 `[UNTRACKED]` / 三层子模块开关 / 门禁三态各自把关。
- 遇到时的处置：先看 `anchor.dirty` 里的文件是不是纯行尾差异（`git diff` 空、`git status` 有），
  是就按"环境差异"记一笔，不要据此改代码。
