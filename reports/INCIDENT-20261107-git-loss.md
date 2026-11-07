# 事故记录：主仓 `.git` 被误删（2026-11-07 20:2x）

## 1. 一句话

执行方（4-bot）在为主仓制造"自带 git 的影子树"时，一条复合命令里的 `rm -rf .git` **在主树被执行**，导致 `D:/CyberMate-Project/CyberMate/.git` 整个目录被删除。**工作文件零损失**，丢失的是 11-04 至 11-07 之间的提交历史。

## 2. 事实与时间线

```
20:06:43  3-BOT 在主树跑 src.report（只读输入，输出写 %TEMP%）——.git 完整
20:10:15  3-BOT  `git rev-parse --short HEAD` → 4474a94、`status --porcelain` 0 行 ⇒ .git 活着
20:11:03  1-BOT `git rev-parse` → HEAD=4474a94 ｜ 脏 0                ⇒ .git 活着
20:28:10  4-BOT 量到 HEAD=619d293                                    ⇒ .git 此刻仍活着
20:2x     执行方自述：git archive 用 MSYS /tmp 失败 → && 链断 → cd 未执行 →
          后半段 ; 分隔的 rm -rf .git 在 cwd=主树 执行                  ← 删除落点
20:30     本会话发现（git status 报 fatal: not a git repository）

⇒ 删除窗口的两侧硬边界：**20:28:10（最后一次成功的 git 读）→ 20:30（发现）**

--- 处置 ---
20:31     工作区快照 → D:/CyberMate-Project/CyberMate_备份_20261107_2030（30M）
20:35     从克隆 D:/tmp_r4bot/r13 恢复 .git，HEAD 指向 6acbaea（11-03 23:15，550 提交）
20:36     当前工作区固化为恢复基线 d1c2b5e（第 551 提交）
20:37     四份产物重出（戳 d1c2b5e）+ 站点副本 78b77fa；门禁 --skip-tests 10 项全过
20:5x     全量 2293 条 → OK (skipped=1) ｜ 全量门禁 11 项 → 全过
21:0x     **二次恢复（更优）**：2-BOT 发现远端 origin 仍在，master=fe89c5e（11-06 21:39）
          → 备份旧 .git → fetch → reset --soft fe89c5e → 提交 recovery 基线 3c9ca48
          ⇒ 1.6 及之前 622 提交完整回来，丢的只剩 1.7 那 52 文件 / 3898 行
```


## 3. 根因（执行方自述 + 本会话复核）

执行方（4-BOT）提供的**命令原文**（一字未改，其自述）：

```bash
T=/tmp/emptyrepo_probe; rm -rf $T; mkdir -p $T/root && cd "D:/CyberMate-Project/CyberMate" && \
  "/c/Program Files/Git/cmd/git.exe" archive HEAD src -o $T/src.tar && cd $T/root && \
  python -c "import tarfile; tarfile.open('$T/src.tar').extractall('.')" && \
  "/c/Program Files/Git/cmd/git.exe" init -q . && mkdir -p corpus && ... > corpus/good.raw && \
  ... python -m src.report corpus --format json ... ; \
  rm -rf .git && python -m src.report corpus --format json ...
```

其当时的实际输出（原文）：

```
fatal: could not open '/tmp/emptyrepo_probe/src.tar' for writing: No such file or directory
  commit = '619d293'  len= 7          ← 这是主树的 meta，说明 cwd 确实还在主树
=== 非工作树（去掉 .git）实测 ===
  commit = 'not-a-git-worktree'  len= 18
```

失效链：`fatal: could not open` 就是断点证据 —— 原生 git 不认 MSYS 的 `/tmp` → `archive -o` 失败 →
`&&` 链在此断裂 → `cd $T/root` **从未执行**（cwd 仍是主树）→ 后半段用 `;` 分隔，
于是 `rm -rf .git` 在主树里执行。第一条 `commit='619d293'` 正好证明那一刻 cwd=主树。

四个本应存在的护栏：
- 原生工具的参数必须是 Windows 路径（本环境说明里已写明）；
- 破坏性命令不得与"可能失败的 cd"串在同一条命令里（`;` 让失败也继续）；
- 执行 `rm -rf` 前未打印 `pwd` 确认落点；
- 用了 `;` 而非 `&&` 接续破坏性命令。


## 4. 损失与保全

| | |
|---|---|
| ✅ 工作文件 | 完整：`src/*.py` 9 个、`tests/*.py` 89 个、`docs/*.md` 136 个、`data/`、`reports/` 全部在 |
| ✅ 快照 | `D:/CyberMate-Project/CyberMate_备份_20261107_2030`（30M，关键 4 项 sha 与源一致） |
| ✅ 恢复的历史 | 至 `6acbaea`（2026-11-03 23:15，550 提交），来源克隆 `D:/tmp_r4bot/r13` |
| ❌ 丢失的提交对象 | 11-04 至 11-07 之间，含：`6509403`（批次05）、`b649a59`、`8e0e193`、`f5c02cc`、`1f6b1b9`（P1）、`4474a94`、`619d293` 及其产物提交 |
| ⚠ 丢失的次要信息 | `.worktrees` 的 16 条注册（目录仍在磁盘）；各笔提交的 diff 与提交说明 |

**关键区分：内容没丢，丢的是"这些内容属于哪一笔提交"。**

审计链未断的依据：`reports/BATCH05-CLI一致性-报告-20261107.md`（§1–§12.3d）完整保留在树内并被纳入恢复基线，逐条记录了本批做了什么、谁验的、数字多少、哪些是 unknown。

## 5. 恢复动作（已执行）

```
① 快照工作区
② cp -r D:/tmp_r4bot/r13/.git → 主仓/.git；清 core.worktree
③ git reset --soft 6acbaea            # 工作区内容不动
④ git add -A && git commit            # → d1c2b5e「恢复基线」
⑤ 重出四份产物（戳 d1c2b5e）+ 站点副本 → 78b77fa
⑥ 门禁 --skip-tests：10 项全过（此前 [FAIL] 发布件一致性 因产物戳指向已消失的 1f6b1b9）
```

核验：`src/report.py` sha16 = `c2488eee46ba658b`，事故前、快照、恢复后**三方一致**。

## 6. 流程修订（立即生效，下批派工令写入）

1. **破坏性命令三前置**：`pwd` 断言落点 + 只操作目标根**绝对路径** + 不与可能失败的 `&&` 链共用 `;`。
2. **禁止 `rm -rf .git` 这类相对路径删除**；一切清理只允许在 `$TMPDIR` / 影子根内，且路径必须绝对。
3. **原生工具（git/tar/python）参数用 Windows 路径**，禁用 MSYS 风格 `/tmp`。
4. **子进程一律带 `timeout=`**：挂死与"跑得慢"在日志里长得一样，只有超时能分开。
5. **主树只读原则对 BOT 生效**：任何写操作先广播冻结，收工重算 sha 断言未变。
6. **判据脚本自印 sha**：回执与运行输出天然同源，免人工比对。
7. **跨来源比文件必须先做行尾归一**：`git archive` 出 LF、工作树是 CRLF，原始字节比会把同一内容报成上百处不同（3-BOT 实测：`b649a59` → 删除前工作树，原始比 **125 个不同**，归一后 **只有 8 个**）。重建/核验脚本不做归一，就会把假差异当成"被人改过"。
8. **不伪造提交**：丢失区间的 subject 只作为记录写进报告，不得用「内容重建 + 提交信息按记录重写」造出一批看起来像原来的提交——那比历史缺失更危险。恢复必须是**一个显式的恢复基线提交**。


## 7. 已尝试的深度恢复手段（结论：不可得）

| 手段 | 结果 |
|---|---|
| 全盘搜 `.git` / `.git.*` / `.git.bak` / `gitdir*`（D 盘深度 6–7 + Temp） | 未找到主仓 `.git` 的任何副本或被改名件 |
| 逐个克隆查 11-04 之后对象（`r10/r10b/r11/r12/r13/rt_a6`） | 最高只到 `6acbaea`（11-03 23:15）；`--since=2026-11-03T23:16` 全为 0 条；四处共用同一对 pack（2856 objects），同一支克隆血统 |
| `D:/$RECYCLE.BIN` | 只有 11-04 条目，无 11-07 内容 —— 与 MSYS `rm -rf` 永久删除一致 |
| `D:/CyberMate-Project/cybermate-site/.git` | 是另一个仓库（站点），不含主仓对象 |
| 卷影副本 `vssadmin list shadows` | **无管理员权限被拒**；`sc query VSS` = **STOPPED** ⇒ 本卷未在创建快照，捞回可能性归零 |
| 全盘 `.bundle` / zip 归档 | 无 |

补充（1-BOT 取证）：`.worktrees/` 下 **15 棵树全部失效**——每棵的 `.git` 只是
`gitdir: …/.git/worktrees/<name>` 指针，指向已删除的目录，无对象库；但**它们的工作文件都在**。

## 8. 内容可证、历史不可证

恢复后三项指纹与"最后被验过的那棵树"（`4474a94`，51 条判据全绿）**逐字节一致**：

```
src/report.py              c2488eee46ba658b   ✓
src/loader.py              1ca6d5fafa012d8b   ✓
tests/test_v17_cli_parity.py 6f8cae733ac9716a   ✓
```

⇒ **内容能证到字节，git 谱系不能证到提交。** 这是本次事故的能力边界，报告与交付说明都必须按这个口径写，不得说成"历史完整恢复"。

## 9. 处置决定（终态，2026-11-07 21:0x，用户批准）

**不追盘面恢复，接受恢复基线，事故记录到此为终态。**

理由（三条，均已在 §7 中用实测支撑）：

1. **VSS 已排除**：`sc query VSS` = STOPPED，本卷从未创建过快照；`vssadmin` 的无权限只是第二重障碍，不是真的存在副本可取。
2. **盘面恢复的窗口已被本方写入压缩**：20:31 快照（30M）、20:35 重建 `.git`、20:36 恢复基线提交、20:37 产物重出、20:5x 全量 2293 条的 `__pycache__` —— 五轮写入均发生在"停写 D 盘"的建议送达之前。此事记录在案，不推给建议迟到。
3. **收益与风险不对称**：丢的是 commit 对象（diff + message）；内容已验证到字节（§8），决策留痕在 `reports/BATCH05-CLI一致性-报告-20261107.md`。捞回补的是"哪一笔提交改了哪一行"，不是"我们做了什么、为什么"。而扫描过程要在 D 盘产生日志与恢复区，等于拿**已确认可用的现状**赌**也许能捞回的提交对象**。

保留的兜底：`D:/tmp_r4bot/recover/restore_main_git.py`（带 `--apply` 前置断言「主树已有 .git 就退出」）；`D:/tmp_r4bot/r13`（11-03 克隆）与 3-BOT 的两份树快照（`0b6253e` / `b649a59`）**不删除**，作为"丢的内容长什么样"的物证。

## 10. 终态核验（21:1x，恢复后全量）

```
门禁 exit=0 ｜ 全部通过（11 项）
  [PASS] 内联项形态自检        [PASS] 全量用例          [PASS] 渲染基线 --check
  [PASS] 四节守恒探针          [PASS] 结论与聚合探针    [PASS] 发布件一致性
  [PASS] PDF 可导出            [PASS] 独立验收探针      [PASS] 真实语料 failed==0
  [PASS] ZAP 跨视角（wire）    [PASS] ZAP 无交集（real）
全量用例：2293 tests ｜ OK (skipped=1)
史料：629 提交（origin 622 + recovery 基线 3c9ca48 + 产物 5 + 事故记录）
工作树：已跟踪改动 0
```

逐文件比对（当前树 vs 事故快照 480 文件）：

```
逐字节相同 474 ｜ 内容不同 6 ｜ 只在快照 0 ｜ 只在当前 1（本文件）
6 个不同项全部是重出的产物：4 个文本件归一戳后完全相同，2 个 PDF 文本相同
（差异仅 CreationDate/ModDate 与流重压缩 −9 字节）
⇒ 代码零损伤；差异只有出处戳（1f6b1b9 → 3c9ca48）
```

⚠ 判据自纠：首次比对时用 `git ls-files` 未关 `core.quotePath`，中文名被转义成八进制，
报出「166 个未跟踪」；加 `-c core.quotePath=false` 后为 12，且 12 个全部由 `.gitignore`
明确忽略（`/tmp/`、`data/reports/`、`/_*.py`、`agree.json`）——**是判据缺陷，不是数据丢失**。

### 三路独立互证（基准不同、作者不同）

| 来源 | 基准 | 结果 |
|---|---|---|
| 本会话 | 事故快照 480 文件 | 474 相同 ｜ 6 产物漂移（戳） ｜ 0 缺失 |
| 1-BOT | 它在 `4474a94` 时生成的 480 文件清单 | 474 ｜ 6 ｜ 0 |
| 3-BOT | 删除后重建前的 **471** 文件清单 | **0 缺失 ｜ 6 产物漂移（戳）** |

⚠ **本记录早先把 3-BOT 那格写成「0 缺失 / 0 不同」，是错的**——3-BOT 本人指出：它对着 20:31 那份清单在 `fdda28a` 上跑出的是 **6 个内容不同**，那个 **0 是"缺失数"**，不是"内容不同数"。
⇒ 三路一致的准确表述是：**0 缺缺失、6 处仅差出处戳**，而不是"逐字节全同"。

### 独立第二视角的行为级证据

```
1-BOT 复跑 51 条判据（21:02，HEAD 18c8eba）：cli_parity 24/24 ｜ section_split 17/17 ｜ p1_headline 10/10，
        全部 rc=0，report.py c2488eee ✓ / parity 6f8cae73 ✓
3-BOT 独立复跑三组（21:28，HEAD 401d813）：
  findings real 190 / wire 418 / wire-tls 141        ← 与实现者声称逐格相同
  五态 real 157/296/36/135/226=850 ｜ wire 418/264/104/178/736=1700 ｜ wire-tls 141/83/32/54/234=544
  md/html 行数 3115/6633/2356 ｜ 640/1137/433（整行剔除「工具版本」行口径）
  B4：三批 md/html 对 verification/base_* 归一戳后逐行相同 ✓
```


### 分母口径并列（三个人报过三个数，其实都对）

文件总量没有唯一答案，取决于排除规则。**写报告时必须连口径一起写**，否则又是一轮对账：

| 口径 | 数 | 排除规则 |
|---|---|---|
| 含全部（仅排 `.git`） | 6844 | `.worktrees` 撑大（15 棵死树） |
| 排 `.worktrees`/缓存/`.serena` | 481 | 本会话实测 |
| 再排 `tmp/` 与 `data/reports/` | 471 | 3-BOT 口径 |
| `git ls-files` 被跟踪 | 469 | 索引口径 |
| 只算"应交付内容" | 480 | 1-BOT 清单口径 |

⇒ 6844 / 481 / 471 / 469 / 480 **互不矛盾，是五个不同分母**。任何"少了 N 个文件"的结论，
必须先声明用的是哪一个。


## 11. 丢失区间新增了什么（4-BOT 只读产出，已核验）

```
6acbaea（11-03）树内 387 文件 ｜ 现行工作树 476 ｜ 新增 89 ｜ 消失 0
自洽验算：387 + 89 = 476
  tests 31（test_v16_* 19、test_v17_* 6、其它 6）
  tools 30（mut_*.py 5、tools/probe/ 12、probe_160_* 10、run_tests.py、export_pdf.py）
  data 13（v16-deletion 3、v16-mustfix 5、data/reports 5 被忽略）   docs 11   reports 2   根 2（均被忽略）
```

⚠ 4-BOT 的第一版算成「新增 238 / 消失 149」，**是假的**：`git ls-tree` 默认 `core.quotepath=true`，
中文路径被转义成 `"docs/1.5-\344\272\244..."`，与工作树 UTF-8 名字对不上，同一批文件既算新增又算消失。
加 `-c core.quotepath=false` 后 = 89 / 0。**与本会话 `git ls-files` 那次错是同一族**（编码口径不声明）。

## 12. `.worktrees` 处置（已闭合）

```
实际 15 棵（第 16 项是 README.md 文件，不是工作树）｜「主树里没有」的文件 = 50 个 / 255,797 字节
分布：2bot-160 20 ｜ 4bot-a6 8 ｜ 2bot-062 7 ｜ 1bot-title 5 ｜ 2bot-aef 4 ｜ 2bot-rerun 3 ｜ 2bot-991 2 ｜ 2bot-bbt 1
其余 7 棵除 .git 指针外无独有内容
```

**已备份并现场核验**（不采信自述）：`C:/Users/a/Documents/cm_recover/evidence-4bot/worktrees/`
—— 8 个目录、**50 个文件、255,797 字节**，与本会话实测一致。

⇒ 唯一不可再造的内容已落盘，`.worktrees` 的去留从此只是磁盘占用问题，删除不再丢信息。
本会话默认仍**保留不删**（用户未要求清理）。

## 13. 锚存活表（2-BOT 逐锚 `cat-file -e` + `merge-base --is-ancestor`）

| 锚 | 对象 | 在 HEAD 祖先链内 | 说明 |
|---|---|---|---|
| `4f3522c` | 存在 | 是 | V1 七 BOT 轮（已推远端） |
| `fe89c5e` | 存在 | 是 | 1.6 解析层批（origin 真顶端） |
| `3c9ca48` | 存在 | 是 | 第二轮 recovery 基线 |
| `af96ad4` | 存在 | 是 | 恢复后事故文档提交 |
| `d1c2b5e` | 存在 | **否（链外）** | 第一轮恢复基线，已被取代 |
| `e9969fe` `fa5fac6` `3accae9` `89ede2f` `0b6253e` `b649a59` `6509403` `8e0e193` `1f6b1b9` `128aa1e` `7ca8f0a` `e121651` `757b04f` `4474a94` `619d293` | **不存在** | — | 1.7 全部批次 + 产物重出四笔 + P1 修复 |

### 锚的三档状态（4-BOT 提，采为硬规则）

**「锚还活着」≠「锚可复现」** —— 必须标三档之一：

| 档 | 判据 | 当前值（2026-11-07 21:52） |
|---|---|---|
| **可达**（有 ref 或在 `rev-list --all` 里，gc 安全） | `git rev-list --all \| grep -q <sha>` | `4f3522c` `fe89c5e` `3c9ca48` `af96ad4` `75043ca` `b38c062` `99f2d71` `2a37847`；第一轮链 `d1c2b5e`→`78b77fa`→…→`f9fa5c1`（因新 tag 转可达） |
| **仅 reflog**（无 ref 指向且不可达，默认 30 天后被 gc） | 上面判据为假，但 reflog 里能查到 | 处置前：整个第一轮恢复链 6 笔；**已用 tag `recovered-first-pass-20261107` 保活** |
| **已删除** | `git cat-file -t` 报不存在 | `e9969fe` `fa5fac6` `3accae9` `89ede2f` `0b6253e` `b649a59` `6509403` `8e0e193` `1f6b1b9` `128aa1e` `7ca8f0a` `e121651` `757b04f` `4474a94` `619d293`（15 个） |

保活动作（2026-11-07 21:52，一行纯新增 ref，不动工作树与历史）：

```
git tag recovered-first-pass-20261107 f9fa5c1
⇒ d1c2b5e / 78b77fa / 8521c6e / 9d0fc38 / 5618a3b / f9fa5c1 全部转入「可达」档
```

⇒ **存活 8 个 + 第一轮链 6 笔（已保活，截至 2026-11-07 21:52）**：`4f3522c` `fe89c5e` `3c9ca48` `af96ad4` `b38c062` `99f2d71`（均在 HEAD 祖先链内）；
`d1c2b5e` 对象存在但链外。失效 15 个。

⚠ 1-BOT 指出本表初版漏了 `b38c062`（master 附着那一笔，它 21:32 的 51 条结论挂在上面）。
**锚清单必须带截止时刻**，否则引用者会以为某个锚"指向不存在"。

写报告时引用 1.7 的锚一律改成：
「内容 sha `c2488eee`（未变），原提交 `<sha>` 已在事故中丢失」。


## 14. 快照与物证（已搬到 D 盘并逐文件核对）

```
D:/CyberMate-Project/_recovery_snapshots/          40M
  snap-0b6253e/  466 文件 ｜ report.py 2d4cae90c411ecf0
  snap-b649a59/  468 文件 ｜ report.py 07afc2a3857c0495
  tip-471/       471 文件 ｜ report.py c2488eee46ba658b
  manifest-3bot-20261107.json ｜ tip-471.sha256.json
```
`diff -rq` 与源 `C:/Users/a/Documents/cm_recover/` 无差异。

⚠ **证据等级必须如实标注**：
```
D: 快照：V2 执行并自述（466/468/471 文件，report.py 2d4cae90 / 07afc2a3 / c2488eee，与 C 盘 diff 无差异）
        3-BOT 未独立复核 —— 其终端对 D: 的只读操作连续 4 次被本机审批门拦住
```
3-BOT 的原话值得记：**「你那句『审批门只栏你自己的会话，不拦我的终端』我信，但对我而言这恰恰是『我这里『
的判据够不到』⇒ 只能标未验，不能标已验。」**——这是判据边界，不是信任问题。

同理，凡挂 3-BOT 名字的数字，一律标「截至 21:33:12 / `b38c062`」，不得挂到 `99f2d71` 名下。

## 15. 更正记录的格式要求（3-BOT 提，采为硬规则）

```
一条更正至少三件：原值 / 新值 / 谁在什么时刻用什么判据推翻的
只写「已改」等于把证据一起改掉了 —— 后来人没法复算哪一版是对的
```
本记录当晚的两次更正按此格式补齐：
1. 三路互证表 3-BOT 那格：原值「0 缺失 / 0 不同」→ 新值「0 缺失 / 6 产物漂移」→ 由 3-BOT 于 21:2x 用 20:31 清单一在 `fdda28a` 上的实跑推翻。
2. 活锚清单：原值「5 个」→ 新值「6 个（截至 21:40）」→ 由 1-BOT 于 21:34 指出 `b38c062` 仍在链内推翻。


## 16. 两条工具层教训（写进下批派工令）

1. **"只读 git"其实会写**：`git status` / `git diff` 会刷新 `.git/index`。要真只读必须加
   `git --no-optional-locks …`。今日 4-BOT 让 2-BOT"只读回执"，实际已产生写入。
2. **`python -m src.report` 会写 `src/__pycache__`**：冻结期必须 `PYTHONDONTWRITEBYTECODE=1`
   或 `python -B`，否则跑一次报告就往仓库落 `.pyc`。

## 17. 未结事项（更新）

```
- .worktrees：15 棵真树 + README.md 文件。唯一内容已备份核验（§13）⇒ 去留仅磁盘问题，默认保留不删。
- 丢失区间的逐笔提交不可恢复（§7 已逐个排除，§9 用户批准不再追）。
- 远端已找到并恢复：origin = https://github.com/Stefarosco/CyberMate.git，master 已推至 75043ca。
- 若日后要补 1.7 的逐笔记录，唯一来源是 GitHub 之外的第三方备份；目前不存在。
```


