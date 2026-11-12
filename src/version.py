"""版本与规则集版本。

为什么单独一个文件：报告要能回答"这份报告是哪一版工具、哪一版规则出的"。
规则集改动（新增/删除规则、改默认档位）必须同步 `RULESET_VERSION`——
`tests/test_provenance.py` 用规则集指纹钉住这件事：指纹变了而版本号没变，用例直接红。
"""

__version__ = "1.7.4"

# 1.7.4（结档版）：**分析行为零变化**，只新增工具与交付材料——
#   ① tools/unit_audit.py 口径巡检工具（防"字符当字节"第五次复发）+ 8 条用例
#   ② docs/客户交付/ 授权书模板 + 客户版说明（对外交付用）
#   ③ capture_direct.py `--proxy` 接受 `http://host:port`（原先只认 host:port，实测崩）
#   ④ data/演练-20261112（3 站点演练语料，用于验证"抓包→报告→交付"链路）
# 规则集仍是 2026.16：规则表没动、判据没动、同一份报文得同一结论。

# 1.7.3（4.1 批：单位错治理）：修 4 处「字符长度 当 字节量」——
#   ① `_body_end_cause` / `_declared_body_end`（截断误报 175 → 88）
#   ② `_consume_chunked_text` 按字符前进（chunk 尺寸是字节；误报 15 → 0）
#   ③ `_encode_canonical` 编回换编码（UTF-8 的 ° 被压成 B0；10 份正文补齐）
#   ④ `find_response_offset` 的「剩余 N 字节」报的是字符数（18 报成 6）
# 这些都是**判定边界**变化：正文完整性从"假截断"变"真完整"，41 份输入的
# header.cache-on-sensitive 由 skipped 变为实际判定 —— 所以规则集随之 bump。

# 1.7.2：N4（文档数字改由 tools/gen_doc_numbers.py 生成）+ N5（3.0 系 26 份文档加「历史口径」标注），
# 并把站点上「91 份真实抓包」更正为「25 份真实站点抓包；连同 ZAP 与构造样本，全部语料共 128 份」。
# **这不是判据变化**：分析行为一行没改，规则表没动，所以 RULESET_VERSION 留在 2026.15。

# 规则集版本：任何影响判定结果的改动（增删规则、改 default_level、改判据）都要 bump。
RULESET_VERSION = "2026.16"
# 2026.16（4.1 批）：正文边界与编码往返的四处单位错修复后，原先被误判成
# 「正文截断」的输入（门禁口径 532 份里 91 → 76）重新进入判定；
# `header.cache-on-sensitive` 那 41 份的 coverage 从 skipped 变成 clean/hit。
# 规则表未增删，但**同一份报文可能得出不同结论**，按 §规则集口径必须 bump。
#
# 1.7.1：N10 修正（截断头块不再按「服务器没发」判）——判据变了，规则集随之 2026.15。

#
# 2026.15（N10）：头部块未以空行结束（抓包在头部中途截断）时，header.* / cookie.*
# 整族改记 skipped —— 此前会按「缺头」判 hit，等于拿"没抓到"当"服务器没发"。
# 事实由 loader 以 exchange.unterminated_headers 交回（结构化事实，不从 notes 文案反推）。
#
# 2026.14 的触发原因（**规则表未变**，变的是判据与判定边界）：
#   ① 2BOT-2：畸形 Cookie 属性（`=HttpOnly`、`="HttpOnly Secure"`）不再判 hit，
#      改记 skipped 并抑制该条 finding —— 同一份报文，结论会变；
#   ② 195daa4：证据定位收紧到「本事务」，跨事务证据不再算通过。
# 注：`tests/ruleset_fingerprint.txt` 的指纹只钉「rule_id=default_level」这张表
# （本次未变，仍为 f9a560f92842d454），**钉不住调度/判据分支**——2026.13 → 2026.14
# 是人工判断出来的，不是它发现的。
#
# 2026-11-08 起补了第二道守卫：`tests/test_ruleset_criteria.py`
# （`tools/ruleset_criteria.py`）——在 data/real + data/criteria 两批语料上跑一遍，
# 取「每条规则的结论」算行为指纹，并单列规则表指纹。判据一变它就红。
# 实测它能抓到 87107f9（声明 2026.13）→ 现在 之间的判据漂移，包括
# `cookie.missing-httponly: hit → skipped` 这一类旧指纹完全看不见的变化。
