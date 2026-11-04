# data/v16-mustfix —— must-fix 档的可达性样本

这两份是**受控构造**，不是真实站点抓包，所以放在独立目录，不进 `data/real`
（那三批语料是对外样例与站点数字的来源，改动会牵动报告/交付件/站点三处）。

用途：`header.cors-reflect-origin` 与 `request.cookie-over-http` 是 34 条规则里
仅存的 4 条静态 `must-fix` 之二，而三批语料对它们零命中 —— 于是
「must-fix 只在 E1/E2 成立」这条不变量**没有实例可检验**（空过）。

有了这两份，`tests/test_v16_mustfix_reachable.py` 才能同时证明：
1. must-fix 这一档在本工具里**确实可达**（不是一个永远显示 0 的计数器）；
2. 产生 must-fix 的证据是 **E1**（逐字可在输入文件里搜到）。
