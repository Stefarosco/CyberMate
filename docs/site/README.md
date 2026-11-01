# 发布说明（你自己操作，大约 5 分钟）

这个目录就是"服务页"的全部内容，**两个文件，没有构建步骤**：

```
docs/site/
├── index.html          ← 服务说明页
└── 样例交付件.pdf       ← 遮罩后的样例报告（客户点按钮就能看）
```

## 发布前只改一处

`index.html` 里搜 `你的邮箱@example.com`，换成你的真实邮箱（两处：按钮 + 底部提示）。

## 方式一：GitHub Pages（免费，推荐）

```
1. 打开 https://github.com/Stefarosco/deepseek-PPT- 之外的任意仓库，或新建一个
   （建议新建：仓库名 warm-tip 之类，Public）
2. 把 docs/site/ 里的两个文件上传到仓库根目录
   —— 网页上点 "Add file → Upload files" 拖进去即可，不用命令行
3. 进 Settings → Pages
   Source 选 "Deploy from a branch"
   Branch 选 main / 目录选 / (root) → Save
4. 等 1–2 分钟，页面顶部会出现网址：
   https://Stefarosco.github.io/<仓库名>/
```

**注意**：仓库要 Public，Pages 才能免费用。

## 方式二：自己服务器 / 对象存储

把两个文件传上去就行，**没有任何依赖**（纯静态、无 JS、无外链字体）。

## 发布后自查三条

```
[ ] 手机打开，标题没有换行错乱
[ ] 点"看一份样例交付件（PDF）"能直接打开 PDF
[ ] 页面里的数字和你现在这版工具一致（当前：33 条规则 / 1726 条测试 / 91 份语料）
```

第三条容易被忽略：**页面上的数字写死了**。以后规则数或语料数变了，记得回来改 `index.html`
（搜 `1718` 已被改成 `1726`，改的时候一起搜 `33` 和 `91`）。

## 不建议做的

- 不要在页面上写"保证发现所有问题""100% 覆盖"之类的词——工具本身明确不做这种承诺
- 不要把未遮罩的真实报告放上去（会带出 Cookie 原文）
- 不要把客户的报告（哪怕遮了罩）放到公开仓库

## 已发布

```
https://stefarosco.github.io/cybermate-site/
```

- 仓库：`Stefarosco/cybermate-site`（Public，GitHub Pages，branch `main` / root）
- 更新方式：改完 `docs/site/index.html` 后，复制到那个仓库再 push 即可
  ```bash
  cp docs/site/index.html /path/to/cybermate-site/index.html
  cd /path/to/cybermate-site && git add -A && git commit -m "update" && git push
  ```
- 页面上写死的数字：**33 条规则 / 1736 条测试 / 91 份语料 / 样例 26 页**——规则或语料一变要同时改页面

## 发布必须用脚本（不要手改内容）

```bash
python tools/publish_site.py                      # 先检查：真实邮箱 / 未遮罩凭据 / 页数与 PDF 一致
python tools/publish_site.py --out /path/to/cybermate-site   # 通过后复制
cd /path/to/cybermate-site && git add -A && git commit -m update && git push
```

**为什么**：曾经线上是 `mailto:真实邮箱`、仓库是 `mailto:你的邮箱@example.com`——
因为"发布"是手工替换，两边必然漂移。现在发布件里**不存在需要替换的占位符**：
联系方式指向 GitHub 主页，不写个人邮箱。

`tests/test_site_consistency.py` 里有两条守卫：发布件不得含真实邮箱、发布脚本必须先检查再复制。
