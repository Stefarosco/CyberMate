# 商品配图（9 张）

从 `样例报告-匿名.html` 整页截图后按 1080×1400 切分，跳过空白页。

| 文件 | 大致内容 |
|---|---|
| 01.png | 报告抬头 + 结论句（几条要立刻动手） |
| 02.png | 「现在就要动手」节的开头 + 前两条 |
| 03.png | 逐条详情的「改什么 / 怎么验证 / 不改会怎样」 |
| 04.png | 可选加固节 + 「输入明细」开头（**这张最能体现“证据可复核”**） |
| 05–09.png | 各条 finding 详情、聚合表、能力边界 |

## 当前是深色主题

报告 CSS 声明的是 `color-scheme: light dark`，截图时浏览器处于深色模式，所以出来是深底。
深色在闲鱼详情页看着高级，但**小红书移动端偏小字**，建议明晚用浅色再出一版。

## 重新生成（浅色）

```bash
# 1) 复制一份并把 color-scheme 固定成 light
python - <<'PY'
import pathlib
src = pathlib.Path("docs/商业/样例/样例报告-匿名.html")
dst = pathlib.Path(os.environ["LOCALAPPDATA"]) / "Temp" / "sample_light.html"
dst.write_text(src.read_text(encoding="utf-8").replace(
    "color-scheme: light dark;", "color-scheme: light only;"), encoding="utf-8")
PY

# 2) 整页截图（Chrome 的 --screenshot 偶尔会静默失败：
#    只要浏览器开着 100+ 进程时就会这样，先关掉一些窗口再跑）
"/c/Program Files/Google/Chrome/Application/chrome.exe" --headless=new \
  --disable-gpu --hide-scrollbars \
  --user-data-dir="$LOCALAPPDATA/Temp/cprof_light" \
  --window-size=1080,12000 \
  --screenshot="$LOCALAPPDATA/Temp/light.png" \
  "file:///$LOCALAPPDATA/Temp/sample_light.html".replace  # 用实际绝对路径

# 3) 切成 1080×1400，跳过空白
python - <<'PY'
from PIL import Image, ImageStat
im = Image.open(os.environ["LOCALAPPDATA"] + "/Temp/light.png").convert("RGB")
w, h = im.size; n = 0
for y in range(0, h, 1400):
    tile = im.crop((0, y, w, min(y+1400, h)))
    if tile.size[1] < 300: break
    if ImageStat.Stat(tile.convert("L")).stddev[0] <= 12: continue   # 空白页跳过
    n += 1; tile.save(f"docs/商业/样例/配图/浅色{n:02d}.png", optimize=True)
print("saved", n)
PY
```

**已知限制**：截图模式依赖本机 Chrome；若 `--screenshot` 不产出文件，先 `tasklist | grep -c chrome` 看进程数，
关掉一些窗口再跑。PDF 那条路（`--print-to-pdf`）没有这个问题，但本机没有 PDF→PNG 的渲染器。
