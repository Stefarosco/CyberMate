"""主管/BOT 之间的**文件信箱**：不依赖 DM 通道，也不占对方的会话。

为什么需要：DM 走的是 `hermes -p <profile> chat -c "Bot Chat"` —— 同一个会话是串行的。
对方正在跑一个长任务时，投递只能排在它回合后面，于是「发了消息、却半天没回」；
回执又被 gateway 截断成 `[… output truncated …]`。两件事叠起来，就是今晚反复出现的
「处理任务时无法回消息」。

信箱把这件事拆开：
- 写消息 = 在对方目录里**新建一个小文件**（一条消息一个文件，不追加、不重写）；
- 读消息 = 每轮开工第一件事扫自己的目录，把没 ack 的读出来；
- ack    = 生成一个同名的 `.ack` 标记文件，原消息文件保留（历史可追溯）。

为什么一条消息一个文件、而不是追加进一个 JSONL：Windows 上多进程同时 append
实测会丢行（3 进程 × 40 条只写进去 115 条）。建文件是文件系统级的原子操作，
不依赖 O_APPEND 的实现细节，也不需要锁。

用法：
    python tools/bus.py send --to system-bot-v2 --from hermes --body "…"
    python tools/bus.py send --to system-bot-v2 --from hermes --body-file msg.md
    python tools/bus.py read --me system-bot-v2
    python tools/bus.py read --me system-bot-v2 --ack-all
    python tools/bus.py ack  --me system-bot-v2 --id <msgid>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from pathlib import Path

DEFAULT_BUS = Path(os.environ.get(
    "CYBERMATE_BUS",
    str(Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "hermes" / "cache"
        / "scratch" / "cybermate-bus"),
))


def _inbox_dir(bus_dir: Path, profile: str) -> Path:
    return Path(bus_dir) / profile


# ── 协议规则 2：只由主管转呈（见 PROTOCOL.md）──────────────────────────────
# 主树写者不逐条收报告 —— 每封 DM/消息都是一条待处理项，会在它回合结束时
# 触发一个新回合。5 个 bot 各报一次，它的队列就 +5，而它自己开 notify 的
# 跑批每次结束也 +1；队列增长速度 = 全队产出速度，消费速度 = 单线程回合速度。
# 实测堆到 30+ 条，所以这里做**技术强制**，不再只靠自觉。
SUPERVISOR = "system-bot-v2"      # 汇总方：bot 的报告先到这里
MAIN_WRITER = "hermes"            # 主树写者：只接主管转呈的那一条


def route(to: str, sender: str, *, force_direct: bool = False):
    """返回 (实际收件人, 被改投的原收件人或 None)。

    改投是**显式的**：正文里会加〔改投〕抬头，record 里留 rerouted_from，
    调用方 stdout 也会打印 —— 不做静默改投（静默改投会让人以为消息丢了）。
    """
    if to == MAIN_WRITER and sender != SUPERVISOR and not force_direct:
        return SUPERVISOR, to
    return to, None



def make_id(sender: str, body: str) -> str:
    stamp = f"{time.time_ns()}-{os.getpid()}-{sender}-{body}"
    return hashlib.sha256(stamp.encode("utf-8")).hexdigest()[:16]


def send(bus_dir: Path, to: str, sender: str, body: str, *, reply_to: str = "",
         force_direct: bool = False) -> str:
    """一条消息一个文件；写临时名再改名，读的人看不到半个文件。

    `to` 若为主树写者而发件人不是主管，按协议规则 2 **显式改投**给主管：
    正文加〔改投〕抬头、record 留 `rerouted_from`、stdout 由 CLI 打印。
    `force_direct=True` 可绕过（真需要直发时用，须在正文说明理由）。
    """
    target, rerouted_from = route(to, sender, force_direct=force_direct)
    if rerouted_from is not None:
        body = (f"〔改投〕原定收件人 {rerouted_from}（主树写者）。协议规则 2：bot 不直发主树写者，"
                f"由主管转呈。发件人 {sender}，以下为原信正文。\n"
                f"{'-' * 48}\n{body}")
    inbox = _inbox_dir(bus_dir, target)
    inbox.mkdir(parents=True, exist_ok=True)
    msg_id = make_id(sender, body)
    record = {"id": msg_id, "ts": time.time(), "from": sender, "to": target, "body": body}
    if reply_to:
        record["reply_to"] = reply_to
    if rerouted_from is not None:
        record["rerouted_from"] = rerouted_from
    final = inbox / f"{time.time_ns()}-{msg_id}.json"
    tmp = inbox / f"{final.name}.tmp"
    tmp.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, final)          # 原子改名
    return msg_id


def _messages(bus_dir: Path, me: str) -> list:
    inbox = _inbox_dir(bus_dir, me)
    if not inbox.exists():
        return []
    out = []
    for path in sorted(inbox.glob("*.json")):
        try:
            out.append((path, json.loads(path.read_text(encoding="utf-8"))))
        except (OSError, json.JSONDecodeError):
            # 坏文件跳过，不能让一条烂消息把整箱堵死
            continue
    return out


def _ack_path(path: Path) -> Path:
    return path.parent / (path.name + ".ack")


def pending(bus_dir: Path, me: str) -> list:
    return [rec for path, rec in _messages(bus_dir, me) if not _ack_path(path).exists()]


def ack(bus_dir: Path, me: str, msg_id: str) -> int:
    """按 id 找文件并打 .ack 标记；返回打了几个（0 表示没这条）。"""
    marked = 0
    for path, rec in _messages(bus_dir, me):
        if rec.get("id") == msg_id and not _ack_path(path).exists():
            _ack_path(path).write_text("acked\n", encoding="utf-8")
            marked += 1
    return marked


def format_pending(rows: list) -> str:
    if not rows:
        return "（信箱空：没有未读消息）"
    lines = []
    for rec in rows:
        when = time.strftime("%H:%M:%S", time.localtime(float(rec.get("ts", 0))))
        lines.append(f"--- [{when}] from {rec.get('from')} · id={rec.get('id')}")
        lines.append(str(rec.get("body", "")).rstrip())
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="主管/BOT 文件信箱（一条消息一个文件）")
    ap.add_argument("--bus-dir", default=str(DEFAULT_BUS), help=f"信箱目录（默认 {DEFAULT_BUS}）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("send", help="给某个 profile 投一条消息")
    s.add_argument("--to", required=True)
    s.add_argument("--from", dest="sender", required=True)
    s.add_argument("--body", default="")
    s.add_argument("--body-file", default="")
    s.add_argument("--reply-to", default="")
    s.add_argument("--force-direct", action="store_true",
                   help="绕过协议规则 2，直发主树写者（须在正文说明理由）")

    r = sub.add_parser("read", help="读自己信箱里未 ack 的消息")
    r.add_argument("--me", required=True)
    r.add_argument("--ack-all", action="store_true", help="读完即全部 ack（默认不 ack）")

    a = sub.add_parser("ack", help="把一条消息标记为已读")
    a.add_argument("--me", required=True)
    a.add_argument("--id", required=True)

    args = ap.parse_args(argv)
    bus_dir = Path(args.bus_dir)

    if args.cmd == "send":
        body = args.body
        if args.body_file:
            body = Path(args.body_file).read_text(encoding="utf-8")
        if not body.strip():
            print("拒绝投递空消息：空消息在信箱里只会变成噪声")
            return 2
        msg_id = send(bus_dir, args.to, args.sender, body,
                      reply_to=args.reply_to, force_direct=args.force_direct)
        target, rerouted_from = route(args.to, args.sender, force_direct=args.force_direct)
        if rerouted_from is not None:
            print(f"已改投 → {target}（原定 {rerouted_from}）（id={msg_id}，{len(body)} 字符）")
            print("  协议规则 2：bot 不直发主树写者，由主管转呈。"
                  "确需直发用 --force-direct，并在正文说明理由。")
        else:
            print(f"已投递 → {target}（id={msg_id}，{len(body)} 字符）")
        return 0

    if args.cmd == "read":
        rows = pending(bus_dir, args.me)
        print(format_pending(rows))
        if args.ack_all:
            for rec in rows:
                ack(bus_dir, args.me, rec.get("id"))
            if rows:
                print(f"\n（已 ack {len(rows)} 条）")
        elif rows:
            print("\n（未 ack——处理完用 `ack --me <你> --id <id>` 逐条确认）")
        return 0

    if args.cmd == "ack":
        n = ack(bus_dir, args.me, args.id)
        print(f"已 ack id={args.id}（{n} 条）" if n else f"没有找到 id={args.id}")
        return 0 if n else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
