#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pktspy 控制面板

给 pktspy.dll 用的图形前端：
  · 选进程 → 注入 / 看状态
  · 表格编辑滤镜（写 filters.ini，DLL 1 秒内自动重载，不用重启游戏）
  · 实时看解密后的封包（tail pktspy.log）
  · 手动伪造下发：改 JSON → 自动加密 → 丢进 queue 目录 → DLL 用游戏自己的 socket 发出去

依赖：Python 3 + tkinter；同目录 pktspy.dll / injector.exe
加解密复用 ..\\war3pkt.py
"""

import os
import sys
import json
import time
import subprocess
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

HERE = os.path.dirname(os.path.abspath(__file__))
PARENT = os.path.dirname(HERE)
sys.path.insert(0, PARENT)
import war3pkt as W

def _pick_dll():
    """自动挑最新的 pktspy*.dll，避免面板一直注入老版本"""
    import glob
    cands = sorted(glob.glob(os.path.join(HERE, "pktspy*.dll")), key=os.path.getmtime, reverse=True)
    return cands[0] if cands else os.path.join(HERE, "pktspy.dll")

DLL = _pick_dll()
INJ = os.path.join(HERE, "injector.exe")
INI = os.path.join(HERE, "filters.ini")
LOG = os.path.join(HERE, "pktspy.log")
QUEUE = os.path.join(HERE, "queue")
MONO = ("Consolas", 10)

DIRS = ["both", "send", "recv"]
ACTS = ["log", "block", "modify", "inject", "setnum"]


# ---------------------------------------------------------------- INI 读写
_MAIN_KEEP = {}


def _sections():
    """把 INI 拆成 [(段名, [(键, 值), ...]), ...]，保持磁盘上的顺序和原始键名。"""
    secs = []
    if not os.path.exists(INI):
        return secs
    cur = None
    for raw in open(INI, encoding="utf-8", errors="replace").read().splitlines():
        line = raw.strip()
        if not line or line[0] in ";#":
            continue
        if line.startswith("["):
            cur = (line.strip("[]").strip(), [])
            secs.append(cur)
            continue
        if "=" not in line or cur is None:
            continue
        k, v = line.split("=", 1)
        cur[1].append((k.strip(), v.strip()))
    return secs


def read_ini():
    """返回 (capture, rules[])。每条规则额外带 _raw（原始键值对），保存时用来保留未知键。"""
    global _MAIN_KEEP
    capture = 0
    rules = []
    _MAIN_KEEP = {}
    for name, kvs in _sections():
        low = name.lower()
        if low == "main":
            for k, v in kvs:
                if k.lower() == "capture":
                    try:
                        capture = int(v)
                    except Exception:
                        pass
                else:
                    _MAIN_KEEP[k] = v
        elif low[:1] == "r" and low[1:].isdigit():
            d = {"_sec": name, "_raw": list(kvs), "enable": 1, "dir": "both", "action": "log",
                 "match": "", "also": "", "from": "", "to": "", "inject": "", "count": 1}
            for k, v in kvs:
                kl = k.lower()
                if kl == "enable":
                    d["enable"] = 1 if v not in ("0", "", "false") else 0
                elif kl == "count":
                    try:
                        d["count"] = int(v)
                    except Exception:
                        d["count"] = 1
                elif kl in d:
                    d[kl] = v
            rules.append(d)
    return capture, rules


def write_ini(capture, rules):
    """写回规则表。面板管不到的键（[main] 里的 nohook/passive/verify/skip_mod/dedup_ms、
    超出面板行数的 [rN]、规则上的自定义键）一律原样保留，保存动作只改它真正管的那几行。"""
    global _MAIN_KEEP
    disk = _sections()
    main_keep = {}
    extra_secs = []
    for name, kvs in disk:
        low = name.lower()
        if low == "main":
            for k, v in kvs:
                if k.lower() != "capture":
                    main_keep[k] = v
        elif low[:1] == "r" and low[1:].isdigit():
            if int(low[1:]) > len(rules):
                extra_secs.append((name, kvs))
    for k, v in _MAIN_KEEP.items():
        main_keep.setdefault(k, v)

    out = ["; pktspy 规则表（面板保存会自动写这里，DLL 每 1 秒重载）",
           "; dir = both/send/recv   action = log/block/modify/inject/setnum",
           "[main]", "capture=%d" % (1 if capture else 0)]
    for k, v in main_keep.items():
        out.append("%s=%s" % (k, v))
    out.append("")

    known = {"enable", "dir", "action", "match", "also", "from", "to", "count", "inject"}
    for i, r in enumerate(rules, 1):
        act = r.get("action") or "log"
        out.append("[r%d]" % i)
        out.append("enable=%d" % (1 if r.get("enable") else 0))
        out.append("dir=%s" % (r.get("dir") or "both"))
        out.append("action=%s" % act)
        out.append("match=%s" % r.get("match", ""))
        if act in ("modify", "inject") and r.get("also"):
            out.append("also=%s" % r["also"])
        if act == "modify":
            out.append("from=%s" % r.get("from", ""))
            out.append("to=%s" % r.get("to", ""))
        elif act == "setnum":
            out.append("to=%s" % r.get("to", ""))
            out.append("count=%d" % int(r.get("count", 1) or 1))
        elif act == "inject":
            out.append("count=%d" % int(r.get("count", 1) or 1))
            out.append("inject=%s" % r.get("inject", ""))
        for k, v in (r.get("_raw") or []):
            if k.lower() not in known:
                out.append("%s=%s" % (k, v))
        out.append("")

    for name, kvs in extra_secs:
        out.append("[%s]" % name)
        for k, v in kvs:
            out.append("%s=%s" % (k, v))
        out.append("")

    open(INI, "w", encoding="utf-8").write("\n".join(out))


def procs():
    """枚举进程（只取名字含 war3 / game / warcraft 的排前面）。"""
    out = []
    try:
        r = subprocess.run([INJ, "--list"], capture_output=True, text=True, timeout=8)
        for line in r.stdout.splitlines():
            p = line.split()
            if len(p) >= 2 and p[0].isdigit():
                out.append((int(p[0]), p[1]))
    except Exception:
        pass
    key = lambda x: (0 if any(k in x[1].lower() for k in ("war3", "warcraft", "game")) else 1, x[1].lower())
    return sorted(out, key=key)


# ---------------------------------------------------------------- GUI
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("pktspy 控制面板 — war3_data 封包滤镜  [dll: %s]" % os.path.basename(DLL))
        self.geometry("1280x820")
        self.minsize(1080, 700)
        self.capture, self.rules = read_ini()
        self._build()
        self.refresh_procs()
        self._tail_pos = 0
        self._paused = False
        self.after(400, self.tail_tick)

    def _build(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except Exception:
            pass
        st.configure("TLabel", font=("Microsoft YaHei UI", 10))
        st.configure("TButton", font=("Microsoft YaHei UI", 10))
        st.configure("TLabelframe.Label", font=("Microsoft YaHei UI", 10, "bold"))
        st.configure("Ok.TLabel", foreground="#1a7f37", font=("Microsoft YaHei UI", 10, "bold"))
        st.configure("Bad.TLabel", foreground="#c0392b", font=("Microsoft YaHei UI", 10, "bold"))

        top = ttk.Frame(self, padding=(10, 8))
        top.pack(fill="x")
        ttk.Label(top, text="进程").pack(side="left")
        self.v_proc = tk.StringVar()
        self.cb = ttk.Combobox(top, textvariable=self.v_proc, width=44, font=MONO)
        self.cb.pack(side="left", padx=6)
        ttk.Button(top, text="刷新", command=self.refresh_procs).pack(side="left")
        ttk.Button(top, text="注入", command=self.do_inject).pack(side="left", padx=6)
        ttk.Button(top, text="看日志文件", command=lambda: os.startfile(LOG) if os.path.exists(LOG) else None).pack(side="left")
        self.lbl_conn = ttk.Label(top, text="未注入", style="Bad.TLabel")
        self.lbl_conn.pack(side="right")

        main = ttk.Panedwindow(self, orient="horizontal")
        main.pack(fill="both", expand=True, padx=10, pady=(0, 6))

        # ---- 左：规则
        left = ttk.Frame(main)
        main.add(left, weight=3)

        lf = ttk.Labelframe(left, text=" 滤镜规则（改完点保存，DLL 自动生效） ", padding=6)
        lf.pack(fill="both", expand=True)

        cols = ("on", "dir", "action", "match", "arg")
        self.tv = ttk.Treeview(lf, columns=cols, show="headings", height=9)
        for c, t, w in (("on", "启用", 50), ("dir", "方向", 70), ("action", "动作", 80),
                        ("match", "匹配（解密后）", 300), ("arg", "参数", 320)):
            self.tv.heading(c, text=t)
            self.tv.column(c, width=w, anchor="w")
        self.tv.pack(fill="both", expand=True)
        self.tv.bind("<<TreeviewSelect>>", self.on_pick)

        row = ttk.Frame(lf)
        row.pack(fill="x", pady=(6, 0))
        for txt, cmd in (("新增", self.add_rule), ("删除", self.del_rule),
                         ("保存", self.save_rules), ("重载", self.reload_rules)):
            ttk.Button(row, text=txt, command=cmd).pack(side="left", padx=(0, 6))
        self.v_cap = tk.BooleanVar(value=bool(self.capture))
        ttk.Checkbutton(row, text="落盘原始密文(captures/)", variable=self.v_cap).pack(side="right")

        form = ttk.Labelframe(left, text=" 选中规则 ", padding=6)
        form.pack(fill="x", pady=(8, 0))
        g = ttk.Frame(form)
        g.pack(fill="x")
        self.f_enable = tk.BooleanVar(value=True)
        ttk.Checkbutton(g, text="启用", variable=self.f_enable).grid(row=0, column=0, sticky="w")
        self.f_dir = tk.StringVar(value="both")
        ttk.Combobox(g, textvariable=self.f_dir, values=DIRS, width=8, state="readonly").grid(row=0, column=1, padx=6)
        self.f_act = tk.StringVar(value="log")
        ttk.Combobox(g, textvariable=self.f_act, values=ACTS, width=9, state="readonly").grid(row=0, column=2, padx=6)
        ttk.Label(g, text="匹配子串").grid(row=0, column=3, padx=(10, 4))
        self.f_match = tk.StringVar()
        ttk.Entry(g, textvariable=self.f_match, width=28, font=MONO).grid(row=0, column=4, sticky="w")

        g2 = ttk.Frame(form)
        g2.pack(fill="x", pady=(6, 0))
        ttk.Label(g2, text="also").grid(row=0, column=0, sticky="e")
        self.f_also = tk.StringVar()
        ttk.Entry(g2, textvariable=self.f_also, width=18, font=MONO).grid(row=0, column=1, padx=(4, 12))
        ttk.Label(g2, text="from").grid(row=0, column=2, sticky="e")
        self.f_from = tk.StringVar()
        ttk.Entry(g2, textvariable=self.f_from, width=14, font=MONO).grid(row=0, column=3, padx=(4, 12))
        ttk.Label(g2, text="to").grid(row=0, column=4, sticky="e")
        self.f_to = tk.StringVar()
        ttk.Entry(g2, textvariable=self.f_to, width=14, font=MONO).grid(row=0, column=5, padx=(4, 12))
        ttk.Label(g2, text="count").grid(row=0, column=6, sticky="e")
        self.f_count = tk.StringVar(value="1")
        ttk.Entry(g2, textvariable=self.f_count, width=5, font=MONO).grid(row=0, column=7, padx=4)

        g3 = ttk.Frame(form)
        g3.pack(fill="x", pady=(6, 0))
        ttk.Label(g3, text="inject(密文hex)").pack(side="left")
        self.f_inj = tk.StringVar()
        ttk.Entry(g3, textvariable=self.f_inj, font=MONO).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(g3, text="从样本…", command=self.pick_inject).pack(side="left")
        ttk.Label(form, text="setnum：match 填锚点（如 count\":），to 填新值（如 9），count 填第几处；modify：from/to 必须等长",
                  style="TLabel").pack(anchor="w", pady=(4, 0))

        # ---- 右：日志 + 伪造发送
        right = ttk.Frame(main)
        main.add(right, weight=3)

        logf = ttk.Labelframe(right, text=" 实时解密日志 ", padding=6)
        logf.pack(fill="both", expand=True)
        self.txt_log = tk.Text(logf, wrap="none", font=MONO, height=16, bg="#12161c", fg="#d7dee8",
                               insertbackground="#e6b455", relief="flat", padx=6, pady=4)
        ys = ttk.Scrollbar(logf, orient="vertical", command=self.txt_log.yview)
        self.txt_log.configure(yscrollcommand=ys.set)
        self.txt_log.pack(side="left", fill="both", expand=True)
        ys.pack(side="right", fill="y")
        self.txt_log.tag_config("send", foreground="#6fb3ff")
        self.txt_log.tag_config("recv", foreground="#7ee08a")
        self.txt_log.tag_config("mod", foreground="#ffb454")
        self.txt_log.tag_config("warn", foreground="#ff6b6b")
        self.txt_log.tag_config("init", foreground="#9aa7b8")

        r2 = ttk.Frame(right)
        r2.pack(fill="x", pady=(6, 0))
        ttk.Button(r2, text="清空窗口", command=lambda: self.txt_log.delete("1.0", "end")).pack(side="left")
        self.v_pause = tk.BooleanVar(value=False)
        ttk.Checkbutton(r2, text="暂停滚动", variable=self.v_pause).pack(side="left", padx=8)
        self.lbl_stat = ttk.Label(r2, text="", style="TLabel")
        self.lbl_stat.pack(side="right")

        fk = ttk.Labelframe(right, text=" 伪造下发（改字段 → 自动加密 → 塞进游戏 socket） ", padding=6)
        fk.pack(fill="x", pady=(8, 0))
        rowf = ttk.Frame(fk)
        rowf.pack(fill="x")
        ttk.Label(rowf, text="模板").pack(side="left")
        self.v_tpl = tk.StringVar(value="p1 草药被采摘")
        ttk.Combobox(rowf, textvariable=self.v_tpl, width=20, state="readonly",
                     values=["p1 草药被采摘", "p3 ML74"]).pack(side="left", padx=6)
        ttk.Button(rowf, text="载入明文", command=self.load_tpl).pack(side="left")
        ttk.Button(rowf, text="清洗控制字节", command=self.clean_body).pack(side="left", padx=6)
        ttk.Button(rowf, text="加密并下发", command=self.do_send).pack(side="left", padx=6)
        self.lbl_send = ttk.Label(rowf, text="", style="TLabel")
        self.lbl_send.pack(side="right")

        self.txt_body = tk.Text(fk, wrap="none", font=MONO, height=7, bg="#12161c", fg="#d7dee8",
                                insertbackground="#e6b455", relief="flat", padx=6, pady=4)
        self.txt_body.pack(fill="x", pady=(6, 0))
        ttk.Label(fk, text="提示：改完直接点『加密并下发』。inject 规则里的 hex 也可以点上面『从样本…』选文件。",
                  style="TLabel").pack(anchor="w", pady=(4, 0))

        self._redraw()   # 起面板就把规则表填上，别等用户点"重载"

    # ---------- 进程
    def refresh_procs(self):
        ps = procs()
        self._ps = ps
        self.cb["values"] = ["%d  %s" % (p, n) for p, n in ps]
        if ps and not self.v_proc.get():
            self.v_proc.set(self.cb["values"][0])

    def _pid(self):
        s = self.v_proc.get().strip()
        return int(s.split()[0]) if s and s.split()[0].isdigit() else 0

    def do_inject(self):
        pid = self._pid()
        if not pid:
            self.lbl_conn.config(text="先选一个进程", style="Bad.TLabel")
            return
        if not os.path.exists(DLL):
            self.lbl_conn.config(text="找不到 pktspy*.dll，先跑 build.bat", style="Bad.TLabel")
            return
        r = subprocess.run([INJ, str(pid), DLL], capture_output=True, text=True)
        txt = (r.stdout or "").strip()
        ok = "注入成功" in txt
        self.lbl_conn.config(text="已注入 pid=%d" % pid if ok else txt.splitlines()[-1][:60],
                             style="Ok.TLabel" if ok else "Bad.TLabel")
        self.append("".join("[init] " + l + "\n" for l in txt.splitlines()), "init")

    # ---------- 规则
    def _redraw(self):
        self.tv.delete(*self.tv.get_children())
        for i, r in enumerate(self.rules):
            arg = ""
            if r.get("action") == "modify":
                arg = "%s → %s" % (r.get("from", ""), r.get("to", ""))
            elif r.get("action") == "setnum":
                arg = "%s → %s（第 %d 处）" % (r.get("match", ""), r.get("to", ""), int(r.get("count", 1)))
            elif r.get("action") == "inject":
                arg = "%d 次 %s…" % (int(r.get("count", 1)), (r.get("inject", "") or "")[:40])
            self.tv.insert("", "end", iid=str(i),
                           values=("开" if r.get("enable") else "关", r.get("dir", "both"),
                                   r.get("action", "log"), r.get("match", ""), arg))

    def on_pick(self, _evt=None):
        sel = self.tv.selection()
        if not sel:
            return
        r = self.rules[int(sel[0])]
        self.f_enable.set(bool(r.get("enable")))
        self.f_dir.set(r.get("dir", "both"))
        self.f_act.set(r.get("action", "log"))
        self.f_match.set(r.get("match", ""))
        self.f_also.set(r.get("also", ""))
        self.f_from.set(r.get("from", ""))
        self.f_to.set(r.get("to", ""))
        self.f_count.set(str(r.get("count", 1)))
        self.f_inj.set(r.get("inject", ""))

    def _commit_form(self):
        sel = self.tv.selection()
        if not sel:
            return
        r = self.rules[int(sel[0])]
        r["enable"] = 1 if self.f_enable.get() else 0
        r["dir"] = self.f_dir.get()
        r["action"] = self.f_act.get()
        r["match"] = self.f_match.get()
        r["also"] = self.f_also.get()
        r["from"] = self.f_from.get()
        r["to"] = self.f_to.get()
        try:
            r["count"] = int(self.f_count.get() or 1)
        except Exception:
            r["count"] = 1
        r["inject"] = self.f_inj.get().strip()
        self._redraw()

    def add_rule(self):
        self.rules.append({"enable": 1, "dir": "both", "action": "log", "match": "",
                           "also": "", "from": "", "to": "", "inject": "", "count": 1})
        self._redraw()
        self.tv.selection_set(str(len(self.rules) - 1))

    def del_rule(self):
        sel = self.tv.selection()
        if not sel:
            return
        i = int(sel[0])
        del self.rules[i]
        self._redraw()

    def save_rules(self):
        self._commit_form()
        bad = [r for r in self.rules if r.get("action") == "modify"
               and len(r.get("from", "").encode()) != len(r.get("to", "").encode())]
        write_ini(self.capture, self.rules)
        msg = "已保存 %d 条规则" % len(self.rules)
        if bad:
            msg += "（%d 条 modify 的 from/to 字节长度不一致，运行时会跳过改写）" % len(bad)
        self.lbl_stat.config(text=msg, style="Ok.TLabel" if not bad else "Bad.TLabel")
        self.append("[init] %s\n" % msg, "init")

    def reload_rules(self):
        self.capture, self.rules = read_ini()
        self.v_cap.set(bool(self.capture))
        self._redraw()
        self.lbl_stat.config(text="已从 filters.ini 重载 %d 条" % len(self.rules), style="Ok.TLabel")

    def pick_inject(self):
        p = filedialog.askopenfilename(filetypes=[("hex", "*.hex *.txt"), ("所有文件", "*.*")],
                                       initialdir=PARENT)
        if not p:
            return
        txt = open(p, encoding="utf-8", errors="replace").read()
        self.f_inj.set(" ".join(txt.split()))
        self._commit_form()

    # ---------- 日志
    def append(self, text, tag=None):
        self.txt_log.insert("end", text, tag or ())
        if not self.v_pause.get():
            self.txt_log.see("end")

    def tail_tick(self):
        try:
            if os.path.exists(LOG):
                sz = os.path.getsize(LOG)
                if sz < self._tail_pos:
                    self._tail_pos = 0
                with open(LOG, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(self._tail_pos)
                    chunk = f.read()
                    self._tail_pos = f.tell()
                if chunk:
                    for line in chunk.splitlines():
                        tag = "init"
                        if "DIR=send" in line:
                            tag = "send"
                        elif "DIR=recv" in line:
                            tag = "recv"
                        if "[MOD]" in line or "ACT=2" in line or "ACT=3" in line:
                            tag = "mod"
                        if "[WARN]" in line or "非 war3" in line:
                            tag = "warn"
                        self.append(line + "\n", tag)
        except Exception:
            pass
        self.after(400, self.tail_tick)

    # ---------- 伪造下发
    def load_tpl(self):
        name = "p1.hex" if "p1" in self.v_tpl.get() else "p3.hex"
        p = os.path.join(PARENT, name)
        if not os.path.exists(p):
            self.lbl_send.config(text="找不到 %s" % p, style="Bad.TLabel")
            return
        try:
            wire = bytes.fromhex("".join(open(p, encoding="utf-8").read().split()))
            d = W.parse(W.dec(wire))
            self._tpl = d
            body = d["body"].decode("utf-8", "replace")
            try:
                body = json.dumps(json.loads(body), ensure_ascii=False, indent=2)
            except Exception:
                pass
            self.txt_body.delete("1.0", "end")
            self.txt_body.insert("1.0", body)
            self.lbl_send.config(text="模板 %s：%d 字节" % (name, len(wire)), style="TLabel")
        except Exception as e:
            self.lbl_send.config(text="载入失败：%s" % e, style="Bad.TLabel")

    def clean_body(self):
        t = self.txt_body.get("1.0", "end")
        kept = "".join(ch for ch in t if ord(ch) >= 0x20 or ch in "\r\n\t")
        self.txt_body.delete("1.0", "end")
        self.txt_body.insert("1.0", kept)
        self.lbl_send.config(text="已清掉 %d 个控制字节（长度字段会按新 body 重算）" % (len(t) - len(kept)),
                             style="Ok.TLabel")

    def do_send(self):
        d = getattr(self, "_tpl", None)
        if not d:
            self.lbl_send.config(text="先点『载入明文』", style="Bad.TLabel")
            return
        txt = self.txt_body.get("1.0", "end").strip()
        try:
            try:
                body = json.dumps(json.loads(txt), ensure_ascii=False,
                                  separators=(",", ":")).encode("utf-8")
            except Exception:
                body = txt.encode("utf-8")
            plain = W.build(body, hdr=d["hdr"], u32=d["u32"], ff_n=len(d["ff"]),
                            pad=d["pad"], tail=d["tail"] or b"\x00")
            wire = W.enc(plain)
        except Exception as e:
            self.lbl_send.config(text="加密失败：%s" % e, style="Bad.TLabel")
            return
        os.makedirs(QUEUE, exist_ok=True)
        name = "%d.pkt" % int(time.time() * 1000)
        with open(os.path.join(QUEUE, name), "w", encoding="utf-8") as f:
            f.write(wire.hex(" ").upper())
        self.lbl_send.config(text="已写入 queue/%s（%d 字节），DLL 0.3 秒内发出去" % (name, len(wire)),
                             style="Ok.TLabel")


def main():
    app = App()
    app._redraw()
    if app.rules:
        app.tv.selection_set("0")
        app.on_pick()
    app.mainloop()


if __name__ == "__main__":
    main()
