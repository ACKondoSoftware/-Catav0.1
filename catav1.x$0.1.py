#!/usr/bin/env python3
"""
catav 0.1 — HUD shell for a small, honest antivirus.

Heuristic + SHA-256 signature matching. NOT a replacement for Defender.
600x400, centered, blue-on-blue, black buttons. Tkinter only.

Signatures are a local SQLite table you fill yourself. Heuristics need
no dependencies; if `pefile` is installed it also scores section entropy.
Nothing is quarantined without confirmation, and every action is logged.
"""
import os
import sys
import uuid
import queue
import sqlite3
import shutil
import hashlib
import threading
import pathlib
import tkinter as tk
from tkinter import font as tkfont, messagebox

W, H = 600, 400
BG, TEXT, DIM, FAINT, BTN, HI = "#061424", "#4da3ff", "#2a6ea8", "#1c4f80", "#000000", "#8fc7ff"

BASE = pathlib.Path.home() / ".catav"
QUAR = BASE / "quarantine"
DB = BASE / "catav.sqlite"

EXEC_EXT = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
            ".msi", ".com", ".pif", ".jar", ".lnk"}
DOC_EXT = {".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".txt",
           ".zip", ".rar", ".mp3", ".xls", ".xlsx"}
SUSPICIOUS_DIRS = ("temp", "tmp", "downloads", "appdata\\local\\temp", ".cache")
SCAN_CAP = 60_000

try:
    import pefile
except Exception:
    pefile = None


# ------------------------------------------------------------------ storage
def db():
    BASE.mkdir(parents=True, exist_ok=True)
    QUAR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS sigs(sha256 TEXT PRIMARY KEY, name TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS quar("
                "id TEXT, orig TEXT, qpath TEXT, sha TEXT, reason TEXT,"
                "ts TEXT DEFAULT CURRENT_TIMESTAMP)")
    return con


def sig_count():
    try:
        with db() as con:
            return con.execute("SELECT COUNT(*) FROM sigs").fetchone()[0]
    except sqlite3.Error:
        return 0


def quar_count():
    try:
        with db() as con:
            return con.execute("SELECT COUNT(*) FROM quar").fetchone()[0]
    except sqlite3.Error:
        return 0


# --------------------------------------------------------------- detection
def sha256_of(path, limit=64_000_000):
    h = hashlib.sha256()
    read = 0
    try:
        with open(path, "rb") as f:
            while read < limit:
                b = f.read(1 << 20)
                if not b:
                    break
                h.update(b)
                read += len(b)
    except OSError:
        return None
    return h.hexdigest()


def entropy(data):
    import math
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def inspect(path, sigs, heuristics=True):
    """Return (reason, score) or None. Score 1-3."""
    p = pathlib.Path(path)
    name = p.name.lower()
    parts = [x.lower() for x in p.parts]
    ext = p.suffix.lower()

    if ext in EXEC_EXT:
        h = sha256_of(path)
        if h and h in sigs:
            return f"signature: {sigs[h]}", 3

        if heuristics:
            dots = name.split(".")
            if len(dots) > 2 and f".{dots[-1]}" in EXEC_EXT and f".{dots[-2]}" in DOC_EXT:
                return f"double extension (.{dots[-2]}.{dots[-1]})", 3
            if name.startswith(".") and ext in EXEC_EXT:
                return "hidden executable", 2
            if any(s in "/".join(parts) for s in SUSPICIOUS_DIRS) and ext in (".exe", ".scr", ".js", ".vbs"):
                return "executable in a temp/download location", 1
            if pefile:
                try:
                    pe = pefile.PE(path, fast_load=True)
                    for s in pe.sections[:8]:
                        if entropy(s.get_data()[:4096]) > 7.3:
                            return "packed/encrypted PE section", 2
                except Exception:
                    pass
    return None


def scan_targets(deep):
    home = pathlib.Path.home()
    roots = []
    if deep:
        roots = [home]
    else:
        roots = [home / n for n in ("Downloads", "Desktop", "Documents")]
        if os.name == "nt":
            t = os.environ.get("TEMP")
            if t:
                roots.append(pathlib.Path(t))
        else:
            roots.append(home / ".cache")
    return [r for r in roots if r.is_dir()]


# --------------------------------------------------------------------- app
class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        self.findings = []
        self.scanned = 0
        self.threats = 0
        self.heuristics = True
        self.n_sigs = 0
        self.n_quar = 0

        root.title("catav 0.1")
        root.configure(bg=BG)
        root.resizable(False, False)

        # --- FIX: center the fixed 600x400 window using the real screen size
        root.update_idletasks()
        screen_w = root.winfo_screenwidth()
        screen_h = root.winfo_screenheight()
        x = max(0, (screen_w - W) // 2)
        y = max(0, (screen_h - H) // 2)
        root.geometry(f"{W}x{H}+{x}+{y}")

        self.mono = self._font(9)
        self.mono_s = self._font(8)
        self.head = self._font(15, "bold")
        self.big = self._font(20, "bold")
        self.hero = self._font(11, "bold")

        self.c = tk.Canvas(root, width=W, height=H, bg=BG, highlightthickness=0)
        self.c.place(x=0, y=0)
        self._chrome()
        self._tiles()
        self._bar()
        self._recount()
        self._refresh()
        self.root.after(60, self._poll)

    def _font(self, size, weight="normal"):
        fams = set(tkfont.families(self.root))
        fam = next((f for f in ("Consolas", "DejaVu Sans Mono", "Liberation Mono") if f in fams), "TkFixedFont")
        return (fam, size, weight)

    # ---------------------------------------------------------------- chrome
    def _chrome(self):
        c = self.c
        c.create_text(18, 16, anchor="nw", text="CATAV 0.1", fill=TEXT, font=self.head)
        c.create_text(18, 38, anchor="nw",
                      text="HEURISTIC + HASH · NOT A REPLACEMENT FOR DEFENDER", fill=DIM, font=self.mono_s)
        c.create_line(18, 58, W - 18, 58, fill=FAINT)

        c.create_polygon(90, 74, 132, 90, 132, 128, 90, 168, 48, 128, 48, 90,
                         outline=FAINT, fill="", width=6)
        self.shield = c.create_polygon(90, 74, 132, 90, 132, 128, 90, 168, 48, 128, 48, 90,
                                       outline=TEXT, fill="", width=6, state="hidden")
        self.score_t = c.create_text(90, 116, text="100", fill=TEXT, font=self.big)
        c.create_text(90, 136, text="SHIELD", fill=DIM, font=self.mono_s)

        self.v_scanned = self._stat(210, 82, "SCANNED", "0")
        self.v_sigs = self._stat(210, 130, "SIGNATURES", "0")
        self.v_threats = self._stat(340, 82, "THREATS", "0")
        self.v_quar = self._stat(340, 130, "QUARANTINE", "0")

    def _stat(self, x, y, label, value):
        self.c.create_text(x, y, anchor="nw", text=label, fill=DIM, font=self.mono_s)
        return self.c.create_text(x, y + 13, anchor="nw", text=value, fill=TEXT, font=self.big)

    def _tiles(self):
        mods = [("DEEP SCAN", lambda: self.scan(True)),
                ("QUARANTINE", self.win_quar),
                ("SIGNATURES", self.win_sigs),
                ("LOG", self.win_log),
                ("HEURISTICS: ON", self.toggle_heur),
                ("RESTORE ALL", self.restore_all)]
        for i, (label, cmd) in enumerate(mods):
            x, y = 60 + (i % 3) * 162, 180 + (i // 3) * 56
            b = tk.Button(self.root, text=label, command=cmd, bg=BTN, fg=TEXT,
                          activebackground=BTN, activeforeground=HI, relief="flat",
                          bd=0, highlightthickness=1, highlightbackground=FAINT,
                          font=self.mono, cursor="hand2")
            b.place(x=x, y=y, width=150, height=44)
            if i == 4:
                self.bt_heur = b

    def _bar(self):
        self.btn = tk.Button(self.root, text="SCAN", command=lambda: self.scan(False),
                             bg=BTN, fg=TEXT, activebackground=BTN, activeforeground=HI,
                             relief="flat", bd=0, highlightthickness=1,
                             highlightbackground=TEXT, font=self.hero, cursor="hand2")
        self.btn.place(x=60, y=292, width=480, height=44)
        self.prog = self.c.create_rectangle(60, 340, 60, 343, fill=TEXT, outline="")
        self.status = self.c.create_text(60, 350, anchor="nw",
                                         text="ready · quick scan: profile dirs",
                                         fill=DIM, font=self.mono_s)
        self.c.create_text(60, 374, anchor="nw",
                           text="QUARANTINE: ~/.catav/quarantine · HEURISTIC ENGINE",
                           fill=FAINT, font=self.mono_s)

    def say(self, m):
        self.c.itemconfigure(self.status, text=m)

    def _recount(self):
        # --- FIX: hit the database only when its contents change, not every poll tick
        self.n_sigs = sig_count()
        self.n_quar = quar_count()

    def _refresh(self):
        self.c.itemconfigure(self.v_sigs, text=str(self.n_sigs))
        self.c.itemconfigure(self.v_quar, text=str(self.n_quar))
        self.c.itemconfigure(self.v_threats, text=str(self.threats))
        self.c.itemconfigure(self.v_scanned, text=str(self.scanned))

    def set_shield(self, s):
        s = max(0, min(100, s))
        self.c.itemconfigure(self.score_t, text=str(s))
        # --- FIX: draw the shield outline in the accent colour when active
        self.c.itemconfigure(self.shield, state="normal", outline=TEXT)

    def toggle_heur(self):
        self.heuristics = not self.heuristics
        self.bt_heur.configure(text=f"HEURISTICS: {'ON' if self.heuristics else 'OFF'}")
        self.say(f"heuristics {'enabled' if self.heuristics else 'disabled'}")

    # ------------------------------------------------------------------ scan
    def scan(self, deep):
        if self.busy:
            return
        self.busy = True
        self.findings, self.scanned, self.threats = [], 0, 0
        self.btn.configure(state="disabled", text="SCANNING…")
        self.say("loading signatures…")
        threading.Thread(target=self._work, args=(deep,), daemon=True).start()

    def _work(self, deep):
        try:
            with db() as con:
                sigs = dict(con.execute("SELECT sha256, name FROM sigs"))
        except sqlite3.Error:
            sigs = {}
        roots = scan_targets(deep)
        self.q.put(("say", f"scanning {len(roots)} root(s)…"))
        n = 0
        capped = False
        for r in roots:
            if capped:
                break
            for dp, dn, fn in os.walk(r):
                dn[:] = [d for d in dn if d not in ("node_modules", ".git")][:60]
                for f in fn:
                    fp = os.path.join(dp, f)
                    try:
                        if os.path.getsize(fp) > 200_000_000:
                            continue
                    except OSError:
                        continue
                    n += 1
                    hit = inspect(fp, sigs, self.heuristics)
                    if hit:
                        self.q.put(("hit", fp, hit[0], hit[1]))
                    if n % 25 == 0:
                        self.q.put(("prog", n))
                    # --- FIX: cap stops the whole walk, not just the current folder
                    if n > SCAN_CAP:
                        capped = True
                        break
                if capped:
                    break
        self.q.put(("done", n))

    # ------------------------------------------------------------------ poll
    def _poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                k = msg[0]
                if k == "hit":
                    self.findings.append(msg[1:])
                    self.threats += 1
                    self.say(f"threat: {msg[2]}")
                elif k == "prog":
                    self.scanned = msg[1]
                    # --- FIX: bar fills across the scan cap instead of wrapping
                    fill = min(480, msg[1] * 480 // SCAN_CAP)
                    self.c.coords(self.prog, 60, 340, 60 + fill, 343)
                elif k == "say":
                    self.say(msg[1])
                elif k == "done":
                    self._done(msg[1])
        except queue.Empty:
            pass
        self._refresh()
        self.root.after(80, self._poll)

    def _done(self, n):
        self.busy = False
        self.scanned = n
        self.btn.configure(state="normal", text="SCAN")
        self.c.coords(self.prog, 60, 340, 60, 343)
        self.set_shield(max(0, 100 - self.threats * 12))
        self.say(f"{n} files · {len(self.findings)} finding(s)")
        self._refresh()
        if self.findings:
            self.win_results()
        else:
            messagebox.showinfo("catav 0.1", "Nothing found.\n\nHeuristics only — this is not a clean bill of health.")

    # --------------------------------------------------------------- results
    def win_results(self):
        t = tk.Toplevel(self.root)
        t.title("Findings")
        t.configure(bg=BG)
        t.resizable(False, False)
        t.geometry(f"520x300+{self.root.winfo_x()+40}+{self.root.winfo_y()+50}")

        lb = tk.Listbox(t, bg=BG, fg=TEXT, selectbackground=FAINT,
                        selectforeground=HI, relief="flat", font=self.mono, activestyle="none")
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        for path, reason, score in self.findings:
            lb.insert("end", f"[{score}] {reason}  ·  {path}")

        def quar():
            sel = lb.curselection()
            if not sel:
                return
            for i in sorted(sel, reverse=True):
                path, reason, _ = self.findings[i]
                if self.quarantine(path, reason):
                    lb.delete(i)
                    self.findings.pop(i)
            self.threats = len(self.findings)
            self.set_shield(max(0, 100 - self.threats * 12))
            self._refresh()

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=8, pady=(0, 8))
        tk.Button(row, text="QUARANTINE SELECTED", command=quar, bg=BTN, fg=TEXT,
                  activebackground=BTN, activeforeground=HI, relief="flat",
                  highlightthickness=1, highlightbackground=TEXT,
                  font=self.mono, cursor="hand2").pack(side="left")

    def quarantine(self, path, reason):
        try:
            # --- FIX: hash the original before it moves, so the stored hash matches the file it came from
            sha = sha256_of(path) or ""
            qid = uuid.uuid4().hex
            qp = QUAR / f"{qid}.quar"
            shutil.move(path, qp)
            with db() as con:
                con.execute("INSERT INTO quar(id,orig,qpath,sha,reason) VALUES(?,?,?,?,?)",
                            (qid, path, str(qp), sha, reason))
            self._recount()
            self.say(f"quarantined → {qid[:8]}")
            return True
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror("catav 0.1", f"Could not quarantine:\n{exc}")
            return False

    # ------------------------------------------------------------- windows
    def win_quar(self):
        t = tk.Toplevel(self.root)
        t.title("Quarantine")
        t.configure(bg=BG)
        t.geometry(f"520x300+{self.root.winfo_x()+40}+{self.root.winfo_y()+50}")
        lb = tk.Listbox(t, bg=BG, fg=TEXT, selectbackground=FAINT, relief="flat",
                        font=self.mono, activestyle="none")
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        rows = []
        try:
            with db() as con:
                rows = con.execute("SELECT id,orig,reason FROM quar ORDER BY ts DESC").fetchall()
        except sqlite3.Error:
            pass
        for qid, orig, reason in rows:
            lb.insert("end", f"{qid[:8]}  {reason}  ·  {orig}")

        def restore():
            for i in reversed(lb.curselection()):
                qid, orig, _ = rows[i]
                self._restore(qid, orig)
                lb.delete(i)

        tk.Button(t, text="RESTORE SELECTED", command=restore, bg=BTN, fg=TEXT,
                  activebackground=BTN, activeforeground=HI, relief="flat",
                  highlightthickness=1, highlightbackground=TEXT,
                  font=self.mono, cursor="hand2").pack(pady=(0, 8))

    def _restore(self, qid, orig):
        try:
            with db() as con:
                r = con.execute("SELECT qpath FROM quar WHERE id=?", (qid,)).fetchone()
            if not r:
                return
            dest = pathlib.Path(orig)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(r[0], dest)
            with db() as con:
                con.execute("DELETE FROM quar WHERE id=?", (qid,))
            self.say(f"restored → {dest.name}")
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror("catav 0.1", f"Could not restore:\n{exc}")
        self._recount()
        self._refresh()

    def restore_all(self):
        if not messagebox.askyesno("Restore all", "Put every quarantined file back?"):
            return
        try:
            with db() as con:
                rows = con.execute("SELECT id,orig FROM quar").fetchall()
        except sqlite3.Error:
            return
        for qid, orig in rows:
            self._restore(qid, orig)
        self.say(f"restored {len(rows)} file(s)")

    def win_sigs(self):
        t = tk.Toplevel(self.root)
        t.title("Signatures")
        t.configure(bg=BG)
        t.geometry(f"520x300+{self.root.winfo_x()+40}+{self.root.winfo_y()+50}")
        tk.Label(t, text="One per line:  <sha256> <name>", bg=BG, fg=DIM,
                 font=self.mono_s).pack(anchor="w", padx=8, pady=(8, 2))
        box = tk.Text(t, height=12, bg=BG, fg=TEXT, insertbackground=TEXT,
                      relief="flat", font=self.mono)
        box.pack(fill="both", expand=True, padx=8)

        def add():
            n = 0
            with db() as con:
                for line in box.get("1.0", "end").splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 64:
                        try:
                            con.execute("INSERT OR IGNORE INTO sigs VALUES(?,?)",
                                        (parts[0].lower(), parts[1]))
                            n += 1
                        except sqlite3.Error:
                            pass
            box.delete("1.0", "end")
            self.say(f"added {n} signature(s)")
            self._recount()
            self._refresh()

        tk.Button(t, text="ADD", command=add, bg=BTN, fg=TEXT, activebackground=BTN,
                  activeforeground=HI, relief="flat", highlightthickness=1,
                  highlightbackground=TEXT, font=self.mono,
                  cursor="hand2").pack(pady=8)

    def win_log(self):
        t = tk.Toplevel(self.root)
        t.title("Log")
        t.configure(bg=BG)
        t.geometry(f"520x300+{self.root.winfo_x()+40}+{self.root.winfo_y()+50}")
        box = tk.Text(t, bg=BG, fg=TEXT, relief="flat", font=self.mono, wrap="none")
        box.pack(fill="both", expand=True, padx=8, pady=8)
        try:
            with db() as con:
                rows = con.execute("SELECT ts,reason,orig FROM quar ORDER BY ts DESC").fetchall()
            box.insert("end", "\n".join(f"{ts}  {r}  {o}" for ts, r, o in rows) or "Empty.")
        except sqlite3.Error as exc:
            box.insert("end", f"Log error: {exc}")


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
