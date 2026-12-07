# -*- coding: utf-8 -*-
"""
port_60fps.py — 把美版（SLUS-21574）60FPS pnach 移植到日版（SLPM-66576）。

輸入（與本腳本同目錄，唯讀）：SLUS_215.74、SLPM_665.76、SLUS-21574_9DC6EE5A.pnach
輸出（同目錄）：elf_address_map.md、60fps_port_report.md、SLPM-66576_60FPS.pnach、
                SLPM-66576_<CRC>.pnach（PCSX2 自動載入用檔名；原版＋繁中＋簡中）

用法：python port_60fps.py
反組譯沿用 ..\\..\\tools\\r5900_disasm.py。需要 numpy。
"""
import difflib
import os
import re
import struct
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from r5900_disasm import MEM, decode, s16  # noqa: E402

US_NAME, JP_NAME = "SLUS_215.74", "SLPM_665.76"
PNACH_IN = "SLUS-21574_9DC6EE5A.pnach"
PNACH_OUT = "SLPM-66576_60FPS.pnach"
LEVELS = ("完全相同", "遮蔽重定位", "忽略暫存器＋立即值")


# ---------------------------------------------------------------- ELF
class ELF:
    def __init__(self, path=None, data=None):
        self.b = data if data is not None else open(path, "rb").read()
        b = self.b
        assert b[:4] == b"\x7fELF" and b[4] == 1 and b[5] == 1, "不是 32 位元小端 ELF"
        self.entry, phoff, shoff = struct.unpack_from("<III", b, 0x18)
        phes, phn, shes, shn, shstr = struct.unpack_from("<5H", b, 0x2A)
        self.ph = [struct.unpack_from("<8I", b, phoff + phes * i) for i in range(phn)]
        raw = [struct.unpack_from("<10I", b, shoff + shes * i) for i in range(shn)]
        stro = raw[shstr][4]
        self.sh = []
        for h in raw:
            name = b[stro + h[0]:b.index(b"\0", stro + h[0])].decode("latin-1")
            self.sh.append(dict(name=name, type=h[1], flags=h[2], addr=h[3], off=h[4], size=h[5]))
        self.load = [(p[2], p[1], p[4], p[5]) for p in self.ph if p[0] == 1]  # va, off, filesz, memsz

    def off(self, va):
        for v, o, fs, _ in self.load:
            if v <= va < v + fs:
                return o + va - v
        return None

    def va(self, off):
        for v, o, fs, _ in self.load:
            if o <= off < o + fs:
                return v + off - o
        return None

    def u32(self, va):
        o = self.off(va)
        return None if o is None else struct.unpack_from("<I", self.b, o)[0]

    def section(self, name):
        return next(s for s in self.sh if s["name"] == name)

    def section_of(self, va):
        for s in self.sh:
            if s["flags"] & 2 and s["addr"] <= va < s["addr"] + s["size"]:
                return s["name"]
        return "?"

    def crc(self):
        """PCSX2 的遊戲 CRC：整個 ELF 以 32 位元字組做 XOR。"""
        n = len(self.b) // 4
        return int(np.bitwise_xor.reduce(np.frombuffer(self.b, "<u4", n)))


# ---------------------------------------------------------------- pnach
def parse_pnach(path):
    meta, patches = [], []
    for ln, raw in enumerate(open(path, encoding="utf-8-sig").read().splitlines(), 1):
        s = raw.split("//")[0].strip()
        if not s:
            continue
        if s.startswith("patch="):
            place, cpu, addr, typ, data = [x.strip() for x in s[6:].split(",")]
            patches.append(dict(line=ln, place=place, cpu=cpu, addr=int(addr, 16), type=typ, data=int(data, 16)))
        else:
            meta.append(s)
    return meta, patches


def classify(patches):
    """解讀 extended 代碼，回傳每行的 (種類, 目標位址, 說明)。不支援的代碼直接停工。"""
    out = []
    for p in patches:
        assert p["type"] == "extended", "非 extended 型別：%r" % p
        a, d = p["addr"], p["data"]
        t = a >> 28
        if t == 2:
            va = a & 0x0FFFFFFF
            out.append(("write32", va, "寫入 32 位元：[0x%08X] = 0x%08X" % (va, d)))
        elif t == 0xE:
            assert (a >> 24) == 0xE0 and (d >> 28) == 0, "只支援 E0（16 位元相等）條件碼：%r" % p
            n, val, va = (a >> 16) & 0xFF, a & 0xFFFF, d & 0x0FFFFFFF
            out.append(("if16eq", va, "條件：若 16 位元 [0x%08X] == 0x%04X，才執行下面 %d 行" % (va, val, n)))
        else:
            raise SystemExit("未支援的代碼型別：%r" % p)
    return out


# ---------------------------------------------------------------- 正規化
def words(elf):
    s = elf.section(".text")
    return np.frombuffer(elf.b, "<u4", s["size"] // 4, s["off"]).astype(np.uint32), s["addr"]


def normalize(w):
    """回傳三層特徵陣列。重定位遮蔽：j/jal 目標、lui 立即值、以 lui 暫存器為基底的低 16 位元。"""
    l1 = w.copy()
    l2 = w.copy()
    hi = set()
    for i, x in enumerate(w.tolist()):
        op, rs, rt, rd = x >> 26, (x >> 21) & 31, (x >> 16) & 31, (x >> 11) & 31
        if op in (2, 3):
            l1[i] = l2[i] = x & 0xFC000000
            continue
        if op == 0x0F:
            l1[i] = x & 0xFFFF0000
            l2[i] = x & 0xFC000000
            hi.add(rt)
            continue
        is_mem = 0x1A <= op <= 0x3F
        if (op in (0x09, 0x0D, 0x19) or is_mem) and (rs in hi or rs == 28):
            l1[i] = x & 0xFFFF0000
        if op == 0:                       # R 型：保留 funct 與位移量
            l2[i] = x & 0x000007FF
        elif op == 1:                     # regimm：保留條件碼與分支位移
            l2[i] = x & 0xFC1FFFFF
        elif op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17):
            l2[i] = x & 0xFC00FFFF        # 分支位移屬於結構特徵
        elif op in (0x10, 0x11, 0x12, 0x1C):
            l2[i] = x & 0xFC00003F
        else:
            l2[i] = x & 0xFC000000
        # 追蹤暫存器失效
        if op == 0:
            hi.discard(rd)
            if x & 63 == 8:               # jr
                hi.clear()
        elif op in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x19) or (0x20 <= op <= 0x27) or op in (0x37, 0x1E):
            hi.discard(rt)
    return (w, l1, l2)


def window_search(U, J, i0, before, after):
    """以 US[i0-before : i0+after+1] 為樣板掃描整個 JP .text。回傳 (最高分, 最高分位置清單, 次高分)。"""
    pat = U[i0 - before:i0 + after + 1]
    n = len(pat)
    score = np.zeros(len(J) - n + 1, np.int32)
    for k in range(n):
        score += (J[k:k + len(score)] == pat[k])
    best = int(score.max())
    pos = np.flatnonzero(score == best)
    rest = score[score < best]
    return best / n, [int(p) + before for p in pos], (int(rest.max()) / n if rest.size else 0.0)


def func_bounds(w, i):
    """往前找 jr ra（＋延遲槽）、往後找下一個 jr ra，回傳 [起, 迄) 索引。"""
    jr = 0x03E00008
    s = i
    while s > 1 and w[s - 2] != jr:
        s -= 1
    while w[s] == 0:
        s += 1
    e = i
    while e < len(w) - 1 and w[e] != jr:
        e += 1
    return s, e + 2


def align(UN, JN, us_s, us_e, jp_s, jp_e):
    """以 L1 特徵對齊兩個函式，回傳 (US索引→JP索引, 相似度)。"""
    a, b = UN[1][us_s:us_e].tolist(), JN[1][jp_s:jp_e].tolist()
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    m = {}
    for blk in sm.get_matching_blocks():
        for k in range(blk.size):
            m[us_s + blk.a + k] = jp_s + blk.b + k
    return m, sm.ratio()


# ---------------------------------------------------------------- 資料位址
def data_xrefs(w, base, target):
    """找出以 lui＋低位組合存取 target 的指令索引（線性追蹤，距離 ≤ 64 指令）。"""
    out, regs = [], {}
    for i, x in enumerate(w.tolist()):
        op, rs, rt = x >> 26, (x >> 21) & 31, (x >> 16) & 31
        if op == 0x0F:
            regs[rt] = ((x & 0xFFFF) << 16, i)
        elif rs in regs and (op in (0x09, 0x19) or 0x1A <= op <= 0x3F) and i - regs[rs][1] <= 64:
            if (regs[rs][0] + s16(x & 0xFFFF)) & 0xFFFFFFFF == target:
                out.append(i)
    return out


def resolve_addr(w, i):
    """由第 i 條存取指令往回找基底暫存器的 lui，算出完整位址。"""
    x = int(w[i])
    rs = (x >> 21) & 31
    for k in range(i - 1, max(i - 80, -1), -1):
        y = int(w[k])
        if y >> 26 == 0x0F and (y >> 16) & 31 == rs:
            return (((y & 0xFFFF) << 16) + s16(x & 0xFFFF)) & 0xFFFFFFFF, k
    return None, None


# ---------------------------------------------------------------- 影片條件的替代旗標
def movie_table(e):
    """影片檔名表：每筆 260 B（4 B 編號＋路徑），回傳第一筆起點 VA。"""
    o = e.b.find(b"cdrom0:\\M000.PSS;1")
    assert o > 0
    return e.va(o) - 4


def func_diff(UN, JN, uw, ub, jw, jb, ui, ji):
    """以忽略暫存器的特徵對齊兩個函式，列出美版多出／日版多出的指令。"""
    us_s, us_e = func_bounds(uw, ui)
    jp_s, jp_e = func_bounds(jw, ji)
    sm = difflib.SequenceMatcher(None, UN[2][us_s:us_e].tolist(), JN[2][jp_s:jp_e].tolist(), autojunk=False)
    rows = ["美版函式 `0x%08X`（%d 指令）↔ 日版函式 `0x%08X`（%d 指令），忽略暫存器後相似度 %.2f%%"
            % (ub + 4 * us_s, us_e - us_s, jb + 4 * jp_s, jp_e - jp_s, sm.ratio() * 100), "", "```"]
    for tag, a1, a2, b1, b2 in sm.get_opcodes():
        if tag == "equal":
            continue
        for k in range(us_s + a1, us_s + a2):
            rows.append("僅美版  %08X  %s" % (ub + 4 * k, dis1(uw[k], ub + 4 * k)))
        for k in range(jp_s + b1, jp_s + b2):
            rows.append("僅日版  %08X  %s" % (jb + 4 * k, dis1(jw[k], jb + 4 * k)))
    rows.append("```")
    return "\n".join(rows)


def substitute_flag(us, jp, uw, ub, jw, jb, UN, JN, cnt):
    # (1) 日版沒有這個計數器：以緊鄰的下一個變數與固定表做資料配置對照
    sig = us.b[us.off(cnt + 8):us.off(cnt + 8) + 64]
    hits = [m.start() for m in re.finditer(re.escape(sig), jp.b)]
    assert len(hits) == 1, "固定表特徵在日版不唯一"
    jtbl = jp.va(hits[0])
    jnext = jtbl - 8
    un_refs, jn_refs = data_xrefs(uw, ub, cnt + 4), data_xrefs(jw, jb, jnext)
    assert len(un_refs) == len(jn_refs) > 0
    assert all(int(uw[a]) >> 26 == int(jw[b]) >> 26 for a, b in zip(un_refs, jn_refs))
    for va in (jnext - 4, jnext + 4):
        assert not data_xrefs(jw, jb, va), "日版 0x%08X 竟有引用，請重新檢查" % va
    cnt_refs = data_xrefs(uw, ub, cnt)

    # (2) 替代旗標：兩版都位於影片檔名表前方 8 B
    uf, jf = movie_table(us) - 8, movie_table(jp) - 8
    ur, jr_ = data_xrefs(uw, ub, uf), data_xrefs(jw, jb, jf)
    assert len(ur) == len(jr_) > 0, "旗標引用數不同"
    assert us.u32(uf) == jp.u32(jf) == 0xFFFFFFFF, "旗標初值不是 -1"
    tbl = ["| 美版引用指令 | 日版引用指令 | ±16 B 忽略暫存器相符率 |", "|---|---|---|"]
    for a, b in zip(ur, jr_):
        assert int(uw[a]) >> 26 == int(jw[b]) >> 26, "引用指令的操作碼不同"
        sim = float((UN[2][a - 4:a + 5] == JN[2][b - 4:b + 5]).mean())
        tbl.append("| `%08X` `%s` | `%08X` `%s` | %.0f%% |"
                   % (ub + 4 * a, dis1(uw[a], ub + 4 * a), jb + 4 * b, dis1(jw[b], jb + 4 * b), sim * 100))

    # (3) 兩個影片狀態函式的逐指令差異
    writers = [k for k, i in enumerate(ur) if int(uw[i]) >> 26 == 0x2B]
    diffs = []
    for k in writers[-2:]:
        diffs.append(func_diff(UN, JN, uw, ub, jw, jb, ur[k], jr_[k]))

    sec = "\n".join([
        "## 影片條件 `0x%08X` → `0x%08X`（替代旗標）" % (cnt, jf), "",
        "### 1. 日版沒有原補丁使用的計數器", "",
        "美版 `0x%08X` 是影片播放計數器（開始播放 +1、播畢 −1，訊息文字函式讀取判斷是否 > 0），引用點：%s。"
        % (cnt, "、".join("`%08X`" % (ub + 4 * i) for i in cnt_refs)), "",
        "| 內容 | 美版 | 日版 |", "|---|---|---|",
        "| 影片計數器 | `0x%08X`（%d 處引用） | **不存在** |" % (cnt, len(cnt_refs)),
        "| 緊鄰的影片結束碼 | `0x%08X`（%d 處引用） | `0x%08X`（%d 處引用） |" % (cnt + 4, len(un_refs), jnext, len(jn_refs)),
        "| 其後的固定表（64 B 完全相同） | `0x%08X` | `0x%08X` |" % (cnt + 8, jtbl),
        "",
        "日版 `0x%08X` 與 `0x%08X` 沒有任何指令引用。若只照位移差換算成 `0x%08X`，該位置恆為 0，"
        "條件永遠不成立，影片期間不會還原 30FPS。" % (jnext - 4, jnext + 4, jnext - 4), "",
        "### 2. 替代旗標：影片幀計數器", "",
        "兩版都有同一個變數（影片檔名表前方 8 B）：美版 `0x%08X` ↔ 日版 `0x%08X`"
        "（日版檔案偏移 `0x%08X`，`%s` 區段）。" % (uf, jf, jp.off(jf), jp.section_of(jf)), "",
        "- 初值 −1（非影片）；影片物件建立／開始播放時寫 0；收尾函式寫回 −1。",
        "- 主迴圈 `0x001043B0`～`0x001043C8`：值 ≥ 0 時每幀 +1。",
        "- 遊戲自身以 `!= -1` 判斷影片播放中（日版 `0x00455548`、`0x00455B58`），並以 `30.0` 換算時間，"
        "所以影片期間需維持 30FPS。", "",
        "\n".join(tbl), "",
        "### 3. 影片狀態函式差異（日版只缺計數器增減）", "",
        "\n\n".join(diffs), "",
        "### 與美版行為的差異", "",
        "美版計數器要到收尾狀態機最後一步才歸零；日版旗標在收尾函式一開始就寫回 −1，"
        "因此**影片結束後的淡出階段可能已是 60FPS**。請實機留意影片結尾。"])
    return uf, sec, jf


# ---------------------------------------------------------------- 報告輔助
def dis1(w, pc):
    m, ops, _ = decode(int(w), pc)
    return ("%-7s %s" % (m, ops)).rstrip()


def side_by_side(UN, JN, ub, jb, ui, ji, before=12, after=12):
    rows = ["| 美版位址 | 美版機器碼 | 美版指令 | 日版位址 | 日版機器碼 | 日版指令 | 判定 |",
            "|---|---|---|---|---|---|---|"]
    for k in range(-before, after + 1):
        u, j = ui + k, ji + k
        upc, jpc = ub + 4 * u, jb + 4 * j
        if UN[0][u] == JN[0][j]:
            v = "相同"
        elif UN[1][u] == JN[1][j]:
            v = "僅重定位"
        elif UN[2][u] == JN[2][j]:
            v = "僅暫存器／立即值"
        else:
            v = "**不同**"
        mark = " ◀ 目標" if k == 0 else ""
        rows.append("| `%08X` | `%08X` | `%s` | `%08X` | `%08X` | `%s` | %s%s |"
                    % (upc, UN[0][u], dis1(UN[0][u], upc), jpc, JN[0][j], dis1(JN[0][j], jpc), v, mark))
    return "\n".join(rows)


def map_table(name, e):
    L = ["## %s" % name, "",
         "- 檔案大小：%s B；進入點 `0x%08X`；遊戲 CRC `%08X`" % (format(len(e.b), ","), e.entry, e.crc()), "",
         "### Program Headers", "",
         "| # | 型別 | p_offset | p_vaddr | p_filesz | p_memsz | flags |", "|---|---|---|---|---|---|---|"]
    for i, p in enumerate(e.ph):
        L.append("| %d | %s | `0x%08X` | `0x%08X` | `0x%08X` | `0x%08X` | %d |"
                 % (i, "PT_LOAD" if p[0] == 1 else hex(p[0]), p[1], p[2], p[4], p[5], p[6]))
    L += ["", "換算公式（僅限 `p_vaddr ≤ VA < p_vaddr + p_filesz`）：", ""]
    for v, o, fs, ms in e.load:
        L.append("- `檔案偏移 = VA - 0x%X`（VA `0x%08X`～`0x%08X`）" % (v - o, v, v + fs - 1))
        L.append("- `0x%08X`～`0x%08X` 只存在記憶體（BSS），**沒有檔案偏移**" % (v + fs, v + ms - 1))
    L += ["", "### 載入記憶體的 Section", "",
          "| Section | VA 起 | VA 迄 | 檔案偏移起 | 檔案偏移迄 | 大小 | VA−偏移 |", "|---|---|---|---|---|---|---|"]
    other = []
    for s in e.sh:
        if not s["flags"] & 2:
            if s["name"]:
                other.append(s)
            continue
        end = s["addr"] + s["size"] - 1
        if s["size"] == 0:
            continue
        if s["type"] == 8:
            L.append("| `%s` | `%08X` | `%08X` | — | — | `%X` | （NOBITS） |" % (s["name"], s["addr"], end, s["size"]))
        else:
            assert e.off(s["addr"]) == s["off"], "Section 與 PT_LOAD 換算不一致：" + s["name"]
            L.append("| `%s` | `%08X` | `%08X` | `%08X` | `%08X` | `%X` | `%X` |"
                     % (s["name"], s["addr"], end, s["off"], s["off"] + s["size"] - 1, s["size"], s["addr"] - s["off"]))
    ovl = [s for s in other if s["name"].startswith(".DVP.overlay.")]
    L += ["", "### 不載入 EE 記憶體空間的 Section（無 VA 換算）", "",
          "| Section | 檔案偏移 | 大小 |", "|---|---|---|"]
    for s in other:
        if s not in ovl:
            L.append("| `%s` | `%08X` | `%X` |" % (s["name"], s["off"], s["size"]))
    if ovl:
        L.append("| `.DVP.overlay.*`（VU 微程式，共 %d 段） | `%08X`～`%08X` | 合計 `%X` |"
                 % (len(ovl), min(s["off"] for s in ovl), max(s["off"] + s["size"] for s in ovl) - 1,
                    sum(s["size"] for s in ovl)))
    return "\n".join(L)


def iso_file(path, name):
    """從 ISO9660 根目錄讀出單一檔案（唯讀）。"""
    with open(path, "rb") as f:
        f.seek(16 * 2048)
        root = f.read(2048)[156:190]
        lba, size = struct.unpack_from("<I", root, 2)[0], struct.unpack_from("<I", root, 10)[0]
        f.seek(lba * 2048)
        d = f.read(size)
        p = 0
        while p < len(d):
            n = d[p]
            if n == 0:
                p = (p // 2048 + 1) * 2048
                continue
            nm = d[p + 33:p + 33 + d[p + 32]].decode("latin-1").split(";")[0]
            if nm == name:
                f.seek(struct.unpack_from("<I", d, p + 2)[0] * 2048)
                return f.read(struct.unpack_from("<I", d, p + 10)[0])
            p += n
    raise SystemExit("%s 內找不到 %s" % (path, name))


def write(name, text):
    with open(os.path.join(HERE, name), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("寫出", name)


# ---------------------------------------------------------------- 主流程
def main():
    us, jp = ELF(os.path.join(HERE, US_NAME)), ELF(os.path.join(HERE, JP_NAME))
    meta, patches = parse_pnach(os.path.join(HERE, PNACH_IN))
    kinds = classify(patches)
    want = re.search(r"_([0-9A-F]{8})\.pnach$", PNACH_IN).group(1)
    assert "%08X" % us.crc() == want, "美版 ELF CRC %08X 與 pnach 檔名 %s 不符" % (us.crc(), want)

    write("elf_address_map.md", "# ELF 虛擬位址 ↔ 檔案偏移換算表\n\n由 `port_60fps.py` 產生。\n\n"
          + map_table(US_NAME + "（美版）", us) + "\n\n" + map_table(JP_NAME + "（日版）", jp) + "\n")

    uw, ub = words(us)
    jw, jb = words(jp)
    UN, JN = normalize(uw), normalize(jw)
    text_end = ub + 4 * len(uw)

    code_targets = sorted({va for k, va, _ in kinds if ub <= va < text_end})
    data_targets = sorted({va for k, va, _ in kinds if not ub <= va < text_end})
    mapping, sections = {}, []

    # ---- 程式碼位址
    for va in code_targets:
        i = (va - ub) // 4
        tbl = ["| 樣板範圍 | 比對層級 | 最高分 | 最高分命中數 | 命中位址 | 次高分 |", "|---|---|---|---|---|---|"]
        votes = {}
        for nb in (4, 8, 32):                       # 前後 16／32／128 位元組
            for lv in range(3):
                best, pos, second = window_search(UN[lv], JN[lv], i, nb, nb)
                hits = [jb + 4 * p for p in pos]
                tbl.append("| ±%d B | %s | %.1f%% | %d | %s | %.1f%% |"
                           % (nb * 4, LEVELS[lv], best * 100, len(hits),
                              "、".join("`%08X`" % h for h in hits[:4]) + ("…" if len(hits) > 4 else ""), second * 100))
                if len(hits) == 1:
                    votes[hits[0]] = votes.get(hits[0], 0) + 1
        assert votes, "沒有任何唯一命中"
        new = max(votes, key=votes.get)
        j = (new - jb) // 4
        us_s, us_e = func_bounds(uw, i)
        jp_s, jp_e = func_bounds(jw, j)
        m, ratio = align(UN, JN, us_s, us_e, jp_s, jp_e)
        assert m.get(i) == j, "函式對齊與樣板搜尋結果不一致"
        assert int(jw[j]) == int(uw[i]), "日版目標指令與美版不同，不可直接套用相同數值"
        mapping[va] = new
        sections.append("\n".join([
            "## 程式碼位址 `0x%08X` → `0x%08X`" % (va, new), "",
            "- 美版：VA `0x%08X`／檔案偏移 `0x%08X`／原始值 `0x%08X`" % (va, us.off(va), us.u32(va)),
            "- 日版：VA `0x%08X`／檔案偏移 `0x%08X`／原始值 `0x%08X`" % (new, jp.off(new), jp.u32(new)),
            "- 位移差：`%+d`（`%s0x%X`）" % (new - va, "-" if new < va else "+", abs(new - va)),
            "- 唯一命中票數：%d／%d 組指向本位址；不一致票：%d" % (votes[new], 9, sum(votes.values()) - votes[new]),
            "- 函式對齊：美版 `0x%08X`～`0x%08X`（%d 指令）↔ 日版 `0x%08X`～`0x%08X`（%d 指令），"
            "遮蔽重定位後相似度 **%.2f%%**" % (ub + 4 * us_s, ub + 4 * us_e - 1, us_e - us_s,
                                       jb + 4 * jp_s, jb + 4 * jp_e - 1, jp_e - jp_s, ratio * 100),
            "", "### 特徵搜尋結果（掃描日版整個 `.text`）", "", "\n".join(tbl),
            "", "### 反組譯對照", "", side_by_side(UN, JN, ub, jb, i, j)]))

    # ---- 資料位址（影片條件）
    # 原補丁的條件變數在日版並不存在，因此分三步：(1) 舉證不存在 (2) 推導替代旗標 (3) 驗證語意。
    assert len(data_targets) == 1, "本腳本只處理單一條件變數"
    cnt = data_targets[0]
    cond_va, cond_sec, cond_new = substitute_flag(us, jp, uw, ub, jw, jb, UN, JN, cnt)
    mapping[cnt] = cond_new
    sections.append(cond_sec)

    # ---- 產生 pnach
    body = ["gametitle=Seiken Densetsu 4 NTSC-J SLPM-66576", "",
            "[60 FPS]",
            "author=kaqhahk (ported from Gabominated)",
            "description=60 FPS in game, 30 FPS during movies. Might need EE Overclock."]
    changes = ["| # | 美版原行 | 日版新行 | 日版行的意義 |", "|---|---|---|---|"]
    for n, (p, (kind, va, desc)) in enumerate(zip(patches, kinds), 1):
        new = mapping[va]
        addr, data = p["addr"], p["data"]
        if kind == "write32":
            addr = 0x20000000 | new
            mean = "寫入 32 位元：[0x%08X] = 0x%08X" % (new, data)
        else:
            # E0nnvvvv taaaaaaa：t=1 表示「相等就跳過」＝不等於 0xFFFF 才執行下 nn 行
            addr = (addr & 0xFFFF0000) | 0xFFFF
            data = 0x10000000 | new
            mean = "條件：16 位元 [0x%08X] ≠ 0xFFFF（影片播放中）才執行下一行" % new
        line = "patch=%s,%s,%08X,%s,%08X" % (p["place"], p["cpu"], addr, p["type"], data)
        body.append(line)
        changes.append("| %d | `patch=%s,%s,%08X,%s,%08X` | `%s` | %s |"
                       % (n, p["place"], p["cpu"], p["addr"], p["type"], p["data"], line, mean))
    pnach = "\n".join(body) + "\n"
    write(PNACH_OUT, pnach)

    # ---- CRC 命名複本（含漢化版）
    touched = data_xrefs(jw, jb, cond_new) + [(mapping[code_targets[0]] - jb) // 4]
    variants = [("日版原版", jp.crc(), None)]
    for label, iso in (("繁中漢化 v1.0", "SD4_TW_v1.0_full.iso"), ("簡中漢化 v1.0", "SD4_CN_v1.0_full.iso")):
        path = os.path.join(ROOT, "output", iso)
        if os.path.exists(path):
            e = ELF(data=iso_file(path, JP_NAME))
            for va in mapping.values():
                assert e.u32(va) == jp.u32(va), "%s 在 0x%08X 的內容與原版不同" % (label, va)
            for i in touched:
                assert e.u32(jb + 4 * i) == int(jw[i]), "%s 改動了相關指令 0x%08X" % (label, jb + 4 * i)
            variants.append((label, e.crc(), iso))
        else:
            print("略過（找不到）", iso)
    crc_tbl = ["| 遊戲版本 | CRC | PCSX2 用檔名 |", "|---|---|---|"]
    for label, crc, _ in variants:
        fn = "SLPM-66576_%08X.pnach" % crc
        write(fn, pnach)
        crc_tbl.append("| %s | `%08X` | `%s` |" % (label, crc, fn))

    report = "\n".join([
        "# 《聖劍傳說4》60FPS 補丁移植比對報告（SLUS-21574 → SLPM-66576）", "",
        "由 `port_60fps.py` 產生；ELF 換算表見 `elf_address_map.md`；獨立檢查腳本 `verify_60fps.py`。", "",
        "## 結論", "",
        "| 項目 | 美版 | 日版 | 信心度 |", "|---|---|---|---|",
        "| VSync 等待門檻（程式碼） | `0x%08X` | `0x%08X` | **高**（指令相同、函式對齊） |"
        % (code_targets[0], mapping[code_targets[0]]),
        "| 影片條件（資料） | `0x%08X`（計數器 ＝ 1） | `0x%08X`（幀計數器 ≠ −1） | **中高**（日版無原變數，改用語意等價旗標；僅靜態分析） |"
        % (cnt, cond_new), "",
        "**尚未實機驗證**：畫面是否為 60FPS、遊戲速度是否正常、過場影片是否正常，都需要在模擬器內確認。", "",
        "## 原補丁邏輯", "",
        "主迴圈以 `slti v0, v1, 2` 等待 VBlank 計數達 2 次（30FPS）。補丁每次垂直遮沒先把門檻改成 1（60FPS），"
        "若影片播放中，再改回 2。", "", "\n".join(changes), "",
        "\n\n".join(sections), "",
        "## PCSX2 CRC 與檔名", "",
        "PCSX2 只載入 `序號_CRC*.pnach` 或 `CRC*.pnach`（`pcsx2/Patch.cpp`），`%s` 這個名稱**不會被載入**，"
        "請使用下表的檔名（內容完全相同）。" % PNACH_OUT, "",
        "\n".join(crc_tbl), ""])
    write("60fps_port_report.md", report)
    for va, new in mapping.items():
        print("0x%08X -> 0x%08X" % (va, new))
    for v in variants:
        print(v[0], "CRC %08X" % v[1])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
