# -*- coding: utf-8 -*-
"""
verify_60fps.py — 日版 60FPS pnach 獨立檢查（不引用 port_60fps.py，唯讀）。

  python verify_60fps.py             檢查成品
  python verify_60fps.py --selftest  另以故意改壞的版本確認指定檢查項目會報錯

E 代碼語意依 PCSX2 pcsx2/Patch.cpp：E0nnvvvv taaaaaaa，
t=0「不相等就跳過」、t=1「相等就跳過」。
"""
import fnmatch
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def read(name):
    with open(os.path.join(HERE, name), "rb") as f:
        return f.read()


def foff(va):                      # 兩版唯一 PT_LOAD：vaddr 0x100000 ↔ 檔案 0x1000
    return va - 0x100000 + 0x1000


def u32(elf, va):
    return struct.unpack_from("<I", elf, foff(va))[0]


def crc(elf):
    x = 0
    for (w,) in struct.iter_unpack("<I", elf[:len(elf) // 4 * 4]):
        x ^= w
    return "%08X" % x


def parse(text):
    out = []
    for line in text.splitlines():
        if line.startswith("patch="):
            m = re.fullmatch(r"patch=1,EE,([0-9A-F]{8}),extended,([0-9A-F]{8})", line)
            if not m:
                raise ValueError("格式錯誤：" + line)
            out.append((int(m.group(1), 16), int(m.group(2), 16)))
    return out


def apply(patches, elf, flag_va, flag_value, code_va):
    """模擬一次垂直遮沒套用，回傳 code_va 的最後值。"""
    mem = {}

    def get16(va):
        if va == flag_va:
            return flag_value & 0xFFFF
        return struct.unpack_from("<H", elf, foff(va))[0]

    skip = 0
    for a, d in patches:
        if skip:
            skip -= 1
            continue
        if a >> 28 == 2:
            mem[a & 0x0FFFFFFF] = d
        elif a >> 24 == 0xE0:
            equal = get16(d & 0x0FFFFFFF) == (a & 0xFFFF)
            cond = d >> 28
            if (cond == 0 and not equal) or (cond == 1 and equal):
                skip = (a >> 16) & 0xFF
        else:
            raise ValueError("未知代碼 %08X" % a)
    return mem.get(code_va, u32(elf, code_va))


def stores_to(elf, va):
    """掃描 .text：回傳以 lui＋sw 寫入 va 的指令位址。"""
    out, hi = [], {}
    for pc in range(0x100000, 0x586C68, 4):
        w = u32(elf, pc)
        op, rs, rt, imm = w >> 26, (w >> 21) & 31, (w >> 16) & 31, w & 0xFFFF
        if op == 0x0F:
            hi[rt] = (imm << 16, pc)
        elif op == 0x2B and rs in hi and pc - hi[rs][1] <= 256:
            if (hi[rs][0] + imm - (0x10000 if imm & 0x8000 else 0)) == va:
                out.append(pc)
    return out


def iso_elf(path):
    with open(path, "rb") as f:
        f.seek(16 * 2048 + 156 + 2)
        lba = struct.unpack("<I", f.read(4))[0]
        f.seek(lba * 2048)
        d = f.read(2048)
        k = d.index(b"SLPM_665.76;1") - 33
        f.seek(struct.unpack_from("<I", d, k + 2)[0] * 2048)
        return f.read(struct.unpack_from("<I", d, k + 10)[0])


def check(text, names, jp, us, us_text, isos):
    """回傳 {檢查項目: 是否通過}。"""
    r = {}
    p, q = parse(text), parse(us_text)
    r["格式"] = len(p) == 3 and "[60 FPS]" in text.splitlines()
    code = p[0][0] & 0x0FFFFFFF
    flag = p[1][1] & 0x0FFFFFFF
    ucode = q[0][0] & 0x0FFFFFFF
    uflag = q[1][1] & 0x0FFFFFFF
    r["原始指令"] = u32(jp, code) == u32(us, ucode) == 0x28620002
    # 等待迴圈樣貌：前段讀 VBlank 計數（lb v1）、後接 bnel v0 與 sw v1
    r["迴圈樣貌"] = (any(u32(jp, code - k) >> 26 == 0x20 and (u32(jp, code - k) >> 16) & 31 == 3 for k in range(4, 40, 4))
                 and u32(jp, code + 4) >> 16 == 0x5440 and u32(jp, code + 12) >> 16 == 0xAC83)
    r["一般時60FPS"] = apply(p, jp, flag, -1, code) == 0x28620001 == apply(q, us, uflag, 0, ucode)
    r["影片時30FPS"] = (all(apply(p, jp, flag, v, code) == 0x28620002 for v in (0, 1, 2, 900, 30000))
                    and apply(q, us, uflag, 1, ucode) == 0x28620002)
    st = stores_to(jp, flag)
    r["旗標有人寫入"] = len(st) >= 3 and u32(jp, flag) == 0xFFFFFFFF
    want = ["SLPM-66576_%s*.pnach" % crc(e) for e in [jp] + isos]
    r["檔名CRC"] = all(any(fnmatch.fnmatchcase(n, w) for n in names) for w in want)
    return r


def main():
    jp, us = read("SLPM_665.76"), read("SLUS_215.74")
    us_text = read("SLUS-21574_9DC6EE5A.pnach").decode("utf-8")
    text = read("SLPM-66576_60FPS.pnach").decode("utf-8")
    names = [n for n in os.listdir(HERE) if n.startswith("SLPM-66576_") and n.endswith(".pnach")
             and n != "SLPM-66576_60FPS.pnach"]
    isos = [iso_elf(os.path.join(ROOT, "output", n)) for n in ("SD4_TW_v1.0_full.iso", "SD4_CN_v1.0_full.iso")]

    r = check(text, names, jp, us, us_text, isos)
    r["美版CRC與檔名相符"] = crc(us) == "9DC6EE5A"
    r["日版ELF＝原盤"] = iso_elf(os.path.join(ROOT, "orig", "Seiken Densetsu 4 (Japan).iso")) == jp
    r["複本內容一致"] = all(read(n).decode("utf-8") == text for n in names)
    for k, v in r.items():
        print("%s  %s" % ("通過" if v else "失敗", k))
    bad = [k for k, v in r.items() if not v]

    if "--selftest" in sys.argv:
        print("--- 反例自測")
        cases = [
            ("程式位址 +4", text.replace("201132D0", "201132D4"), names, "原始指令"),
            ("沿用美版程式位址", text.replace("201132D0", "20113010"), names, "原始指令"),
            ("條件型別改為相等", text.replace("105D3990", "005D3990"), names, "影片時30FPS"),
            ("旗標照位移差換算", text.replace("105D3990", "105D4BDC"), names, "旗標有人寫入"),
            ("沿用美版條件行", text.replace("E001FFFF,extended,105D3990", "E0010001,extended,005D7338"), names, "影片時30FPS"),
            ("60FPS 門檻寫錯", text.replace("28620001", "28620002"), names, "一般時60FPS"),
            ("漏掉還原行", text.rsplit("patch=", 1)[0], names, "格式"),
            ("只有指定檔名", text, ["SLPM-66576_60FPS.pnach"], "檔名CRC"),
        ]
        for label, t, n, item in cases:
            try:
                caught = not check(t, n, jp, us, us_text, isos)[item]
            except (ValueError, IndexError, struct.error):
                caught = True
            print("%s  %s → %s" % ("攔下" if caught else "漏掉", label, item))
            if not caught:
                bad.append("反例:" + label)

    print("結果：", "全部通過" if not bad else "失敗 %s" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
