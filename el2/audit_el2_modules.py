#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""
Dry-run verifier for `rurihv_el2_insmod` (ELF64 relocations, W^X page layout,
and ARMv9 BTI/PAC landing pads) on one or more NS-EL2 `.ko` relocatable modules.
"""

import argparse
import pathlib
import struct

RURIHV_ROOT = pathlib.Path(__file__).resolve().parent.parent

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_NOBITS = 8
SHN_UNDEF = 0
SHN_ABS = 0xFFF1
STT_FUNC = 2

SUPPORTED_RELAS = {
    0, 256, 257, 258, 259, 260, 261, 262,
    263, 264, 265, 266, 267, 268, 269,
    273, 274, 275, 276, 277, 278, 279, 280,
    282, 283, 284, 285, 286, 299,
}
ALLOWED_EXT_SYMS = {
    "module_ops", "__kvm_nvhe_module_ops", "pkvm_ops", "__kvm_nvhe_pkvm_ops",
    "memcpy", "__memcpy", "__kvm_nvhe_memcpy", "__kvm_nvhe___memcpy",
    "memset", "__memset", "__kvm_nvhe_memset", "__kvm_nvhe___memset",
    "memcmp", "bcmp", "__memcmp", "__kvm_nvhe_memcmp",
    "memmove", "__memmove", "__kvm_nvhe_memmove", "__kvm_nvhe___memmove",
}
VALID_BTI_INSNS = {
    0xD503245F: "BTI C",
    0xD50324DF: "BTI JC",
    0xD503233F: "PACIASP",
    0xD503237F: "PACIBSP",
    0xD503231F: "PACIA1716",
    0xD503239F: "PACIB1716",
}


def align_up(v: int, a: int) -> int:
    a = max(a, 1)
    return (v + a - 1) & ~(a - 1)


def dry_run_el2_ko(ko_path: pathlib.Path) -> None:
    rel = ko_path.relative_to(RURIHV_ROOT) if ko_path.is_relative_to(RURIHV_ROOT) else ko_path
    print(f"=== Dry-Run rurihv_el2_insmod on {rel} ===")
    img = ko_path.read_bytes()
    (_, e_type, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
        "<16sHHIQQQIHHHHHH", img, 0
    )
    assert img[:4] == b"\x7fELF" and e_type == 1 and e_machine == 183
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", img, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = img[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sec_name(noff: int) -> str:
        return shstr[noff : shstr.find(b"\x00", noff)].decode("utf-8", "replace")

    ignore_secs = {".modinfo", ".gnu.linkonce.this_module", "__versions", ".plt", ".init.plt", ".text.ftrace_trampoline"}
    sec_bucket: dict[int, str] = {}
    exec_sz = ro_sz = rw_sz = 0

    for kind, pred in [
        ("EXEC", lambda f: (f & SHF_EXECINSTR) != 0),
        ("RO", lambda f: (f & SHF_EXECINSTR) == 0 and (f & SHF_WRITE) == 0),
        ("RW", lambda f: (f & SHF_EXECINSTR) == 0 and (f & SHF_WRITE) != 0),
    ]:
        for idx, sh in enumerate(shdrs):
            sh_name, sh_type, sh_flags, _, _, sh_size, _, _, sh_addralign, _ = sh
            if not (sh_flags & SHF_ALLOC) or sh_size == 0:
                continue
            nm = sec_name(sh_name)
            if nm in ignore_secs or nm.startswith(".note") or (kind == "RW" and sh_type == SHT_NOBITS):
                continue
            if pred(sh_flags):
                assert (sh_flags & (SHF_EXECINSTR | SHF_WRITE)) != (SHF_EXECINSTR | SHF_WRITE), f"W^X violation: {nm}"
                sec_bucket[idx] = kind
                if kind == "EXEC":
                    exec_sz = align_up(exec_sz, max(sh_addralign, 4)) + sh_size
                elif kind == "RO":
                    ro_sz = align_up(ro_sz, sh_addralign) + sh_size
                else:
                    rw_sz = align_up(rw_sz, sh_addralign) + sh_size

    for idx, sh in enumerate(shdrs):
        sh_name, sh_type, sh_flags, _, _, sh_size, _, _, sh_addralign, _ = sh
        if (sh_flags & SHF_ALLOC) and sh_size > 0 and sh_type == SHT_NOBITS:
            nm = sec_name(sh_name)
            if nm not in ignore_secs and not nm.startswith(".note"):
                sec_bucket[idx] = "RW"
                rw_sz = align_up(rw_sz, sh_addralign) + sh_size

    sym_sh = next(s for s in shdrs if s[1] == SHT_SYMTAB)
    str_sh = shdrs[sym_sh[6]]
    strtab = img[str_sh[4] : str_sh[4] + str_sh[5]]
    syms = []
    for i in range(sym_sh[5] // sym_sh[9]):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", img, sym_sh[4] + i * sym_sh[9]
        )
        nm = strtab[st_name : strtab.find(b"\x00", st_name)].decode("utf-8", "replace")
        syms.append((nm, st_info, st_other, st_shndx, st_value, st_size))

    exec_pages = align_up(align_up(exec_sz, 16) + 16 * 16, 4096) // 4096
    ro_pages = align_up(align_up(ro_sz, 8) + 64 * 8, 4096) // 4096
    rw_pages = align_up(rw_sz, 4096) // 4096
    total_pages = exec_pages + ro_pages + rw_pages
    assert 1 <= exec_pages and total_pages <= 256
    print(f"  Pages: exec={exec_pages}, ro={ro_pages}, rw={rw_pages} => total={total_pages}/256")

    total_relas = 0
    for sh in shdrs:
        if sh[1] != SHT_RELA or sh[7] not in sec_bucket:
            continue
        for r in range(sh[5] // sh[9]):
            _, r_info, _ = struct.unpack_from("<QQq", img, sh[4] + r * sh[9])
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            assert r_type in SUPPORTED_RELAS, f"Unsupported relocation {r_type}"
            snm, _, _, st_shndx, _, _ = syms[r_sym]
            if st_shndx == SHN_UNDEF:
                assert snm in ALLOWED_EXT_SYMS, f"Unresolved external symbol {snm}"
            else:
                assert st_shndx == SHN_ABS or st_shndx in sec_bucket
            total_relas += 1
    print(f"  Relocations verified: {total_relas} (0 unsupported, 0 unresolved)")

    for snm, st_info, _, st_shndx, st_value, _ in syms:
        if st_shndx in sec_bucket and sec_bucket[st_shndx] == "EXEC" and (st_info & 0xF) == STT_FUNC:
            if snm in ("el2_mod_init", "el2_mod_exit") or "_on_" in snm:
                (insn,) = struct.unpack_from("<I", img, shdrs[st_shndx][4] + st_value)
                assert insn in VALID_BTI_INSNS, f"{snm} missing BTI/PAC landing pad: 0x{insn:08x}"
                print(f"  Entry {snm:26s} -> 0x{insn:08x} ({VALID_BTI_INSNS[insn]})")


def main() -> None:
    ap = argparse.ArgumentParser(description="Audit RuriHV NS-EL2 relocatable .ko modules")
    ap.add_argument("modules", nargs="*", type=pathlib.Path, help="Paths to .ko files (defaults to modules/*/el2/*.ko)")
    args = ap.parse_args()

    targets = args.modules or sorted(RURIHV_ROOT.glob("modules/*/el2/*.ko"))
    if not targets:
        raise SystemExit("[ERROR] No .ko modules found to audit.")
    for ko in targets:
        dry_run_el2_ko(ko)


if __name__ == "__main__":
    main()
