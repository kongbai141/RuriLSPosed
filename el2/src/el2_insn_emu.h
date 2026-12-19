/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RURI_LSPOSED_EL2_INSN_EMU_H
#define RURI_LSPOSED_EL2_INSN_EMU_H

#include "el2_arch.h"

static inline __u64 emu_read_gpr_or_xzr(const struct user_pt_regs *regs, __u32 idx)
{
    return (idx < 31U) ? regs->regs[idx] : 0ULL;
}

static inline void emu_write_gpr_or_xzr(struct user_pt_regs *regs, __u32 idx, __u64 val)
{
    if (idx < 31U)
        regs->regs[idx] = val;
}

static inline __u64 emu_read_gpr_or_sp(const struct user_pt_regs *regs, __u32 idx)
{
    return (idx < 31U) ? regs->regs[idx] : regs->sp;
}

static inline void emu_write_gpr_or_sp(struct user_pt_regs *regs, __u32 idx, __u64 val)
{
    if (idx < 31U)
        regs->regs[idx] = val;
    else
        regs->sp = val;
}

static inline __s64 emu_sign_extend(__u64 val, __u32 bits)
{
    __u64 shift = 64U - bits;
    return (__s64)(val << shift) >> shift;
}

/*
 * Fast in-place evaluator for common AArch64 function-entry instructions at `target_va`.
 * Returns `true` when retired in EL2 (`regs->pc` updated), or `false` to use hardware single-step.
 */
static bool emulate_a64_prologue_insn(const struct rurihv_el2_mod_api *api,
                                      __u64 pgd_pa,
                                      __u32 va_bits,
                                      struct user_pt_regs *regs,
                                      __u64 target_va,
                                      __u32 insn)
{
    /*
     * 1. NOP / BTI / PACIASP / PACIBSP:
     * Note: PACIASP (0xd503233f) and PACIBSP (0xd503237f) are already executed
     * natively in EL0 by their dedicated continuation stubs prior to trapping.
     */
    if (insn == 0xd503201fU || insn == 0xd503233fU || insn == 0xd503237fU ||
        insn == 0xd503241fU || insn == 0xd503245fU || insn == 0xd503249fU ||
        insn == 0xd50324dfU) {
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 2. ADD / SUB (immediate, non-flag-setting S == 0) */
    if ((insn & 0x3F800000U) == 0x11000000U) {
        bool sf     = ((insn >> 31) & 1U) != 0U;
        bool is_sub = ((insn >> 30) & 1U) != 0U;
        bool sh     = ((insn >> 22) & 1U) != 0U;
        __u64 imm   = (__u64)((insn >> 10) & 0xFFFU) << (sh ? 12U : 0U);
        __u32 rn    = (insn >> 5) & 0x1FU;
        __u32 rd    = insn & 0x1FU;
        __u64 src   = emu_read_gpr_or_sp(regs, rn);
        __u64 res   = is_sub ? (src - imm) : (src + imm);
        if (!sf)
            res &= 0xFFFFFFFFULL;
        emu_write_gpr_or_sp(regs, rd, res);
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 3. 64-bit STP (post-index 0xA88, signed-offset 0xA90, pre-index 0xA98) */
    if ((insn & 0xFFC00000U) == 0xA8800000U ||
        (insn & 0xFFC00000U) == 0xA9000000U ||
        (insn & 0xFFC00000U) == 0xA9800000U) {
        __u32 mode = (insn >> 23) & 3U;
        __s64 off  = emu_sign_extend((__u64)((insn >> 15) & 0x7FU), 7U) * 8LL;
        __u32 rt2  = (insn >> 10) & 0x1FU;
        __u32 rn   = (insn >> 5) & 0x1FU;
        __u32 rt   = insn & 0x1FU;
        __u64 base = emu_read_gpr_or_sp(regs, rn);
        __u64 addr = (mode == 1U) ? base : (__u64)((__s64)base + off);
        __u64 pair[2];

        pair[0] = emu_read_gpr_or_xzr(regs, rt);
        pair[1] = emu_read_gpr_or_xzr(regs, rt2);
        if (!s1_write_user_bytes(api, pgd_pa, addr, va_bits, pair, 16UL))
            return false;
        if (mode == 1U || mode == 3U)
            emu_write_gpr_or_sp(regs, rn, (__u64)((__s64)base + off));
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 4. 64-bit STR (unsigned immediate offset: 0xF9000000) */
    if ((insn & 0xFFC00000U) == 0xF9000000U) {
        __u64 off  = (__u64)((insn >> 10) & 0xFFFU) * 8ULL;
        __u32 rn   = (insn >> 5) & 0x1FU;
        __u32 rt   = insn & 0x1FU;
        __u64 addr = emu_read_gpr_or_sp(regs, rn) + off;
        __u64 val  = emu_read_gpr_or_xzr(regs, rt);

        if (!s1_write_user_bytes(api, pgd_pa, addr, va_bits, &val, 8UL))
            return false;
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 5. 64-bit STR (pre-index 0xF8000C00 / post-index 0xF8000400) */
    if ((insn & 0xFFE00C00U) == 0xF8000C00U || (insn & 0xFFE00C00U) == 0xF8000400U) {
        bool is_pre = ((insn >> 11) & 1U) != 0U;
        __s64 off   = emu_sign_extend((__u64)((insn >> 12) & 0x1FFU), 9U);
        __u32 rn    = (insn >> 5) & 0x1FU;
        __u32 rt    = insn & 0x1FU;
        __u64 base  = emu_read_gpr_or_sp(regs, rn);
        __u64 addr  = is_pre ? (__u64)((__s64)base + off) : base;
        __u64 val   = emu_read_gpr_or_xzr(regs, rt);

        if (!s1_write_user_bytes(api, pgd_pa, addr, va_bits, &val, 8UL))
            return false;
        emu_write_gpr_or_sp(regs, rn, (__u64)((__s64)base + off));
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 6. ADR / ADRP */
    if ((insn & 0x1F000000U) == 0x10000000U) {
        bool is_adrp = ((insn >> 31) & 1U) != 0U;
        __u64 immlo  = (insn >> 29) & 3U;
        __u64 immhi  = (insn >> 5) & 0x7FFFFU;
        __s64 imm    = emu_sign_extend((immhi << 2) | immlo, 21U);
        __u32 rd     = insn & 0x1FU;
        __u64 res    = is_adrp
            ? (__u64)((__s64)(target_va & ~0xFFFULL) + (imm << 12))
            : (__u64)((__s64)target_va + imm);
        emu_write_gpr_or_xzr(regs, rd, res);
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 7. Unconditional B / BL */
    if ((insn & 0x7C000000U) == 0x14000000U) {
        bool is_bl = ((insn >> 31) & 1U) != 0U;
        __s64 off  = emu_sign_extend((__u64)(insn & 0x03FFFFFFU), 26U) * 4LL;
        if (is_bl)
            regs->regs[30] = target_va + 4ULL;
        regs->pc = (__u64)((__s64)target_va + off);
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 8. MOVZ / MOVN (32-bit & 64-bit) */
    if ((insn & 0x3F800000U) == 0x12800000U && (((insn >> 29) & 3U) != 1U)) {
        bool sf     = ((insn >> 31) & 1U) != 0U;
        bool is_movn = (((insn >> 29) & 3U) == 0U);
        __u32 hw    = (insn >> 21) & 3U;
        __u64 imm16 = (__u64)((insn >> 5) & 0xFFFFU);
        __u32 rd    = insn & 0x1FU;
        __u64 val;
        if (!sf && hw >= 2U)
            return false;
        val = imm16 << (hw * 16U);
        if (is_movn)
            val = ~val;
        if (!sf)
            val &= 0xFFFFFFFFULL;
        emu_write_gpr_or_xzr(regs, rd, val);
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    /* 9. ORR (shifted register, shift == 0, N == 0) -> covers `MOV Xd, Xm` / `MOV Wd, Wm` */
    if ((insn & 0x7FE0FC00U) == 0x2A000000U) {
        bool sf  = ((insn >> 31) & 1U) != 0U;
        __u32 rm = (insn >> 16) & 0x1FU;
        __u32 rn = (insn >> 5) & 0x1FU;
        __u32 rd = insn & 0x1FU;
        __u64 v  = emu_read_gpr_or_xzr(regs, rn) | emu_read_gpr_or_xzr(regs, rm);
        if (!sf)
            v &= 0xFFFFFFFFULL;
        emu_write_gpr_or_xzr(regs, rd, v);
        regs->pc = target_va + 4ULL;
        regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
        return true;
    }

    return false;
}

#endif /* RURI_LSPOSED_EL2_INSN_EMU_H */
