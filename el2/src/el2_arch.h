/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RURI_LSPOSED_EL2_ARCH_H
#define RURI_LSPOSED_EL2_ARCH_H

#include "../include/ruri_lsposed_uapi.h"

#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned long size_t;
typedef unsigned long uintptr_t;

#define EL2_MAX_CPUS                16U
#define EL2_BRP_SLOTS               6U
#define EL2_DBGBCR_EL0_EXEC         ((0xFULL << 5) | (0x2ULL << 1) | 1ULL)

#define EL2_MDCR_TDE                (1ULL << 8)
#define EL2_MDSCR_SS                (1ULL << 0)
#define EL2_MDSCR_KDE               (1ULL << 13)
#define EL2_MDSCR_MDE               (1ULL << 15)
#define EL2_PSTATE_SS               (1ULL << 21)
#define EL2_PSTATE_BTYPE_MASK       (3ULL << 10)

#define EL2_HDFG_DEBUG_MASK         0x1FULL
#define EL2_HFGWTR_TTBR0_EL1_BIT    (1ULL << 36)
#define EL2_PKVM_OPS_OFF_HFGWTR     120U

#define EL2_PTE_OA_MASK             0x0000FFFFFFFFF000ULL
#define EL2_TTBR_BADDR_MASK         0x0000FFFFFFFFFFFEULL

/* Freestanding memory helpers (no external libc dependency) */
static inline void el2_memzero(void *dst, size_t n)
{
    __u8 *d = (__u8 *)dst;
    for (size_t i = 0; i < n; ++i)
        d[i] = 0;
}

static inline void el2_memcpy(void *dst, const void *src, size_t n)
{
    __u8 *d = (__u8 *)dst;
    const __u8 *s = (const __u8 *)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
}

static inline size_t el2_strnlen(const char *s, size_t max_len)
{
    size_t i = 0;
    while (i < max_len && s[i] != '\0')
        ++i;
    return i;
}

/* SMP spinlock for NS-EL2 (IRQs are already masked in EL2 synchronous handlers) */
struct el2_spinlock {
    volatile __u32 locked;
};

static inline void el2_spin_lock(struct el2_spinlock *lk)
{
#if defined(__aarch64__)
    __u32 tmp, val;
    __asm__ volatile(
        "sevl\n"
        "1: wfe\n"
        "2: ldaxr %w0, [%2]\n"
        "   cbnz  %w0, 1b\n"
        "   mov   %w0, #1\n"
        "   stxr  %w1, %w0, [%2]\n"
        "   cbnz  %w1, 2b\n"
        : "=&r"(val), "=&r"(tmp)
        : "r"(&lk->locked)
        : "memory");
#else
    lk->locked = 1U;
#endif
}

static inline void el2_spin_unlock(struct el2_spinlock *lk)
{
#if defined(__aarch64__)
    __asm__ volatile("stlr wzr, [%0]" :: "r"(&lk->locked) : "memory");
#else
    lk->locked = 0U;
#endif
}

static inline bool el2_is_from_el1(const struct user_pt_regs *regs)
{
    return ((regs->pstate & 0x10ULL) == 0ULL) &&
           (((regs->pstate & 0xFULL) == 0x4ULL) ||
            ((regs->pstate & 0xFULL) == 0x5ULL));
}

static inline void pkvm_ops_update_hfgwtr(const void *ops_table, __u64 set_mask, __u64 clear_mask)
{
    typedef void (*fn_t)(unsigned long, unsigned long);
    const unsigned char *base = (const unsigned char *)ops_table;
    fn_t fn;
    if (!base)
        return;
    fn = *(const fn_t *)(const void *)(base + EL2_PKVM_OPS_OFF_HFGWTR);
    if (fn)
        fn((unsigned long)set_mask, (unsigned long)clear_mask);
}

#if defined(__aarch64__)
static inline __u64 el2_read_ttbr0_el1(void)
{
    __u64 hcr, val;
    __asm__ volatile("mrs %0, hcr_el2" : "=r"(hcr));
    if ((hcr & (1ULL << 34)) != 0ULL)
        __asm__ volatile("mrs %0, s3_5_c2_c0_0" : "=r"(val));
    else
        __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(val));
    return val;
}

static inline void el2_write_ttbr0_el1(__u64 val)
{
    __u64 hcr;
    __asm__ volatile("mrs %0, hcr_el2" : "=r"(hcr));
    if ((hcr & (1ULL << 34)) != 0ULL)
        __asm__ volatile("msr s3_5_c2_c0_0, %0\nisb" :: "r"(val) : "memory");
    else
        __asm__ volatile("msr ttbr0_el1, %0\nisb" :: "r"(val) : "memory");
}

static inline __u64 el2_read_vttbr_el2(void)
{
    __u64 val;
    __asm__ volatile("mrs %0, vttbr_el2" : "=r"(val));
    return val;
}

static inline void el2_switch_vttbr_el2(__u64 vttbr)
{
    if (vttbr == 0ULL)
        return;
    __asm__ volatile(
        "dsb ishst\n"
        "msr vttbr_el2, %0\n"
        "isb"
        :: "r"(vttbr)
        : "memory");
}

static inline void el2_write_cntvoff_el2(__u64 off)
{
    __asm__ volatile("msr cntvoff_el2, %0\nisb" :: "r"(off) : "memory");
}

static inline __u64 el2_read_cntpct_el0(void)
{
    __u64 val;
    __asm__ volatile("isb\nmrs %0, cntpct_el0" : "=r"(val));
    return val;
}

static inline void el2_flush_s2_tlb_ipa_vmid1(__u64 vmid1_vttbr, __u64 ipa_page)
{
    __u64 saved;
    __u64 arg = (ipa_page >> 12) & 0x0000000FFFFFFFFFULL;
    if (vmid1_vttbr == 0ULL)
        return;
    __asm__ volatile(
        "mrs %0, vttbr_el2\n"
        "msr vttbr_el2, %1\n"
        "isb\n"
        "dsb ishst\n"
        "tlbi ipas2e1is, %2\n"
        "dsb ish\n"
        "tlbi vmalle1is\n"
        "dsb ish\n"
        "msr vttbr_el2, %0\n"
        "isb"
        : "=&r"(saved)
        : "r"(vmid1_vttbr), "r"(arg)
        : "memory");
}

static inline void el2_set_fgt_debug_traps(bool enable)
{
    __u64 mmfr0, rtr, wtr;
    __asm__ volatile("mrs %0, id_aa64mmfr0_el1" : "=r"(mmfr0));
    if (((mmfr0 >> 56) & 0xFULL) == 0ULL)
        return;
    __asm__ volatile("mrs %0, s3_4_c3_c1_4" : "=r"(rtr));
    __asm__ volatile("mrs %0, s3_4_c3_c1_5" : "=r"(wtr));
    if (enable) {
        rtr |= EL2_HDFG_DEBUG_MASK;
        wtr |= EL2_HDFG_DEBUG_MASK;
    } else {
        rtr &= ~EL2_HDFG_DEBUG_MASK;
        wtr &= ~EL2_HDFG_DEBUG_MASK;
    }
    __asm__ volatile(
        "msr s3_4_c3_c1_4, %0\n"
        "msr s3_4_c3_c1_5, %1\n"
        "isb"
        :: "r"(rtr), "r"(wtr)
        : "memory");
}

static inline void el2_set_tde_only(bool tde_enable, __u64 guest_mdscr)
{
    __u64 mdcr, mdscr;
    __u64 guest_bits = EL2_MDSCR_MDE | EL2_MDSCR_KDE | EL2_MDSCR_SS;

    __asm__ volatile("mrs %0, mdcr_el2" : "=r"(mdcr));
    __asm__ volatile("mrs %0, mdscr_el1" : "=r"(mdscr));

    mdscr = (mdscr & ~guest_bits) | (guest_mdscr & guest_bits);
    if (tde_enable && (guest_mdscr & EL2_MDSCR_SS) == 0ULL)
        mdcr |= EL2_MDCR_TDE;
    else
        mdcr &= ~EL2_MDCR_TDE;

    __asm__ volatile(
        "msr mdcr_el2, %0\n"
        "msr mdscr_el1, %1\n"
        "isb"
        :: "r"(mdcr), "r"(mdscr)
        : "memory");
}

static inline void el2_set_debug_traps(bool enable, bool step_ss, __u64 guest_mdscr)
{
    __u64 mdcr, mdscr;
    bool guest_ss = (guest_mdscr & EL2_MDSCR_SS) != 0ULL;
    __u64 guest_bits = EL2_MDSCR_MDE | EL2_MDSCR_KDE | EL2_MDSCR_SS;

    __asm__ volatile("mrs %0, mdcr_el2" : "=r"(mdcr));
    __asm__ volatile("mrs %0, mdscr_el1" : "=r"(mdscr));

    mdscr = (mdscr & ~guest_bits) | (guest_mdscr & guest_bits);
    if (enable && (!guest_ss || step_ss))
        mdcr |= EL2_MDCR_TDE;
    else
        mdcr &= ~EL2_MDCR_TDE;

    if (enable) {
        mdscr |= EL2_MDSCR_MDE;
        if (step_ss || guest_ss)
            mdscr |= EL2_MDSCR_SS;
    }
    __asm__ volatile(
        "msr mdcr_el2, %0\n"
        "msr mdscr_el1, %1\n"
        "isb"
        :: "r"(mdcr), "r"(mdscr)
        : "memory");
}

static inline void el2_write_brp_regs(const __u64 bvr[6], const __u64 bcr[6])
{
    __asm__ volatile(
        "msr dbgbvr0_el1, %0\n"
        "msr dbgbvr1_el1, %1\n"
        "msr dbgbvr2_el1, %2\n"
        "msr dbgbvr3_el1, %3\n"
        "msr dbgbvr4_el1, %4\n"
        "msr dbgbvr5_el1, %5\n"
        :: "r"(bvr[0]), "r"(bvr[1]), "r"(bvr[2]),
           "r"(bvr[3]), "r"(bvr[4]), "r"(bvr[5])
        : "memory");
    __asm__ volatile(
        "msr dbgbcr0_el1, %0\n"
        "msr dbgbcr1_el1, %1\n"
        "msr dbgbcr2_el1, %2\n"
        "msr dbgbcr3_el1, %3\n"
        "msr dbgbcr4_el1, %4\n"
        "msr dbgbcr5_el1, %5\n"
        "isb"
        :: "r"(bcr[0]), "r"(bcr[1]), "r"(bcr[2]),
           "r"(bcr[3]), "r"(bcr[4]), "r"(bcr[5])
        : "memory");
}
#endif /* __aarch64__ */

/*
 * Software 4KB-granule ARM64 user Stage-1 page-table walker.
 * Translates GVA -> PA directly from `pgd_pa`, independent of XOM / EPAN data-read permissions.
 */
static bool s1_walk_user_va(const struct rurihv_el2_mod_api *api,
                            __u64 pgd_pa,
                            __u64 gva,
                            __u32 va_bits,
                            __u64 *out_pa,
                            bool *out_writable)
{
    __u64 table_pa = pgd_pa & EL2_PTE_OA_MASK;
    __u64 untagged;
    __u32 eff_bits = (va_bits == 48U) ? 48U : 39U;
    __u32 level = (eff_bits == 48U) ? 0U : 1U;
    __u64 desc = 0ULL;

    if (!api || !out_pa || table_pa == 0ULL)
        return false;
    if (((gva >> 55) & 1ULL) != 0ULL)
        return false;

    untagged = gva & 0x00FFFFFFFFFFFFFFULL;
    if ((untagged >> eff_bits) != 0ULL)
        return false;

    while (level < 3U) {
        __u32 shift = (level == 0U) ? 39U : ((level == 1U) ? 30U : 21U);
        __u64 idx_off = ((untagged >> shift) & 0x1FFULL) * 8ULL;
        __u64 dtype;

        if (!api->read_phys(table_pa + idx_off, &desc, 8ULL))
            return false;
        if ((desc & 1ULL) == 0ULL)
            return false;
        dtype = desc & 3ULL;
        if (dtype == 3ULL) {
            table_pa = desc & EL2_PTE_OA_MASK;
            level++;
        } else if (dtype == 1ULL && (level == 1U || level == 2U)) {
            __u64 block_mask = (1ULL << shift) - 1ULL;
            __u64 base = (desc & EL2_PTE_OA_MASK) & ~block_mask;
            *out_pa = base | (untagged & block_mask);
            if (out_writable) {
                bool ap_el0 = ((desc >> 6) & 1ULL) != 0ULL;
                bool ap_ro  = ((desc >> 7) & 1ULL) != 0ULL;
                *out_writable = ap_el0 && !ap_ro;
            }
            return true;
        } else {
            return false;
        }
    }

    if (!api->read_phys(table_pa + ((untagged >> 12) & 0x1FFULL) * 8ULL, &desc, 8ULL))
        return false;
    if ((desc & 3ULL) != 3ULL)
        return false;

    *out_pa = (desc & EL2_PTE_OA_MASK) | (untagged & 0xFFFULL);
    if (out_writable) {
        bool ap_el0 = ((desc >> 6) & 1ULL) != 0ULL;
        bool ap_ro  = ((desc >> 7) & 1ULL) != 0ULL;
        *out_writable = ap_el0 && !ap_ro;
    }
    return true;
}

static bool s1_write_user_bytes(const struct rurihv_el2_mod_api *api,
                                __u64 pgd_pa,
                                __u64 gva,
                                __u32 va_bits,
                                const void *src,
                                size_t len)
{
    const __u8 *p = (const __u8 *)src;
    size_t done = 0;

    while (done < len) {
        __u64 cur_va = gva + (__u64)done;
        size_t page_rem = (size_t)(0x1000ULL - (cur_va & 0xFFFULL));
        size_t step = (len - done) < page_rem ? (len - done) : page_rem;
        __u64 pa = 0ULL;
        bool writable = false;

        if (!s1_walk_user_va(api, pgd_pa, cur_va, va_bits, &pa, &writable) || !writable)
            return false;
        if (!api->write_phys(pa, p + done, (__u64)step))
            return false;
        done += step;
    }
    return true;
}

struct el2_resolved_task {
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u64 pgd_pa;
    char  comm[16];
};

static bool resolve_task_by_pgd_or_tgid(const struct rurihv_el2_mod_api *api,
                                        __u64 init_task_kva,
                                        const struct ruri_lsp_btf_offsets *btf,
                                        __u64 want_pgd_pa,
                                        __u32 want_tgid,
                                        struct el2_resolved_task *out)
{
    __u64 head_kva, cur_kva;
    __u64 clean_want_pgd = want_pgd_pa & EL2_TTBR_BADDR_MASK;
    __u32 steps = 0U;

    if (!api || !btf || !out || init_task_kva == 0ULL)
        return false;

    head_kva = init_task_kva + (__u64)btf->task_tasks_off;
    if (!api->read_kva(head_kva, &cur_kva, 8ULL))
        return false;

    while (cur_kva != 0ULL && cur_kva != head_kva && steps < 4096U) {
        __u64 task_kva = cur_kva - (__u64)btf->task_tasks_off;
        __u64 mm_kva = 0ULL, cred_kva = 0ULL;
        __u32 tgid = 0U;

        steps++;
        if (!api->read_kva(task_kva + (__u64)btf->task_mm_off, &mm_kva, 8ULL))
            return false;
        if (!api->read_kva(task_kva + (__u64)btf->task_tgid_off, &tgid, 4ULL))
            return false;

        if (mm_kva != 0ULL) {
            __u64 pgd_kva = 0ULL, pgd_pa = 0ULL;
            if (api->read_kva(mm_kva + (__u64)btf->mm_pgd_off, &pgd_kva, 8ULL) &&
                api->kva_to_pa(pgd_kva, &pgd_pa)) {
                pgd_pa &= EL2_TTBR_BADDR_MASK;
                if ((clean_want_pgd != 0ULL && pgd_pa == clean_want_pgd) ||
                    (want_tgid != 0U && tgid == want_tgid)) {
                    __u32 uid = 0U, pid = 0U;
                    if (api->read_kva(task_kva + (__u64)btf->task_cred_off, &cred_kva, 8ULL) &&
                        cred_kva != 0ULL) {
                        (void)api->read_kva(cred_kva + (__u64)btf->cred_uid_off, &uid, 4ULL);
                    }
                    (void)api->read_kva(task_kva + (__u64)btf->task_pid_off, &pid, 4ULL);
                    el2_memzero(out->comm, sizeof(out->comm));
                    (void)api->read_kva(task_kva + (__u64)btf->task_comm_off, out->comm, 16ULL);
                    out->pid = pid;
                    out->tgid = tgid;
                    out->uid = uid;
                    out->pgd_pa = pgd_pa;
                    return true;
                }
            }
        }
        if (!api->read_kva(cur_kva, &cur_kva, 8ULL))
            return false;
    }
    return false;
}

#endif /* RURI_LSPOSED_EL2_ARCH_H */
