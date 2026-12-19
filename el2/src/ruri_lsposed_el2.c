/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * RuriLSPosed NS-EL2 Hardware Breakpoint & Stage-2 Hook Backend.
 *
 * Provides per-PGD hardware execution comparators (DBGBVR0..5_EL1) and
 * 4KB-granule VMID 1 Stage-2 XN page-table overflow for LSPlant callbacks.
 */

#include "el2_arch.h"
#include "el2_s2_overlay.h"
#include "el2_insn_emu.h"

struct ruri_hook_slot {
    bool  active;
    __u8  hw_idx;      /* 0..5 when resident in DBGBVR, 0xFF when in Stage-2 XN */
    __u16 lru_tick;
    __u32 orig_insn0;
    __u64 target_va;
    __u64 target_ipa;
    __u64 replace_va;
};

struct ruri_proc_ctx {
    bool   active;
    __u16  asid;
    __u16  hook_count;
    __u16  lru_clock;
    __u32  tgid;
    __u32  uid;
    __u64  pgd_pa;
    __u64  session_cookie;
    __u64  cntvoff_ticks;
    __u64  hw_bvr[EL2_BRP_SLOTS];
    __u64  hw_bcr[EL2_BRP_SLOTS];
    __u8   hw_hook_idx[EL2_BRP_SLOTS]; /* index into hooks[], or 0xFF */
    struct ruri_hook_slot hooks[RURI_LSP_MAX_HOOKS_PER_PROC];
};

struct ruri_step_ctx {
    bool  active;
    bool  relaxed_s2;
    __u32 proc_idx;
    __u64 tid;
    __u64 step_va;
    __u64 step_ipa;
};

static const void *g_pkvm_ops;
static const struct rurihv_el2_mod_api *g_api;
static struct rurihv_el2_core_env g_env;
static struct el2_spinlock g_lock;

static bool g_enabled = true;
static __u32 g_va_bits = 39U;
static __u64 g_active_cntvoff;
static __u64 g_prng_state = 0x525552494C535031ULL;

static struct ruri_lsp_btf_offsets g_btf = {
    .task_tasks_off = 1608U,
    .task_mm_off    = 1688U,
    .task_pid_off   = 1816U,
    .task_tgid_off  = 1820U,
    .task_cred_off  = 2312U,
    .task_comm_off  = 2328U,
    .mm_pgd_off     = 104U,
    .cred_uid_off   = 8U,
};

static __u32 g_scoped_uids[RURI_LSP_MAX_SCOPED_UIDS];
static __u32 g_scoped_uid_count;

struct ruri_unscoped_entry {
    __u64 pgd_pa;
    __u16 asid;
    __u16 valid;
};

static struct el2_s2_overlay g_s2;
static struct ruri_proc_ctx g_procs[RURI_LSP_MAX_PROCS];
static struct ruri_unscoped_entry g_unscoped_cache[256];
static struct ruri_step_ctx g_steps[EL2_MAX_CPUS];
static __s32 g_cpu_proc[EL2_MAX_CPUS];
static __u64 g_cpu_guest_mdscr[EL2_MAX_CPUS];

static __u64 g_stat_hook_hits;
static __u64 g_stat_tramp_hits;

static __u64 next_cookie_locked(void)
{
    __u64 x = g_prng_state ^ (el2_read_cntpct_el0() + 0x9E3779B97F4A7C15ULL);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_prng_state = x;
    return (x * 0x2545F4914F6CDD1DULL) | 1ULL;
}

static bool is_uid_scoped_locked(__u32 uid)
{
    if (g_api && !g_api->is_uid_in_scope(uid))
        return false;
    if (g_scoped_uid_count == 0U)
        return false;
    for (__u32 i = 0; i < g_scoped_uid_count; ++i) {
        if (g_scoped_uids[i] == uid)
            return true;
    }
    return false;
}

static int find_proc_by_pgd_locked(__u64 pgd_pa)
{
    __u64 clean = pgd_pa & EL2_TTBR_BADDR_MASK;
    if (clean == 0ULL)
        return -1;
    for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i) {
        if (g_procs[i].active && g_procs[i].pgd_pa == clean)
            return (int)i;
    }
    return -1;
}

static void release_proc_locked(__u32 idx)
{
    struct ruri_proc_ctx *p = &g_procs[idx];
    if (!p->active)
        return;
    for (__u32 h = 0; h < RURI_LSP_MAX_HOOKS_PER_PROC; ++h) {
        if (p->hooks[h].active && p->hooks[h].hw_idx == 0xFFU)
            el2_s2_remove_page_xn(&g_s2, p->hooks[h].target_ipa);
    }
    el2_memzero(p, sizeof(*p));
    for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s)
        p->hw_hook_idx[s] = 0xFFU;
}

static void rebuild_proc_hw_regs_locked(struct ruri_proc_ctx *p)
{
    for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s) {
        __u8 hidx = p->hw_hook_idx[s];
        if (hidx < RURI_LSP_MAX_HOOKS_PER_PROC && p->hooks[hidx].active) {
            p->hw_bvr[s] = p->hooks[hidx].target_va & ~3ULL;
            p->hw_bcr[s] = EL2_DBGBCR_EL0_EXEC;
        } else {
            p->hw_hook_idx[s] = 0xFFU;
            p->hw_bvr[s] = 0ULL;
            p->hw_bcr[s] = 0ULL;
        }
    }
}

static void apply_cpu_hw_state(__u32 cpu, int proc_idx, __u64 tid)
{
#if defined(__aarch64__)
    __u64 zero_arr[EL2_BRP_SLOTS] = {0, 0, 0, 0, 0, 0};

    if (cpu >= EL2_MAX_CPUS)
        return;

    if (!g_enabled || proc_idx < 0 || !g_procs[proc_idx].active) {
        g_cpu_proc[cpu] = -1;
        el2_write_brp_regs(zero_arr, zero_arr);
        el2_set_fgt_debug_traps(false);
        el2_set_debug_traps(false, false, g_cpu_guest_mdscr[cpu]);
        el2_write_cntvoff_el2(0ULL);
        if (g_s2.host_vttbr_el2 != 0ULL)
            el2_switch_vttbr_el2(g_s2.host_vttbr_el2);
        if (g_api)
            g_api->set_cpu_pmu_armed(false);
        return;
    }

    {
        struct ruri_proc_ctx *p = &g_procs[proc_idx];
        __u64 bvr[EL2_BRP_SLOTS];
        __u64 bcr[EL2_BRP_SLOTS];
        bool stepping = g_steps[cpu].active && g_steps[cpu].tid == tid;
        __u64 vttbr = (g_s2.initialized && g_s2.active_xn_pages > 0U)
            ? el2_s2_vmid1_vttbr(&g_s2)
            : g_s2.host_vttbr_el2;

        for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s) {
            bvr[s] = p->hw_bvr[s];
            bcr[s] = (stepping && bvr[s] == (g_steps[cpu].step_va & ~3ULL)) ? 0ULL : p->hw_bcr[s];
        }

        g_cpu_proc[cpu] = proc_idx;
        g_active_cntvoff = p->cntvoff_ticks;
        el2_write_brp_regs(bvr, bcr);
        el2_set_fgt_debug_traps(true);
        el2_set_debug_traps(true, stepping, g_cpu_guest_mdscr[cpu]);
        el2_write_cntvoff_el2(p->cntvoff_ticks);
        if (vttbr != 0ULL)
            el2_switch_vttbr_el2(vttbr);
        if (g_api)
            g_api->set_cpu_pmu_armed(true);
    }
#else
    (void)cpu;
    (void)proc_idx;
    (void)tid;
#endif
}

static int ensure_proc_for_pgd_locked(__u64 ttbr0);

static int bind_direct_pgd_locked(__u64 ttbr0)
{
    __u64 pgd_pa = ttbr0 & EL2_TTBR_BADDR_MASK;
    __u16 asid = (__u16)(ttbr0 >> 48);
    int idx = find_proc_by_pgd_locked(pgd_pa);
    struct el2_resolved_task task;
    int free_slot = -1;

    if (pgd_pa == 0ULL)
        return -1;
    if (idx >= 0) {
        if (asid != 0U)
            g_procs[idx].asid = asid;
        return idx;
    }
    for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i) {
        if (!g_procs[i].active) {
            free_slot = (int)i;
            break;
        }
    }
    if (free_slot < 0)
        return -1;

    el2_memzero(&g_procs[free_slot], sizeof(g_procs[free_slot]));
    for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s)
        g_procs[free_slot].hw_hook_idx[s] = 0xFFU;
    g_procs[free_slot].active = true;
    g_procs[free_slot].asid = asid;
    g_procs[free_slot].pgd_pa = pgd_pa;
    g_procs[free_slot].session_cookie = next_cookie_locked();
    if (resolve_task_by_pgd_or_tgid(g_api, g_env.init_task_kva, &g_btf, pgd_pa, 0U, &task)) {
        g_procs[free_slot].tgid = task.tgid;
        g_procs[free_slot].uid = task.uid;
    }
    return free_slot;
}

static int resolve_or_cache_pgd_locked(__u64 ttbr0)
{
    __u64 pgd_pa = ttbr0 & EL2_TTBR_BADDR_MASK;
    __u16 asid = (__u16)(ttbr0 >> 48);
    __u32 bucket;
    int idx;

    if (pgd_pa == 0ULL)
        return -1;

    idx = find_proc_by_pgd_locked(pgd_pa);
    if (idx >= 0) {
        if (g_procs[idx].asid == 0U && asid != 0U)
            g_procs[idx].asid = asid;
        if (g_procs[idx].asid == asid || asid == 0U)
            return idx;
    }

    if (g_scoped_uid_count == 0U || g_btf.task_mm_off == 0U)
        return -1;

    /* Filter kernel reserved_pg_dir / init_mm inside kimage */
    if (g_env.kimage_start_kva != 0ULL && g_env.kimage_end_kva > g_env.kimage_start_kva) {
        __u64 kstart_pa = 0ULL, kend_pa = 0ULL;
        if (g_api->kva_to_pa(g_env.kimage_start_kva, &kstart_pa) &&
            g_api->kva_to_pa(g_env.kimage_end_kva - 1ULL, &kend_pa)) {
            if (pgd_pa >= kstart_pa && pgd_pa <= kend_pa)
                return -1;
        }
    }

    bucket = (__u32)(((pgd_pa >> 12) ^ (__u64)asid) & 0xFFULL);
    if (g_unscoped_cache[bucket].valid != 0U &&
        g_unscoped_cache[bucket].pgd_pa == pgd_pa &&
        g_unscoped_cache[bucket].asid == asid)
        return -1;

    idx = ensure_proc_for_pgd_locked(ttbr0);
    if (idx < 0) {
        g_unscoped_cache[bucket].pgd_pa = pgd_pa;
        g_unscoped_cache[bucket].asid = asid;
        g_unscoped_cache[bucket].valid = 1U;
    }
    return idx;
}

static int ensure_proc_for_pgd_locked(__u64 ttbr0)
{
    __u64 pgd_pa = ttbr0 & EL2_TTBR_BADDR_MASK;
    __u16 asid = (__u16)(ttbr0 >> 48);
    int idx = find_proc_by_pgd_locked(pgd_pa);
    struct el2_resolved_task task;
    int free_slot = -1;

    if (idx >= 0) {
        if (g_procs[idx].asid != asid && asid != 0U) {
            if (resolve_task_by_pgd_or_tgid(g_api, g_env.init_task_kva, &g_btf, pgd_pa, 0U, &task)) {
                if (task.tgid == g_procs[idx].tgid) {
                    g_procs[idx].asid = asid;
                    return idx;
                }
            }
            release_proc_locked((__u32)idx);
        } else {
            return idx;
        }
    }

    if (!resolve_task_by_pgd_or_tgid(g_api, g_env.init_task_kva, &g_btf, pgd_pa, 0U, &task))
        return -1;
    if (!is_uid_scoped_locked(task.uid))
        return -1;

    for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i) {
        if (!g_procs[i].active) {
            free_slot = (int)i;
            break;
        }
    }
    if (free_slot < 0)
        return -1;

    el2_memzero(&g_procs[free_slot], sizeof(g_procs[free_slot]));
    for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s)
        g_procs[free_slot].hw_hook_idx[s] = 0xFFU;
    g_procs[free_slot].active = true;
    g_procs[free_slot].asid = asid;
    g_procs[free_slot].tgid = task.tgid;
    g_procs[free_slot].uid = task.uid;
    g_procs[free_slot].pgd_pa = pgd_pa;
    g_procs[free_slot].session_cookie = next_cookie_locked();
    return free_slot;
}

static __s64 proc_add_hook_locked(struct ruri_proc_ctx *p, __u64 target_va, __u64 replace_va)
{
    __u64 target_pa = 0ULL;
    __u32 insn0 = 0U;
    int free_h = -1;
    int free_hw = -1;
    __u32 kind = RURI_LSP_PROLOGUE_GENERIC;

    if ((target_va & 3ULL) != 0ULL || (replace_va & 3ULL) != 0ULL)
        return -22;
    if (!s1_walk_user_va(g_api, p->pgd_pa, target_va, g_va_bits, &target_pa, NULL))
        return -14;
    if (!g_api->read_phys(target_pa, &insn0, 4ULL))
        return -14;

    for (__u32 i = 0; i < RURI_LSP_MAX_HOOKS_PER_PROC; ++i) {
        if (p->hooks[i].active && p->hooks[i].target_va == target_va) {
            p->hooks[i].replace_va = replace_va;
            if (insn0 == 0xd503233fU)
                kind = RURI_LSP_PROLOGUE_PACIASP;
            else if (insn0 == 0xd503237fU)
                kind = RURI_LSP_PROLOGUE_PACIBSP;
            return (__s64)((kind << 8) | i);
        }
        if (!p->hooks[i].active && free_h < 0)
            free_h = (int)i;
    }
    if (free_h < 0)
        return -28;

    for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s) {
        if (p->hw_hook_idx[s] == 0xFFU) {
            free_hw = (int)s;
            break;
        }
    }

    if (free_hw < 0) {
        if (!el2_s2_add_page_xn(&g_s2, g_api, target_pa))
            return -28;
    }

    p->hooks[free_h].active = true;
    p->hooks[free_h].orig_insn0 = insn0;
    p->hooks[free_h].target_va = target_va;
    p->hooks[free_h].target_ipa = target_pa;
    p->hooks[free_h].replace_va = replace_va;
    p->hooks[free_h].lru_tick = ++p->lru_clock;
    p->hook_count++;

    if (free_hw >= 0) {
        p->hooks[free_h].hw_idx = (__u8)free_hw;
        p->hw_hook_idx[free_hw] = (__u8)free_h;
        rebuild_proc_hw_regs_locked(p);
    } else {
        p->hooks[free_h].hw_idx = 0xFFU;
    }

    if (insn0 == 0xd503233fU)
        kind = RURI_LSP_PROLOGUE_PACIASP;
    else if (insn0 == 0xd503237fU)
        kind = RURI_LSP_PROLOGUE_PACIBSP;
    return (__s64)((kind << 8) | (__u32)free_h);
}

static __s64 proc_remove_hook_locked(struct ruri_proc_ctx *p, __u64 target_va)
{
    for (__u32 i = 0; i < RURI_LSP_MAX_HOOKS_PER_PROC; ++i) {
        if (p->hooks[i].active && p->hooks[i].target_va == target_va) {
            __u8 hw = p->hooks[i].hw_idx;
            if (hw < EL2_BRP_SLOTS) {
                p->hw_hook_idx[hw] = 0xFFU;
                /* Promote one Stage-2 overflow hook into the freed hardware slot */
                for (__u32 j = 0; j < RURI_LSP_MAX_HOOKS_PER_PROC; ++j) {
                    if (j != i && p->hooks[j].active && p->hooks[j].hw_idx == 0xFFU) {
                        el2_s2_remove_page_xn(&g_s2, p->hooks[j].target_ipa);
                        p->hooks[j].hw_idx = hw;
                        p->hw_hook_idx[hw] = (__u8)j;
                        break;
                    }
                }
                rebuild_proc_hw_regs_locked(p);
            } else {
                el2_s2_remove_page_xn(&g_s2, p->hooks[i].target_ipa);
            }
            el2_memzero(&p->hooks[i], sizeof(p->hooks[i]));
            if (p->hook_count > 0U)
                p->hook_count--;
            return 0;
        }
    }
    return -2;
}

static bool promote_page_hooks_to_hw_locked(struct ruri_proc_ctx *p, __u64 ipa_page)
{
    __u32 needed = 0U;
    for (__u32 i = 0; i < RURI_LSP_MAX_HOOKS_PER_PROC; ++i) {
        if (p->hooks[i].active &&
            p->hooks[i].hw_idx == 0xFFU &&
            (p->hooks[i].target_ipa & S2_PAGE_MASK) == ipa_page)
            needed++;
    }
    if (needed == 0U || needed > EL2_BRP_SLOTS)
        return false;

    for (__u32 i = 0; i < RURI_LSP_MAX_HOOKS_PER_PROC; ++i) {
        if (!p->hooks[i].active ||
            p->hooks[i].hw_idx != 0xFFU ||
            (p->hooks[i].target_ipa & S2_PAGE_MASK) != ipa_page)
            continue;

        int victim_slot = 0;
        __u16 best_tick = 0xFFFFU;
        for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s) {
            __u8 cur_h = p->hw_hook_idx[s];
            if (cur_h == 0xFFU) {
                victim_slot = (int)s;
                best_tick = 0U;
                break;
            }
            if ((p->hooks[cur_h].target_ipa & S2_PAGE_MASK) == ipa_page)
                continue;
            if (p->hooks[cur_h].lru_tick <= best_tick) {
                best_tick = p->hooks[cur_h].lru_tick;
                victim_slot = (int)s;
            }
        }

        {
            __u8 old_h = p->hw_hook_idx[victim_slot];
            if (old_h < RURI_LSP_MAX_HOOKS_PER_PROC && p->hooks[old_h].active) {
                if (!el2_s2_add_page_xn(&g_s2, g_api, p->hooks[old_h].target_ipa))
                    return false;
                p->hooks[old_h].hw_idx = 0xFFU;
            }
            el2_s2_remove_page_xn(&g_s2, p->hooks[i].target_ipa);
            p->hooks[i].hw_idx = (__u8)victim_slot;
            p->hooks[i].lru_tick = ++p->lru_clock;
            p->hw_hook_idx[victim_slot] = (__u8)i;
        }
    }
    rebuild_proc_hw_regs_locked(p);
    return !el2_s2_is_page_xn(&g_s2, ipa_page);
}

static void begin_single_step_locked(__u32 cpu,
                                     __u32 proc_idx,
                                     __u64 tid,
                                     __u64 step_va,
                                     __u64 step_ipa,
                                     struct user_pt_regs *regs)
{
    bool relax = el2_s2_is_page_xn(&g_s2, step_ipa);
    if (relax)
        (void)el2_s2_set_temp_relax_xn(&g_s2, step_ipa, true);
    g_steps[cpu].active = true;
    g_steps[cpu].relaxed_s2 = relax;
    g_steps[cpu].proc_idx = proc_idx;
    g_steps[cpu].tid = tid;
    g_steps[cpu].step_va = step_va;
    g_steps[cpu].step_ipa = step_ipa;
    regs->pc = step_va;
    regs->pstate = (regs->pstate & ~EL2_PSTATE_BTYPE_MASK) | EL2_PSTATE_SS;
}

static int ruri_lsp_on_s2_perm_fault(struct user_pt_regs *regs, __u64 esr, __u64 ipa)
{
    __u32 ec = (__u32)((esr >> 26) & 0x3FULL);
    __u32 cpu;
    __u64 tid, pct0 = 0ULL, cyc0 = 0ULL;
    __u64 ipa_page = ipa & S2_PAGE_MASK;
    int p_idx;

    if (!g_api || ec != 0x20U || el2_is_from_el1(regs))
        return -1;

    g_api->get_trap_entry_stamp(&pct0, &cyc0);
    cpu = g_api->smp_processor_id();
    tid = g_api->current_el0_thread_id();

    el2_spin_lock(&g_lock);
    if (!el2_s2_is_page_xn(&g_s2, ipa)) {
        el2_spin_unlock(&g_lock);
        return -1;
    }

    p_idx = (cpu < EL2_MAX_CPUS) ? g_cpu_proc[cpu] : -1;
    if (p_idx < 0)
        p_idx = find_proc_by_pgd_locked(el2_read_ttbr0_el1());

    if (p_idx >= 0 && g_procs[p_idx].active) {
        struct ruri_proc_ctx *p = &g_procs[p_idx];
        for (__u32 i = 0; i < RURI_LSP_MAX_HOOKS_PER_PROC; ++i) {
            if (p->hooks[i].active && p->hooks[i].target_va == regs->pc) {
                p->hooks[i].lru_tick = ++p->lru_clock;
                regs->pc = p->hooks[i].replace_va;
                regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
                g_stat_hook_hits++;
                (void)promote_page_hooks_to_hw_locked(p, ipa_page);
                apply_cpu_hw_state(cpu, p_idx, tid);
                el2_spin_unlock(&g_lock);
                g_api->commit_trap_exit_stamp(pct0, cyc0);
                return 0;
            }
        }
        if (promote_page_hooks_to_hw_locked(p, ipa_page)) {
            apply_cpu_hw_state(cpu, p_idx, tid);
            el2_spin_unlock(&g_lock);
            g_api->commit_trap_exit_stamp(pct0, cyc0);
            return 0;
        }
        if (cpu < EL2_MAX_CPUS) {
            begin_single_step_locked(cpu, (__u32)p_idx, tid, regs->pc, ipa, regs);
            apply_cpu_hw_state(cpu, p_idx, tid);
            el2_spin_unlock(&g_lock);
            return 0;
        }
    }

    el2_spin_unlock(&g_lock);
    return -1;
}

static bool ruri_lsp_on_resolve_ipa(__u64 far_el2, __u64 *out_ipa)
{
    __u64 pgd_pa, pa = 0ULL;
    bool hit = false;

    if (!g_api || !out_ipa || ((far_el2 >> 55) & 1ULL) != 0ULL)
        return false;

    pgd_pa = el2_read_ttbr0_el1() & EL2_TTBR_BADDR_MASK;
    if (!s1_walk_user_va(g_api, pgd_pa, far_el2, g_va_bits, &pa, NULL))
        return false;

    el2_spin_lock(&g_lock);
    hit = el2_s2_is_page_xn(&g_s2, pa);
    el2_spin_unlock(&g_lock);

    if (hit)
        *out_ipa = pa;
    return hit;
}

static void ruri_lsp_on_host_s2_sync(__u64 ipa)
{
    if (!g_api)
        return;
    el2_spin_lock(&g_lock);
    (void)el2_s2_sync_ipa_from_vmid0(&g_s2, g_api, ipa);
    el2_spin_unlock(&g_lock);
}

static bool ruri_lsp_on_trap(struct user_pt_regs *regs, __u64 esr, __u64 far_val)
{
    __u32 ec = (__u32)((esr >> 26) & 0x3FULL);
    __u32 cpu;
    __u64 tid, pct0 = 0ULL, cyc0 = 0ULL;

    (void)far_val;
    if (!g_api)
        return false;

    g_api->get_trap_entry_stamp(&pct0, &cyc0);
    cpu = g_api->smp_processor_id();
    tid = g_api->current_el0_thread_id();

    switch (ec) {
    case 0x18U: {
        __u32 iss     = (__u32)(esr & 0x01FFFFFFULL);
        bool  is_read = (iss & 1U) != 0U;
        __u32 crm     = (iss >> 1) & 0xFU;
        __u32 rt      = (iss >> 5) & 0x1FU;
        __u32 crn     = (iss >> 10) & 0xFU;
        __u32 op1     = (iss >> 14) & 0x7U;
        __u32 op2     = (iss >> 17) & 0x7U;
        __u32 op0     = (iss >> 20) & 0x3U;

        /* TTBR0_EL1 context-switch trap */
        if (op0 == 3U && op1 == 0U && crn == 2U && crm == 0U && op2 == 0U && !is_read) {
            __u64 new_ttbr0 = (rt < 31U) ? regs->regs[rt] : 0ULL;
            int p_idx;
            el2_write_ttbr0_el1(new_ttbr0);
            regs->pc += 4ULL;

            el2_spin_lock(&g_lock);
            p_idx = g_enabled ? resolve_or_cache_pgd_locked(new_ttbr0) : -1;
            if (p_idx >= 0 || (cpu < EL2_MAX_CPUS && g_cpu_proc[cpu] >= 0))
                apply_cpu_hw_state(cpu, p_idx, 0ULL);
            el2_spin_unlock(&g_lock);
            return true;
        }

        /*
         * All op0 == 2 debug system registers (crn == 0: DBGBVR/BCR/WVR/WCR/MDSCR,
         * crn == 1: OSLAR_EL1 / OSDLR_EL1 / DBGPRCR_EL1 accessed during PSCI cpuidle
         * suspend & resume when MDCR_EL2.TDE == 1 or HDFGRTR/WTR_EL2 is armed).
         */
        if (op0 == 2U) {
            if (!el2_is_from_el1(regs)) {
                g_api->reflect_sync_to_el1(regs, esr);
                return true;
            }
            if (is_read) {
                if (rt < 31U) {
                    regs->regs[rt] =
                        (op1 == 0U && crn == 0U && crm == 2U && op2 == 2U && cpu < EL2_MAX_CPUS)
                            ? g_cpu_guest_mdscr[cpu]
                            : 0ULL;
                }
            } else {
                __u64 val = (rt < 31U) ? regs->regs[rt] : 0ULL;
                if (op1 == 0U && crn == 0U && crm == 2U && op2 == 2U && cpu < EL2_MAX_CPUS) {
                    g_cpu_guest_mdscr[cpu] = val;
                    el2_spin_lock(&g_lock);
                    if (g_cpu_proc[cpu] >= 0)
                        apply_cpu_hw_state(cpu, g_cpu_proc[cpu], tid);
                    el2_spin_unlock(&g_lock);
                } else if (op1 == 0U && crn == 1U && crm == 0U && op2 == 4U) {
#if defined(__aarch64__)
                    __asm__ volatile("msr oslar_el1, %0\nisb" :: "r"(val) : "memory");
#endif
                    if (cpu < EL2_MAX_CPUS) {
                        el2_spin_lock(&g_lock);
                        if (g_cpu_proc[cpu] >= 0)
                            apply_cpu_hw_state(cpu, g_cpu_proc[cpu], tid);
                        el2_spin_unlock(&g_lock);
                    }
                }
            }
            regs->pc += 4ULL;
            return true;
        }

        /* Must return false so pKVM handles host PSCI cpu_do_suspend / SVE / IMPDEF sysreg traps */
        return false;
    }

    case 0x30U: {
        int p_idx;
        if (el2_is_from_el1(regs)) {
            g_api->reflect_sync_to_el1(regs, esr);
            return true;
        }
        el2_spin_lock(&g_lock);
        p_idx = (cpu < EL2_MAX_CPUS && g_cpu_proc[cpu] >= 0)
            ? g_cpu_proc[cpu]
            : find_proc_by_pgd_locked(el2_read_ttbr0_el1());
        if (p_idx >= 0 && g_procs[p_idx].active) {
            struct ruri_proc_ctx *p = &g_procs[p_idx];
            for (__u32 i = 0; i < RURI_LSP_MAX_HOOKS_PER_PROC; ++i) {
                if (p->hooks[i].active && p->hooks[i].target_va == regs->pc) {
                    p->hooks[i].lru_tick = ++p->lru_clock;
                    regs->pc = p->hooks[i].replace_va;
                    regs->pstate &= ~EL2_PSTATE_BTYPE_MASK;
                    g_stat_hook_hits++;
                    el2_spin_unlock(&g_lock);
                    g_api->commit_trap_exit_stamp(pct0, cyc0);
                    return true;
                }
            }
        }
        el2_spin_unlock(&g_lock);
        g_api->reflect_sync_to_el1(regs, esr);
        return true;
    }

    case 0x32U: {
        if (cpu < EL2_MAX_CPUS) {
            el2_spin_lock(&g_lock);
            if (g_steps[cpu].active) {
                int p_idx = (int)g_steps[cpu].proc_idx;
                if (g_steps[cpu].relaxed_s2)
                    (void)el2_s2_set_temp_relax_xn(&g_s2, g_steps[cpu].step_ipa, false);
                el2_memzero(&g_steps[cpu], sizeof(g_steps[cpu]));
                regs->pstate &= ~EL2_PSTATE_SS;
                apply_cpu_hw_state(cpu, p_idx, tid);
                el2_spin_unlock(&g_lock);
                g_api->commit_trap_exit_stamp(pct0, cyc0);
                return true;
            }
            el2_spin_unlock(&g_lock);
        }
        g_api->reflect_sync_to_el1(regs, esr);
        return true;
    }

    case 0x3CU: {
        __u32 imm16 = (__u32)(esr & 0xFFFFULL);
        if (el2_is_from_el1(regs)) {
            g_api->reflect_sync_to_el1(regs, esr);
            return true;
        }

        /* Continuation trampoline stub: BRK #(0x5200 + slot) */
        if (imm16 >= RURI_LSP_BRK_TRAMP_BASE &&
            imm16 < RURI_LSP_BRK_TRAMP_BASE + RURI_LSP_MAX_HOOKS_PER_PROC) {
            __u32 slot = imm16 - RURI_LSP_BRK_TRAMP_BASE;
            int p_idx;
            el2_spin_lock(&g_lock);
            p_idx = (cpu < EL2_MAX_CPUS && g_cpu_proc[cpu] >= 0)
                ? g_cpu_proc[cpu]
                : find_proc_by_pgd_locked(el2_read_ttbr0_el1());
            if (p_idx >= 0 && g_procs[p_idx].active && g_procs[p_idx].hooks[slot].active) {
                struct ruri_proc_ctx *p = &g_procs[p_idx];
                struct ruri_hook_slot *h = &p->hooks[slot];
                g_stat_tramp_hits++;
                if (emulate_a64_prologue_insn(
                        g_api, p->pgd_pa, g_va_bits, regs, h->target_va, h->orig_insn0)) {
                    el2_spin_unlock(&g_lock);
                    g_api->commit_trap_exit_stamp(pct0, cyc0);
                    return true;
                }
                if (cpu < EL2_MAX_CPUS) {
                    begin_single_step_locked(
                        cpu, (__u32)p_idx, tid, h->target_va, h->target_ipa, regs);
                    apply_cpu_hw_state(cpu, p_idx, tid);
                    el2_spin_unlock(&g_lock);
                    return true;
                }
            }
            el2_spin_unlock(&g_lock);
            g_api->reflect_sync_to_el1(regs, esr);
            return true;
        }

        /* Authenticated EL0 -> NS-EL2 hook management hypercall: BRK #0x51F0 */
        if (imm16 == RURI_LSP_BRK_HCALL_IMM) {
            __u64 subcmd = regs->regs[6];
            __u64 cookie = regs->regs[7];
            __u64 ttbr0  = el2_read_ttbr0_el1();

            if (g_enabled && cookie == 0x525552494C535044ULL && subcmd == RURI_LSP_HCALL_PING) {
                regs->regs[0] = (__u64)RURI_LSP_ABI_VERSION;
                regs->pc += 4ULL;
                g_api->commit_trap_exit_stamp(pct0, cyc0);
                return true;
            }

            el2_spin_lock(&g_lock);
            int p_idx = (cookie == 0x525552494C535044ULL)
                ? bind_direct_pgd_locked(ttbr0)
                : ensure_proc_for_pgd_locked(ttbr0);
            if (p_idx >= 0 && g_procs[p_idx].active &&
                (cookie == g_procs[p_idx].session_cookie || cookie == 0x525552494C535044ULL)) {
                struct ruri_proc_ctx *p = &g_procs[p_idx];
                __s64 ret = -22;
                bool arm_hfg = false;
                if (subcmd == RURI_LSP_HCALL_PING) {
                    ret = (__s64)RURI_LSP_ABI_VERSION;
                } else if (subcmd == RURI_LSP_HCALL_HOOK_ADD) {
                    ret = proc_add_hook_locked(p, regs->regs[0], regs->regs[1]);
                    apply_cpu_hw_state(cpu, p_idx, tid);
                    arm_hfg = (ret >= 0);
                } else if (subcmd == RURI_LSP_HCALL_HOOK_REMOVE) {
                    ret = proc_remove_hook_locked(p, regs->regs[0]);
                    if (p->hook_count == 0U) {
                        release_proc_locked((__u32)p_idx);
                        apply_cpu_hw_state(cpu, -1, tid);
                    } else {
                        apply_cpu_hw_state(cpu, p_idx, tid);
                    }
                } else if (subcmd == RURI_LSP_HCALL_GET_STATS) {
                    ret = (__s64)p->hook_count;
                }
                regs->regs[0] = (__u64)ret;
                regs->pc += 4ULL;
                el2_spin_unlock(&g_lock);
                if (arm_hfg)
                    pkvm_ops_update_hfgwtr(g_pkvm_ops, EL2_HFGWTR_TTBR0_EL1_BIT, 0ULL);
                g_api->commit_trap_exit_stamp(pct0, cyc0);
                return true;
            }
            el2_spin_unlock(&g_lock);
        }

        g_api->reflect_sync_to_el1(regs, esr);
        return true;
    }

    default:
        return false;
    }
}

static void ruri_lsp_on_ctx_switch(__u32 cpu,
                                   __u64 next_pgd_pa,
                                   __u64 next_tid,
                                   __u32 next_uid,
                                   __u32 next_tgid,
                                   __u64 *out_bound_pgd)
{
    int p_idx;
    (void)next_uid;
    (void)next_tgid;
    if (out_bound_pgd)
        *out_bound_pgd = 0ULL;
    el2_spin_lock(&g_lock);
    p_idx = g_enabled ? find_proc_by_pgd_locked(next_pgd_pa) : -1;
    apply_cpu_hw_state(cpu, p_idx, next_tid);
    el2_spin_unlock(&g_lock);
}

static bool has_active_proc_locked(void)
{
    for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i) {
        if (g_procs[i].active)
            return true;
    }
    return false;
}

static void ruri_lsp_on_cpu_sync(__u32 cpu, __u64 cur_tid, bool enable, __u32 target_hint)
{
    int p_idx;
    bool arm_hfg;
    (void)target_hint;

    el2_spin_lock(&g_lock);
    arm_hfg = enable && g_enabled && (g_scoped_uid_count > 0U || has_active_proc_locked());
    p_idx = arm_hfg ? ensure_proc_for_pgd_locked(el2_read_ttbr0_el1()) : -1;
    apply_cpu_hw_state(cpu, p_idx, cur_tid);
    el2_spin_unlock(&g_lock);

    if (arm_hfg)
        pkvm_ops_update_hfgwtr(g_pkvm_ops, EL2_HFGWTR_TTBR0_EL1_BIT, 0ULL);
    else
        pkvm_ops_update_hfgwtr(g_pkvm_ops, 0ULL, EL2_HFGWTR_TTBR0_EL1_BIT);
}

static __s64 ruri_lsp_on_call(__u32 cmd,
                              const __u64 args[4],
                              __u64 out_result[2],
                              __u8 *aux_buf,
                              __u32 aux_len)
{
    out_result[0] = 0ULL;
    out_result[1] = 0ULL;

    switch (cmd) {
    case RURI_LSP_CMD_GET_STATUS: {
        struct ruri_lsp_status st;
        __u32 active_p = 0U, total_h = 0U;
        if (!aux_buf || aux_len < sizeof(st))
            return -22;
        el2_memzero(&st, sizeof(st));
        el2_spin_lock(&g_lock);
        for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i) {
            if (g_procs[i].active) {
                active_p++;
                total_h += g_procs[i].hook_count;
            }
        }
        st.abi_version      = RURI_LSP_ABI_VERSION;
        st.enabled          = g_enabled ? 1U : 0U;
        st.configured       = 1U;
        st.s2_ready         = g_s2.initialized ? 1U : 0U;
        st.scoped_uid_count = g_scoped_uid_count;
        st.active_procs     = active_p;
        st.total_hooks      = total_h;
        st.s2_guarded_pages = g_s2.active_xn_pages;
        st.total_hook_hits  = g_stat_hook_hits;
        st.total_tramp_hits = g_stat_tramp_hits;
        el2_spin_unlock(&g_lock);

        el2_memcpy(aux_buf, &st, sizeof(st));
        out_result[0] = active_p;
        out_result[1] = total_h;
        return 0;
    }

    case RURI_LSP_CMD_SYNC_UIDS: {
        __u32 count = (__u32)args[0];
        bool should_arm;
        if (count > RURI_LSP_MAX_SCOPED_UIDS)
            count = RURI_LSP_MAX_SCOPED_UIDS;
        if (count > 0U && (!aux_buf || aux_len < count * sizeof(__u32)))
            return -22;

        el2_spin_lock(&g_lock);
        el2_memzero(g_unscoped_cache, sizeof(g_unscoped_cache));
        g_scoped_uid_count = count;
        if (count > 0U)
            el2_memcpy(g_scoped_uids, aux_buf, (size_t)count * sizeof(__u32));
        should_arm = g_enabled && (g_scoped_uid_count > 0U || has_active_proc_locked());
        el2_spin_unlock(&g_lock);

        g_api->request_cpu_sync_ipi(should_arm);
        out_result[0] = count;
        return 0;
    }

    case RURI_LSP_CMD_SET_ENABLED: {
        bool en = args[0] != 0ULL;
        bool should_arm;
        el2_spin_lock(&g_lock);
        g_enabled = en;
        should_arm = g_enabled && (g_scoped_uid_count > 0U || has_active_proc_locked());
        el2_spin_unlock(&g_lock);
        g_api->request_cpu_sync_ipi(should_arm);
        return 0;
    }

    case RURI_LSP_CMD_CLEAR_CACHES: {
        bool should_arm;
        el2_spin_lock(&g_lock);
        el2_memzero(g_unscoped_cache, sizeof(g_unscoped_cache));
        for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i)
            release_proc_locked(i);
        should_arm = g_enabled && (g_scoped_uid_count > 0U);
        el2_spin_unlock(&g_lock);
        g_api->request_cpu_sync_ipi(should_arm);
        return 0;
    }

    case RURI_LSP_CMD_SET_BTF: {
        if (!aux_buf || aux_len < sizeof(struct ruri_lsp_btf_offsets))
            return -22;
        el2_spin_lock(&g_lock);
        el2_memcpy(&g_btf, aux_buf, sizeof(g_btf));
        el2_spin_unlock(&g_lock);
        return 0;
    }

    case RURI_LSP_CMD_ATTACH_PROC: {
        __u32 tgid = (__u32)args[0];
        struct el2_resolved_task task;
        int idx;
        if (tgid == 0U)
            return -22;
        el2_spin_lock(&g_lock);
        if (!resolve_task_by_pgd_or_tgid(g_api, g_env.init_task_kva, &g_btf, 0ULL, tgid, &task)) {
            el2_spin_unlock(&g_lock);
            return -3;
        }
        /* Ensure UID is in g_scoped_uids */
        if (!is_uid_scoped_locked(task.uid) && g_scoped_uid_count < RURI_LSP_MAX_SCOPED_UIDS)
            g_scoped_uids[g_scoped_uid_count++] = task.uid;
        idx = find_proc_by_pgd_locked(task.pgd_pa);
        if (idx < 0) {
            for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i) {
                if (!g_procs[i].active) {
                    idx = (int)i;
                    el2_memzero(&g_procs[i], sizeof(g_procs[i]));
                    for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s)
                        g_procs[i].hw_hook_idx[s] = 0xFFU;
                    g_procs[i].active = true;
                    g_procs[i].tgid = task.tgid;
                    g_procs[i].uid = task.uid;
                    g_procs[i].pgd_pa = task.pgd_pa;
                    g_procs[i].session_cookie = next_cookie_locked();
                    break;
                }
            }
        }
        if (idx < 0) {
            el2_spin_unlock(&g_lock);
            return -28;
        }
        out_result[0] = g_procs[idx].session_cookie;
        out_result[1] = task.pgd_pa;
        el2_spin_unlock(&g_lock);
        g_api->request_cpu_sync_ipi(true);
        return 0;
    }

    default:
        return -38;
    }
}

int el2_mod_init(const struct pkvm_module_ops *ops, const struct rurihv_el2_mod_api *api)
{
    int rc;

    if (!api || api->abi_version != RURIHV_EL2_MOD_ABI_VERSION)
        return -22;

    g_pkvm_ops = (const void *)ops;
    g_api = api;
    api->get_core_env(&g_env);
    api->reset_s2_pool();

    for (__u32 c = 0; c < EL2_MAX_CPUS; ++c) {
        g_cpu_proc[c] = -1;
        g_cpu_guest_mdscr[c] = 0ULL;
        el2_memzero(&g_steps[c], sizeof(g_steps[c]));
    }
    for (__u32 i = 0; i < RURI_LSP_MAX_PROCS; ++i) {
        el2_memzero(&g_procs[i], sizeof(g_procs[i]));
        for (__u32 s = 0; s < EL2_BRP_SLOTS; ++s)
            g_procs[i].hw_hook_idx[s] = 0xFFU;
    }

    if (g_env.vmid0_pgd_pa != 0ULL) {
        (void)el2_s2_init(
            &g_s2, api, g_env.vmid0_pgd_pa, g_env.s2_start_level, g_env.s2_ia_bits);
    }

    api->bind_target_cntvoff_ptr(&g_active_cntvoff);

    rc = api->register_trap_hook(api->mod_id, ruri_lsp_on_trap);
    if (rc != 0)
        goto err_out;
    rc = api->register_s2_perm_hook(
        api->mod_id, ruri_lsp_on_s2_perm_fault, ruri_lsp_on_resolve_ipa, ruri_lsp_on_host_s2_sync);
    if (rc != 0)
        goto err_trap;
    rc = api->register_ctx_switch_hook(api->mod_id, ruri_lsp_on_ctx_switch, ruri_lsp_on_cpu_sync);
    if (rc != 0)
        goto err_s2;
    rc = api->register_call_hook(api->mod_id, ruri_lsp_on_call);
    if (rc != 0)
        goto err_ctx;

    api->request_cpu_sync_ipi(false);
    return 0;

err_ctx:
    api->unregister_ctx_switch_hook(api->mod_id);
err_s2:
    api->unregister_s2_perm_hook(api->mod_id);
err_trap:
    api->unregister_trap_hook(api->mod_id);
err_out:
    api->bind_target_cntvoff_ptr(NULL);
    g_api = NULL;
    return rc;
}

void el2_mod_exit(void)
{
    if (!g_api)
        return;

    g_enabled = false;
    g_api->unregister_call_hook(g_api->mod_id);
    g_api->unregister_ctx_switch_hook(g_api->mod_id);
    g_api->unregister_s2_perm_hook(g_api->mod_id);
    g_api->unregister_trap_hook(g_api->mod_id);

    pkvm_ops_update_hfgwtr(g_pkvm_ops, 0ULL, EL2_HFGWTR_TTBR0_EL1_BIT);
    g_api->bind_target_cntvoff_ptr(NULL);
    g_api->reset_cntvoff_tracker();
    g_api->reset_s2_pool();
    g_api->request_cpu_sync_ipi(false);
    g_api = NULL;
}
