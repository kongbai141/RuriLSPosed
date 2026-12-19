/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RURIHV_UAPI_EL2_MODULE_H
#define RURIHV_UAPI_EL2_MODULE_H

#include "abi.h"
#if !defined(__KERNEL__) && !defined(__cplusplus)
#include <stdbool.h>
#endif

struct pkvm_module_ops;
#ifdef __KERNEL__
#include <asm/ptrace.h>
#else
struct user_pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};
#endif

/*
 * Platform & shared-ring environment snapshot exported by RuriHV EL2 Core to modules.
 */
struct rurihv_el2_core_env {
    __u64 init_task_kva;
    __u64 kimage_start_kva;
    __u64 kimage_end_kva;
    __u64 vmid0_pgd_pa;
    __u32 s2_ia_bits;
    __u32 s2_start_level;
    __u32 s2_xom_supported;
    __u32 ring_slots;
    __u8 *ring_hyp_base;
    __u8  session_key[32];
};

/*
 * Synchronous EL2 exception hook (`EC = 0x18, 0x30..0x3C`, etc.).
 * `regs->{pc, pstate, sp}` are pre-synchronized from `ELR_EL2`, `SPSR_EL2`, `SP_EL0`.
 * Return `true` when consumed (Core writes `regs` back to HW and `eret`s), or `false` to chain.
 */
typedef bool (*rurihv_el2_trap_hook_t)(struct user_pt_regs *regs,
                                        __u64 esr_el2,
                                        __u64 far_el2);

/*
 * Host Stage-2 permission fault hook (`EC = 0x20 / 0x24`, `(esr & 0x3C) == 0xC`).
 * Return `0` when consumed, or `-1` to pass to next module / pKVM host_mmu.
 */
typedef int  (*rurihv_el2_s2_perm_hook_t)(struct user_pt_regs *regs,
                                           __u64 esr_el2,
                                           __u64 fault_ipa);
typedef bool (*rurihv_el2_resolve_ipa_hook_t)(__u64 far_el2, __u64 *out_ipa);
typedef void (*rurihv_el2_host_s2_sync_hook_t)(__u64 fault_ipa);

/*
 * Targeted context-switch & cross-CPU IPI synchronization hooks.
 */
typedef void (*rurihv_el2_ctx_switch_hook_t)(__u32 cpu,
                                              __u64 next_pgd_pa,
                                              __u64 next_tid,
                                              __u32 next_uid,
                                              __u32 next_tgid,
                                              __u64 *out_bound_pgd);
typedef void (*rurihv_el2_cpu_sync_hook_t)(__u32 cpu,
                                            __u64 cur_tid,
                                            bool enable,
                                            __u32 target_hint);

/*
 * Custom RPC command callback invoked in NS-EL2 via `RURIHV_PR_EL2_MOD_CALL`.
 * `aux_buf` points to the 4096-byte shared page in NS-EL2 (`aux_len` requested bytes).
 * 3-argument callbacks `(__u32 cmd, const __u64 args[4], __u64 out_result[2])` remain
 * 100% AAPCS64-compatible!
 */
typedef __s64 (*rurihv_el2_call_hook_t)(__u32 cmd,
                                         const __u64 args[4],
                                         __u64 out_result[2],
                                         __u8 *aux_buf,
                                         __u32 aux_len);

/*
 * RuriHV NS-EL2 Hypervisor Framework Runtime API passed as `x1` to `el2_mod_init(ops, api)`.
 */
struct rurihv_el2_mod_api {
    __u32 abi_version;
    __u32 mod_id;
    const struct pkvm_module_ops *pkvm_ops;

    /* Hook Bus Registration */
    int   (*register_trap_hook)(__u32 mod_id, rurihv_el2_trap_hook_t fn);
    void  (*unregister_trap_hook)(__u32 mod_id);
    int   (*register_s2_perm_hook)(__u32 mod_id,
                                   rurihv_el2_s2_perm_hook_t perm_fn,
                                   rurihv_el2_resolve_ipa_hook_t resolve_ipa_fn,
                                   rurihv_el2_host_s2_sync_hook_t host_sync_fn);
    void  (*unregister_s2_perm_hook)(__u32 mod_id);
    int   (*register_ctx_switch_hook)(__u32 mod_id,
                                      rurihv_el2_ctx_switch_hook_t ctx_fn,
                                      rurihv_el2_cpu_sync_hook_t sync_fn);
    void  (*unregister_ctx_switch_hook)(__u32 mod_id);
    int   (*register_call_hook)(__u32 mod_id, rurihv_el2_call_hook_t fn);
    void  (*unregister_call_hook)(__u32 mod_id);

    /* Platform Environment, Memory Translation & Stage-2 Page Pool */
    void  (*get_core_env)(struct rurihv_el2_core_env *out_env);
    bool  (*kva_to_pa)(__u64 kva, __u64 *out_pa);
    bool  (*read_phys)(__u64 pa, void *dst, __u64 len);
    bool  (*write_phys)(__u64 pa, const void *src, __u64 len);
    bool  (*read_kva)(__u64 kva, void *dst, __u64 len);
    void *(*pa_to_hyp_va)(__u64 pa);
    bool  (*alloc_s2_pages)(__u32 count, __u64 **out_hyp_va, __u64 *out_pa);
    void  (*reset_s2_pool)(void);

    /* Exception Reflection, Task-Switch Watch Control & Scope Check */
    void  (*reflect_sync_to_el1)(struct user_pt_regs *regs, __u64 esr_el2);
    void  (*update_context_watch)(__u64 target_pgd_pa, __u32 cold_uid, bool active);
    void  (*request_cpu_sync_ipi)(bool enable);
    bool  (*is_uid_in_scope)(__u32 uid);

    /* CPU, Thread Parking & Cache Primitives */
    __u32 (*smp_processor_id)(void);
    __u64 (*current_el0_thread_id)(void);
    void  (*notify_parked_thread)(__u64 tid);
    void  (*wake_parked_cores)(void);
    void  (*flush_icache_all_is)(void);

    /* Cycle-Exact PMUv3 + `CNTVOFF_EL2` Timing Compensation Service */
    void  (*bind_target_cntvoff_ptr)(__u64 *cntvoff_ptr);
    void  (*set_cpu_pmu_armed)(bool armed);
    void  (*get_trap_entry_stamp)(__u64 *out_pct, __u64 *out_cyc);
    void  (*commit_trap_exit_stamp)(__u64 pct0, __u64 cyc0);
    void  (*reset_cntvoff_tracker)(void);
};

#define RURIHV_EL2_MOD_ABI_VERSION 2U

#endif /* RURIHV_UAPI_EL2_MODULE_H */
