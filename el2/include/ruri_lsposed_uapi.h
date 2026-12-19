/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RURI_LSPOSED_UAPI_H
#define RURI_LSPOSED_UAPI_H

#include "rurihv/el2_module.h"

#define RURI_LSP_ABI_VERSION        1U
#define RURI_LSP_MAX_PROCS          24U
#define RURI_LSP_MAX_HOOKS_PER_PROC 64U
#define RURI_LSP_MAX_SCOPED_UIDS    256U
#define RURI_LSP_MAX_S2_LEAVES      128U

/*
 * EL0 <-> NS-EL2 BRK immediate encodings (routed to EL2 when MDCR_EL2.TDE == 1).
 *  - RURI_LSP_BRK_HCALL_IMM: authenticated hook management hypercall (x7 == session_cookie)
 *  - RURI_LSP_BRK_TRAMP_BASE .. +63: per-slot original-function continuation stubs
 */
#define RURI_LSP_BRK_HCALL_IMM      0x51F0U
#define RURI_LSP_BRK_TRAMP_BASE     0x5200U

/* EL0 -> NS-EL2 BRK hypercall subcommands (x6 = subcmd, x7 = session_cookie) */
enum ruri_lsp_el0_hcall_op {
    RURI_LSP_HCALL_PING        = 1U, /* returns ABI version */
    RURI_LSP_HCALL_HOOK_ADD    = 2U, /* x0 = target_va, x1 = replace_va -> x0 = slot_and_kind or <0 */
    RURI_LSP_HCALL_HOOK_REMOVE = 3U, /* x0 = target_va -> x0 = 0 or <0 */
    RURI_LSP_HCALL_GET_STATS   = 4U, /* returns active hook count for current PGD */
};

/* Continuation prologue kind returned in bits [15:8] of RURI_LSP_HCALL_HOOK_ADD */
enum ruri_lsp_prologue_kind {
    RURI_LSP_PROLOGUE_GENERIC = 0U,
    RURI_LSP_PROLOGUE_PACIASP = 1U,
    RURI_LSP_PROLOGUE_PACIBSP = 2U,
};

/* Privileged RURIHV_PR_EL2_MOD_CALL RPC commands from daemon / WebUI */
enum ruri_lsp_rpc_cmd {
    RURI_LSP_CMD_GET_STATUS    = 1U, /* aux_out = struct ruri_lsp_status */
    RURI_LSP_CMD_CONFIGURE     = 2U, /* aux_in  = struct ruri_lsp_config */
    RURI_LSP_CMD_SYNC_UIDS     = 3U, /* args[0] = count, aux_in = __u32 uids[count] */
    RURI_LSP_CMD_SET_ENABLED   = 4U, /* args[0] = 0/1 */
    RURI_LSP_CMD_CLEAR_CACHES  = 5U, /* flushes PGD negative cache */
    RURI_LSP_CMD_SET_BTF       = 6U, /* aux_in  = struct ruri_lsp_btf_offsets */
    RURI_LSP_CMD_ATTACH_PROC   = 7U, /* args[0] = tgid -> result[0] = session_cookie (manual/late attach) */
};

/* Kernel BTF task_struct / mm_struct / cred offsets */
struct ruri_lsp_btf_offsets {
    __u32 task_tasks_off;
    __u32 task_mm_off;
    __u32 task_pid_off;
    __u32 task_tgid_off;
    __u32 task_cred_off;
    __u32 task_comm_off;
    __u32 mm_pgd_off;
    __u32 cred_uid_off;
};

/* Runtime bootstrap symbol and library configuration */
struct ruri_lsp_config {
    __u64 zygote_pgd_pa;
    __u64 zygote_tgid;
    __u64 gva_zygote_init;
    __u64 gva_dlopen;
    __u64 gva_dlsym;
    __u32 va_bits;
    __u32 flags;
    char  loader_so_path[256];
    char  loader_entry_sym[64];
};

/* Live hypervisor telemetry snapshot */
struct ruri_lsp_status {
    __u32 abi_version;
    __u32 enabled;
    __u32 configured;
    __u32 s2_ready;
    __u32 scoped_uid_count;
    __u32 active_procs;
    __u32 total_hooks;
    __u32 s2_guarded_pages;
    __u64 total_hook_hits;
    __u64 total_bootstraps;
    __u64 total_tramp_hits;
    __u64 gva_zygote_init;
    __u64 gva_dlopen;
    __u64 gva_dlsym;
    char  loader_so_path[256];
};

#endif /* RURI_LSPOSED_UAPI_H */
