/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RURIHV_UAPI_ABI_H
#define RURIHV_UAPI_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#elif (defined(__linux__) || defined(__ANDROID__)) && defined(__STDC_HOSTED__) && (__STDC_HOSTED__ == 1)
#include <linux/types.h>
#include <sys/ioctl.h>
#else
#include <stdint.h>
typedef uint8_t            __u8;
typedef int8_t             __s8;
typedef uint16_t           __u16;
typedef int16_t            __s16;
typedef uint32_t           __u32;
typedef int32_t            __s32;
typedef unsigned long long __u64;
typedef long long          __s64;
#endif

#define RURIHV_DEV_NAME          "rurihv"
#define RURIHV_DEV_PATH          "/dev/rurihv"
#define RURIHV_DEFAULT_SLOTS     256U
#define RURIHV_CORE_ABI_VERSION  2U

/* Built-in GKI prctl supercall multiplexer ('RURI') — SELinux Enforcing compatible without device nodes */
#define RURIHV_PRCTL_OPTION      0x52555249UL

enum rurihv_prctl_subcmd {
    RURIHV_PR_INIT_KEY     = 1,  /* arg3 = const __u8 *key32 */
    RURIHV_PR_CORE_INFO    = 2,  /* arg3 = struct rurihv_core_info *out_info */
    RURIHV_PR_DRAIN_EVENTS = 3,  /* arg3 = struct rurihv_event *buf, arg4 = max_items, arg5 = __u64 *out_dropped */
    RURIHV_PR_WAIT_EVENT   = 4,  /* arg3 = timeout_ms, returns pending count */
    RURIHV_PR_RESOLVE_MOD  = 5,  /* arg3 = struct rurihv_mod_query *query */
    RURIHV_PR_EL2_INSMOD   = 6,  /* arg3 = struct rurihv_el2_insmod_req *req */
    RURIHV_PR_EL2_RMMOD    = 7,  /* arg3 = __u32 mod_id */
    RURIHV_PR_EL2_LSMOD    = 8,  /* arg3 = struct rurihv_el2_mod_info *buf, arg4 = max_items */
    RURIHV_PR_EL2_MOD_CALL = 9,  /* arg3 = struct rurihv_el2_mod_call *call */
    RURIHV_PR_SET_SCOPE    = 10, /* arg3 = const __u32 *uids, arg4 = count (0 = clear/unrestricted) */
};

#define RURIHV_MAX_EL2_MODS      16U
#define RURIHV_MAX_EL2_MOD_PAGES 256U
#define RURIHV_MAX_SCOPE_UIDS    64U

/* NS-EL2 Framework Core telemetry snapshot (64 bytes) */
struct rurihv_core_info {
    __u32 abi_version;
    __u32 active_modules;
    __u32 donated_pages;
    __u32 s2_pool_used;
    __u32 s2_pool_total;
    __u32 watch_active;
    __u32 watch_cold_uid;
    __u32 scope_uid_count;
    __u64 watch_pgd_pa;
    __u64 dropped_events;
    __u64 reserved[2];
};

/* In-kernel VMA module base lookup request (144 bytes) */
struct rurihv_mod_query {
    __u32 tgid;
    __u32 reserved;
    char  module_name[128];
    __u64 base_gva;
};

/* Pure NS-EL2 dynamic `.ko` / `.o` load request (160 bytes) */
struct rurihv_el2_insmod_req {
    __u64 image_user_ptr;
    __u64 image_size;
    char  mod_name[64];
    __u32 out_mod_id;
    __s32 out_init_rc;
    __u64 out_hyp_va;
    __u32 out_nr_pages;
    __u32 flags;
    char  out_err_msg[56];
};

#define RURIHV_MOD_HOOK_TRAP    (1U << 0)
#define RURIHV_MOD_HOOK_S2_PERM (1U << 1)
#define RURIHV_MOD_HOOK_CTX_SW  (1U << 2)
#define RURIHV_MOD_HOOK_CALL    (1U << 3)

/* Loaded NS-EL2 module descriptor (96 bytes) */
struct rurihv_el2_mod_info {
    __u32 mod_id;
    __u32 nr_pages;
    __u64 hyp_va;
    __u64 init_hyp_va;
    __u32 hook_flags;
    __u32 exec_pages;
    char  mod_name[64];
};

#define RURIHV_AUX_NONE  0U
#define RURIHV_AUX_IN    (1U << 0)
#define RURIHV_AUX_OUT   (1U << 1)
#define RURIHV_AUX_INOUT (RURIHV_AUX_IN | RURIHV_AUX_OUT)

/* Generic user/WebUI -> loaded NS-EL2 module RPC envelope (80 bytes) */
struct rurihv_el2_mod_call {
    __u32 mod_id;
    __u32 cmd;
    __u64 args[4];
    __u64 result[2];
    __s64 status;
    __u64 aux_user_ptr;
    __u32 aux_len;
    __u32 aux_flags;
};

/* Shared lock-free SPSC ring buffer header (64 bytes) */
struct rurihv_ring_hdr {
    __u64 write_idx;
    __u64 read_idx;
    __u32 slot_mask;
    __u32 slot_size;
    __u64 dropped_events;
    __u8  pad[32];
};

#define RURIHV_EVENT_AUX_MAX 200U

/* Fixed 512-byte telemetry/event frame emitted by NS-EL2 modules into shared ring buffer */
struct rurihv_event {
    __u64 timestamp;
    __u64 thread_id;
    __u32 tag;
    __u32 esr_ec;
    __u64 pc;
    __u64 fault_addr;
    __u64 sp_el0;
    __u64 pstate;
    __u64 regs[31];
    __u32 aux_len;
    __u32 flags;
    __u8  aux_data[RURIHV_EVENT_AUX_MAX];
};

/* Optional /dev/rurihv ioctl supercall envelope for out-of-tree LKM deployments (40 bytes) */
struct rurihv_ioctl_supercall {
    __u64 subcmd;
    __u64 arg3;
    __u64 arg4;
    __u64 arg5;
    __s64 result;
};

#define RURIHV_IOC_MAGIC     'R'
#define RURIHV_IOC_SUPERCALL _IOWR(RURIHV_IOC_MAGIC, 0x01, struct rurihv_ioctl_supercall)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct rurihv_core_info) == 64, "rurihv_core_info size mismatch");
_Static_assert(sizeof(struct rurihv_mod_query) == 144, "rurihv_mod_query size mismatch");
_Static_assert(sizeof(struct rurihv_el2_insmod_req) == 160, "rurihv_el2_insmod_req size mismatch");
_Static_assert(sizeof(struct rurihv_el2_mod_info) == 96, "rurihv_el2_mod_info size mismatch");
_Static_assert(sizeof(struct rurihv_el2_mod_call) == 80, "rurihv_el2_mod_call size mismatch");
_Static_assert(sizeof(struct rurihv_ring_hdr) == 64, "rurihv_ring_hdr size mismatch");
_Static_assert(sizeof(struct rurihv_event) == 512, "rurihv_event size mismatch");
_Static_assert(sizeof(struct rurihv_ioctl_supercall) == 40, "rurihv_ioctl_supercall size mismatch");
#endif

#endif /* RURIHV_UAPI_ABI_H */
