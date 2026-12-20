#include "core/el2_hook_backend.h"

#include <csignal>
#include <csetjmp>
#include <sys/mman.h>
#include <mutex>

#include "common/logging.h"

#if defined(__aarch64__)
extern "C" {
int64_t ruri_el2_hcall_asm(uint64_t arg0, uint64_t arg1, uint64_t subcmd, uint64_t cookie);
extern void *g_ruri_tramp_gen_tbl[64];
extern void *g_ruri_tramp_pacia_tbl[64];
extern void *g_ruri_tramp_pacib_tbl[64];
}
#endif

namespace vector::native::el2 {

namespace {

constexpr uint64_t kDefaultSessionToken = 0x525552494C535044ULL;
constexpr uint64_t kHcallPing       = 1ULL;
constexpr uint64_t kHcallHookAdd    = 2ULL;
constexpr uint64_t kHcallHookRemove = 3ULL;
constexpr uint64_t kHcallGetStats   = 4ULL;

#if defined(__aarch64__)
thread_local sigjmp_buf g_probe_jmp;
thread_local volatile sig_atomic_t g_probing = 0;

void ProbeSigtrapHandler(int /*sig*/) {
    if (g_probing) {
        g_probing = 0;
        siglongjmp(g_probe_jmp, 1);
    }
}
#endif

bool SafeEl2Hcall(uint64_t arg0, uint64_t arg1, uint64_t subcmd, uint64_t cookie, int64_t *out_rc) noexcept {
#if defined(__aarch64__)
    static std::mutex hcall_mtx;
    std::lock_guard<std::mutex> lock(hcall_mtx);

    struct sigaction sa_new {};
    struct sigaction sa_old {};
    sa_new.sa_handler = &ProbeSigtrapHandler;
    sigemptyset(&sa_new.sa_mask);
    sa_new.sa_flags = 0;

    if (sigaction(SIGTRAP, &sa_new, &sa_old) != 0) {
        return false;
    }

    bool ok = false;
    g_probing = 1;
    if (sigsetjmp(g_probe_jmp, 1) == 0) {
        *out_rc = ruri_el2_hcall_asm(arg0, arg1, subcmd, cookie);
        g_probing = 0;
        ok = true;
    } else {
        *out_rc = -38;
        ok = false;
    }

    sigaction(SIGTRAP, &sa_old, nullptr);
    return ok;
#else
    (void)arg0;
    (void)arg1;
    (void)subcmd;
    (void)cookie;
    (void)out_rc;
    return false;
#endif
}

bool ProbeEl2Once() noexcept {
    int64_t ver = -1;
    bool ok = SafeEl2Hcall(0, 0, kHcallPing, kDefaultSessionToken, &ver) && (ver >= 1);
    if (ok) {
        LOGI("RuriHV NS-EL2 hardware hook backend active.");
    }
    return ok;
}

}  // namespace

bool IsSessionAvailable() noexcept {
    static const bool available = ProbeEl2Once();
    return available;
}

int RegisterHook(void *target, void *replace, void **out_backup) noexcept {
#if defined(__aarch64__)
    if (!target || !replace || !out_backup || !IsSessionAvailable()) {
        return -1;
    }
    const uintptr_t page_va = reinterpret_cast<uintptr_t>(target) & ~uintptr_t{0xFFFU};
    if (mlock(reinterpret_cast<const void *>(page_va), 4096) == 0) {
        munlock(reinterpret_cast<const void *>(page_va), 4096);
    }
    int64_t rc = -38;
    if (!SafeEl2Hcall(reinterpret_cast<uint64_t>(target),
                      reinterpret_cast<uint64_t>(replace),
                      kHcallHookAdd,
                      kDefaultSessionToken,
                      &rc) || rc < 0) {
        LOGE("NS-EL2 hook registration failed for {:p} -> {}", target, rc);
        return static_cast<int>(rc);
    }
    const uint32_t slot = static_cast<uint32_t>(rc) & 0xFFU;
    const uint32_t kind = (static_cast<uint32_t>(rc) >> 8) & 0xFFU;
    if (slot >= 64U) {
        return -1;
    }
    if (kind == 1U) {
        *out_backup = g_ruri_tramp_pacia_tbl[slot];
    } else if (kind == 2U) {
        *out_backup = g_ruri_tramp_pacib_tbl[slot];
    } else {
        *out_backup = g_ruri_tramp_gen_tbl[slot];
    }
    return 0;
#else
    (void)target;
    (void)replace;
    (void)out_backup;
    return -1;
#endif
}

int UnregisterHook(void *target) noexcept {
#if defined(__aarch64__)
    if (!target || !IsSessionAvailable()) {
        return -1;
    }
    int64_t rc = -38;
    if (!SafeEl2Hcall(reinterpret_cast<uint64_t>(target),
                      0,
                      kHcallHookRemove,
                      kDefaultSessionToken,
                      &rc)) {
        return -38;
    }
    return static_cast<int>(rc);
#else
    (void)target;
    return -1;
#endif
}

int GetActiveHookCount() noexcept {
#if defined(__aarch64__)
    if (!IsSessionAvailable()) {
        return 0;
    }
    int64_t rc = 0;
    if (!SafeEl2Hcall(0, 0, kHcallGetStats, kDefaultSessionToken, &rc)) {
        return 0;
    }
    return rc >= 0 ? static_cast<int>(rc) : 0;
#else
    return 0;
#endif
}

}  // namespace vector::native::el2
