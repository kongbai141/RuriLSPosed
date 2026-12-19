#include "core/el2_hook_backend.h"

#include <csignal>
#include <csetjmp>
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

bool ProbeEl2Once() noexcept {
#if defined(__aarch64__)
    static std::mutex probe_mtx;
    std::lock_guard<std::mutex> lock(probe_mtx);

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
        int64_t ver = ruri_el2_hcall_asm(0, 0, kHcallPing, kDefaultSessionToken);
        g_probing = 0;
        ok = (ver >= 1);
    } else {
        ok = false;
    }

    sigaction(SIGTRAP, &sa_old, nullptr);
    if (ok) {
        LOGI("RuriHV NS-EL2 hardware hook backend active.");
    }
    return ok;
#else
    return false;
#endif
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
    int64_t rc = ruri_el2_hcall_asm(
        reinterpret_cast<uint64_t>(target),
        reinterpret_cast<uint64_t>(replace),
        kHcallHookAdd,
        kDefaultSessionToken);
    if (rc < 0) {
        LOGE("NS-EL2 hook registration failed for %p -> %lld", target, static_cast<long long>(rc));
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
    int64_t rc = ruri_el2_hcall_asm(
        reinterpret_cast<uint64_t>(target),
        0,
        kHcallHookRemove,
        kDefaultSessionToken);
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
    int64_t rc = ruri_el2_hcall_asm(0, 0, kHcallGetStats, kDefaultSessionToken);
    return rc >= 0 ? static_cast<int>(rc) : 0;
#else
    return 0;
#endif
}

}  // namespace vector::native::el2
