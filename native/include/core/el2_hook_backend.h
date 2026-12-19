#pragma once

#include <cstddef>
#include <cstdint>

namespace vector::native::el2 {

/**
 * Queries whether the current process has an active RuriHV NS-EL2 hook session.
 */
bool IsSessionAvailable() noexcept;

/**
 * Registers an NS-EL2 hardware/Stage-2 execution hook for LSPlant or NativeAPI.
 * Returns 0 on success and populates *out_backup with a static continuation stub.
 */
int RegisterHook(void *target, void *replace, void **out_backup) noexcept;

/**
 * Removes a previously registered NS-EL2 execution hook.
 */
int UnregisterHook(void *target) noexcept;

/**
 * Returns the count of active NS-EL2 hooks in the current process.
 */
int GetActiveHookCount() noexcept;

}  // namespace vector::native::el2
