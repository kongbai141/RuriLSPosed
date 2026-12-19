# RuriLSPosed

**English** | **[简体中文](README_zh-CN.md)**

**RuriLSPosed** is an ARMv9-A Non-Secure EL2 (`NS-EL2`) hypervisor-backed Android hooking framework built as a native module for **[RuriHV](https://github.com/kongbai141/RuriHV)** (Android 15 ~ 17, Linux 6.12 / 6.18 GKI `nVHE` pKVM).

Forked from LSPosed / Vector and re-architected around hardware execution virtualization and Stage-2 `VMID 1` EPT/NPT page-table overlays, **RuriLSPosed** eliminates user-space `libart.so` inline binary patching (`Private_Dirty == 0 kB`) and eliminates anonymous `PROT_EXEC` (`execmem`) trampoline pages while maintaining **100% ecosystem API compatibility**.

---

## Key Capabilities

1. **Zero-Patch `NS-EL2` Execution Interception (`el2/ruri_lsposed.ko`)**
   - Routes `LSPlant` ART runtime hooks and `NativeAPIEntries` native inline hooks directly to `RuriHV` at Non-Secure EL2 (`BRK #0x51F0` session hypercall + `RURIHV_PR_EL2_MOD_CALL` control plane).
   - Multiplexes up to **64 native function hooks per target process (`TTBR0_EL1` PGD)** across the 6 ARMv9 hardware execution comparators (`DBGBVR0..5_EL1`) and a shallow 4 KB **`VMID 1` Stage-2 `XN` (Execute-Never) overlay** with automatic LRU comparator promotion.
   - Evaluates displaced AArch64 entry instructions (`PACIASP`, `PACIBSP`, `BTI`, `STP/SUB SP`, `ADR/ADRP`, `MOV/ADD`, `B/BL/CBZ/TBZ`, `LDR` literal) directly in EL2 or single-steps with `MDSCR_EL1.SS` + Stage-2 permission relaxation — **zero bytes modified in `libart.so` or target `.so` text pages (`Private_Dirty == 0 kB`)** and **zero `mmap(PROT_EXEC)` / `execmem` allocations**.
   - Virtualizes EL1/EL0 debug register reads (`HDFGRTR_EL2`), tracks per-thread context switches via `HFGWTR_EL2.TTBR0_EL1` (with negative ASID/PGD cache so unscoped processes stay on `VMID 0` at zero overhead), and compensates `CNTVCT_EL0` trap latency via `CNTVOFF_EL2`.

2. **Full Xposed / LSPosed API Compatibility**
   - **Classic Xposed API `53..93`** (`de.robv.android.xposed.*`): `IXposedHookLoadPackage`, `IXposedHookZygoteInit`, `IXposedHookInitPackageResources`, `XposedBridge`, `XposedHelpers`, `XResources`, `XSharedPreferences`.
   - **Modern `libxposed` API `100`** (`io.github.libxposed.api.*`): `XposedModule(base, param)`, `@XposedHooker`, `@BeforeInvocation`, `@AfterInvocation`, `BeforeHookCallback`, `AfterHookCallback`, `MethodUnhooker`.
   - **Modern `libxposed` API `101` & `102`** (`io.github.libxposed.api.*`): `XposedModule()`, `HookBuilder`, `Chain`, `Invoker` / `CtorInvoker`, `onPackageReady`, `onHotReloading`, `RemotePreferences`, `XposedService`.
   - **LSPosed Native API `v1` / `v2`** (`native_init(const NativeAPIEntries *)`): `hook_func` / `unhook_func` transparently backed by `NS-EL2` hardware/Stage-2 execution hooks whenever `ruri_lsposed.ko` is active in `RuriHV`.

3. **RuriHV-Native Deployment & WebUI Telemetry**
   - Ships as a single `RuriLSPosed-v*-Release.zip` archive containing `module.prop`, `el2/ruri_lsposed.ko`, `webroot/index.html`, `daemon.apk`, `manager.apk`, `framework/vector.dex`, and multi-ABI native libraries.
   - Includes a built-in `RuriHV Manager` WebUI dashboard (`webroot/index.html`) displaying live `NS-EL2` hook counts, active `VMID 1` processes, Stage-2 `XN` guarded pages, total trap hits, and instant Pause/Resume controls.
   - Direct `RuriBridgeProvider` Binder rendezvous allows standalone operation under `SELinux Enforcing` without requiring Zygisk `system_server` binary patches, while remaining backward-compatible with Zygisk loaders.

---

## Repository Layout

| Directory | Description |
| :--- | :--- |
| `el2/` | Freestanding ARMv9-A `NS-EL2` relocatable hypervisor module (`ruri_lsposed.ko`), `VMID 1` Stage-2 4 KB shallow overlay, AArch64 prologue evaluator, static ELF64 auditor, and `RuriHV` WebUI (`el2/webroot/index.html`) |
| `native/` | `NS-EL2` user-space hook client (`el2_hook_backend.cpp`), static `.text` continuation stubs (`el2_trampolines_arm64.S`), `LSPlant` ART bridge, and Native API v1/v2 dispatcher |
| `xposed/` | `libxposed` API `100` / `101` / `102` implementation and ART invocation engine |
| `legacy/` | Classic Xposed API `53..93` compatibility bridge (`de.robv.android.xposed.*` & `XResources`) |
| `daemon/` | `RuriLSPosed` background service (`VectorDaemon`), `RuriHvBridge` JNI control plane (`RURIHV_PR_EL2_MOD_CALL`), and scope UID synchronization |
| `manager/` | Jetpack Compose Material 3 manager application (`org.matrix.vector.manager`) + `RuriBridgeProvider` IPC |
| `zygisk/` | Bootstrap loader (`BootstrapStandalone`, `ruri_lsposed_init_process`, `Agent_OnAttach`, and optional Zygisk entrypoints) + unified `RuriHV` `.zip` packager |

---

## Building from Source

Requirements:
- JDK 21
- Android SDK (`API 37.2`, Build-Tools `37.0.0`, NDK `28+` / `30`)
- CMake `>= 3.29.8` & Ninja `>= 1.11`
- Python `>= 3.10` (for `el2/build_el2.py` and `el2/audit_el2_modules.py`)

```bash
# Build and statically audit the freestanding NS-EL2 module standalone:
python3 el2/build_el2.py
python3 el2/audit_el2_modules.py el2/build/ruri_lsposed.ko

# Build full RuriLSPosed Release & Debug packages (bundles el2/ruri_lsposed.ko + webroot + APKs):
./gradlew zipAll
```

Output archives are generated under `zygisk/release/RuriLSPosed-v*-Release.zip` and `RuriLSPosed-v*-Debug.zip`.

---

## License

RuriLSPosed is licensed under the **GNU General Public License v3.0** (`GPL-3.0`). The freestanding `NS-EL2` kernel/hypervisor module under `el2/` is dual/compatible licensed under `GPL-2.0-only` to align with the Linux kernel and pKVM EL2 ABI.

Credits to [LSPosed](https://github.com/LSPosed/LSPosed), [Vector](https://github.com/JingMatrix/Vector), [LSPlant](https://github.com/LSPosed/LSPlant), and [libxposed](https://github.com/libxposed).
