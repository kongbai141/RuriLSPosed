# RuriLSPosed

**[English](README.md)** | **简体中文**

**RuriLSPosed** 是专为 **[RuriHV](https://github.com/kongbai141/RuriHV)**（Android 15 ~ 17，Linux 6.12 / 6.18 GKI `nVHE` pKVM 架构）打造的 ARMv9-A 非安全态虚拟化层（`NS-EL2`）原生 Xposed / LSPosed 模块框架。

本项目基于 LSPosed / Vector 演进重构，将底层 ART 运行时 Hook 与 Native Inline Hook 全面下沉至 `NS-EL2` 硬件执行断点与 `VMID 1` Stage-2 页表 `XN`（禁执行）浅层覆盖层，实现 **`libart.so` 与目标 `.so` 代码段零字节篡改（`Private_Dirty == 0 kB`）** 以及 **零匿名可执行内存页（`0 execmem / mmap(PROT_EXEC)`）**，同时保持 **100% Xposed / LSPosed 生态 API 兼容**。

---

## 核心特性

1. **`NS-EL2` 无痕硬件 / Stage-2 执行拦截（`el2/ruri_lsposed.ko`）**
   - 将 `LSPlant` ART Hook 与 `NativeAPIEntries` Native Inline Hook 透明路由至 `RuriHV` EL2 模块（`BRK #0x51F0` 会话超级调用 + `RURIHV_PR_EL2_MOD_CALL` 控制平面）。
   - 单目标进程（按 `TTBR0_EL1` PGD 隔离）支持多达 **64 个原生函数挂载点**：自动复用 ARMv9 6 个硬件执行比较器（`DBGBVR0..5_EL1`）与 4 KB 粒度 **`VMID 1` Stage-2 `XN` 页表覆盖层**，在页权限陷阱命中时通过 LRU 算法自动晋升硬件槽位。
   - 在 EL2 内置 AArch64 函数序言求值器（原生支持 `PACIASP`/`PACIBSP`、`BTI`、`STP/SUB SP`、`ADR/ADRP`、`MOV/ADD`、`B/BL/CBZ/TBZ`、字面量 `LDR`），复杂指令自动回退至硬件单步（`MDSCR_EL1.SS` + Stage-2 临时放行），配合 `.text` 段静态续接桩实现 **`libart.so` 零脏页（`Private_Dirty == 0 kB`）** 与 **零 `execmem` 权限依赖**。
   - 通过 `HFGWTR_EL2.TTBR0_EL1` 追踪线程切换（内置 256 槽非作用域 `(pgd_pa, asid)` 负缓存，非目标进程保持 `VMID 0` 零额外开销），通过 `HDFGRTR_EL2` 虚拟化调试寄存器读取，并通过 `CNTVOFF_EL2` 补偿陷入耗时。

2. **100% 生态 API 兼容**
   - **经典 Xposed API `53..93`**（`de.robv.android.xposed.*`）：完整支持 `IXposedHookLoadPackage`、`IXposedHookZygoteInit`、`IXposedHookInitPackageResources`、`XposedBridge`、`XposedHelpers`、`XResources` 资源 Hook 与 `XSharedPreferences`。
   - **现代 `libxposed` API `100`**（`io.github.libxposed.api.*`）：完整兼容主流 LSPosed 现代模块的 `XposedModule(base, param)` 双参构造、`@XposedHooker`、`@BeforeInvocation`、`@AfterInvocation`、`BeforeHookCallback`、`AfterHookCallback` 与 `MethodUnhooker`。
   - **新一代 `libxposed` API `101` & `102`**（`io.github.libxposed.api.*`）：完整支持 `XposedModule()` 无参构造、`HookBuilder`、`Chain` 责任链、`Invoker` / `CtorInvoker`、`onPackageReady`、`onHotReloading`、`RemotePreferences` 与 `XposedService`。
   - **LSPosed Native API `v1` / `v2`**（`native_init(const NativeAPIEntries *)`）：当 `RuriHV` 加载 `ruri_lsposed.ko` 时，模块调用 `hook_func` / `unhook_func` 自动由 `NS-EL2` 硬件与 Stage-2 引擎接管，无需改写目标机器码。

3. **原生适配 RuriHV 模块规范与实时 WebUI 面板**
   - 编译产物 `RuriLSPosed-v*-Release.zip` 原生符合 `RuriHV Manager` 模块规范（集成 `module.prop`、`el2/ruri_lsposed.ko`、`webroot/index.html`、`daemon.apk`、`manager.apk` 与 `framework/vector.dex`），可直接在 `RuriHV Manager` 一键导入并启用。
   - 内置 `RuriHV` WebUI 监控台（`webroot/index.html`），实时展示 EL2 挂载进程数、活跃钩子数、Stage-2 守护页数、硬件陷入命中统计及动态启停控制。
   - 内置 `RuriBridgeProvider` 直连 Binder 握手通道，在 `SELinux Enforcing` 下无需依赖 Zygisk 注入 `system_server` 即可独立完成守护进程、管理器与宿主应用桥接，同时向下兼容 Zygisk 加载器。

---

## 目录结构

| 目录 | 说明 |
| :--- | :--- |
| `el2/` | 独立编译的 ARMv9-A `NS-EL2` 可重定位模块（`ruri_lsposed.ko`）、`VMID 1` Stage-2 4 KB 浅层覆盖页表、AArch64 指令求值器、ELF64 静态审计脚本与 WebUI 面板（`el2/webroot/index.html`） |
| `native/` | `NS-EL2` 用户态钩子后端（`el2_hook_backend.cpp`）、静态 `.text` 续接桩（`el2_trampolines_arm64.S`）、`LSPlant` 桥接层与 Native API v1/v2 分发器 |
| `xposed/` | `libxposed` API `100` / `101` / `102` 接口与运行时调用链实现 |
| `legacy/` | 经典 Xposed API `53..93` 兼容层（`de.robv.android.xposed.*` 与 `XResources`） |
| `daemon/` | `RuriLSPosed` 后台服务（`VectorDaemon`）、`RuriHvBridge` JNI 控制面与作用域 UID 实时同步 |
| `manager/` | Jetpack Compose Material 3 管理器应用（`org.matrix.vector.manager`）与 `RuriBridgeProvider` |
| `zygisk/` | 进程引导加载器（支持 `BootstrapStandalone`、`ruri_lsposed_init_process`、`Agent_OnAttach` 及可选 Zygisk 入口）与统一模块打包配置 |

---

## 源码构建

环境要求：
- JDK 21
- Android SDK（`API 37.2`、Build-Tools `37.0.0`、NDK `28+` / `30`）
- CMake `>= 3.29.8` 与 Ninja `>= 1.11`
- Python `>= 3.10`（用于构建并静态审计 `el2/ruri_lsposed.ko`）

```bash
# 单独编译并静态审计 NS-EL2 模块：
python3 el2/build_el2.py
python3 el2/audit_el2_modules.py el2/build/ruri_lsposed.ko

# 全量构建 RuriLSPosed Release 与 Debug 模块压缩包：
./gradlew zipAll
```

构建产物位于 `zygisk/release/RuriLSPosed-v*-Release.zip` 与 `RuriLSPosed-v*-Debug.zip`。

---

## 开源许可与致谢

RuriLSPosed 整体遵循 **GNU General Public License v3.0**（`GPL-3.0`）协议开源；其中 `el2/` 目录下的 `NS-EL2` 虚拟化层模块遵循 `GPL-2.0-only` 协议以兼容 Linux 内核与 pKVM EL2 模块接口。

致谢 [LSPosed](https://github.com/LSPosed/LSPosed)、[Vector](https://github.com/JingMatrix/Vector)、[LSPlant](https://github.com/LSPosed/LSPlant) 与 [libxposed](https://github.com/libxposed) 上游社区。
