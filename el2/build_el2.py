#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Builds the freestanding RuriLSPosed NS-EL2 module (el2/build/ruri_lsposed.ko)."""

import os
import pathlib
import platform
import shutil
import subprocess
import sys


def find_clang() -> str:
    env_cc = os.environ.get("EL2_CLANG")
    if env_cc and pathlib.Path(env_cc).is_file():
        return env_cc

    sdk_roots = [
        os.environ.get("ANDROID_NDK_HOME"),
        os.environ.get("ANDROID_NDK_ROOT"),
    ]
    android_home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if android_home:
        ndk_dir = pathlib.Path(android_home) / "ndk"
        if ndk_dir.is_dir():
            for child in sorted(ndk_dir.iterdir(), reverse=True):
                sdk_roots.append(str(child))

    host_tag = "windows-x86_64" if platform.system().lower().startswith("win") else "linux-x86_64"
    exe = "clang.exe" if host_tag.startswith("windows") else "clang"

    for root in sdk_roots:
        if not root:
            continue
        cand = pathlib.Path(root) / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin" / exe
        if cand.is_file():
            return str(cand)

    fallback = shutil.which("clang")
    if fallback:
        return fallback
    raise RuntimeError("Could not locate Android NDK clang compiler")


def main() -> int:
    el2_dir = pathlib.Path(__file__).resolve().parent
    src = el2_dir / "src" / "ruri_lsposed_el2.c"
    out_dir = el2_dir / "build"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_ko = out_dir / "ruri_lsposed.ko"

    clang = find_clang()
    cmd = [
        clang,
        "--target=aarch64-linux-gnu",
        "-std=gnu11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-pic",
        "-fno-pie",
        "-fno-common",
        "-mcmodel=small",
        "-mgeneral-regs-only",
        "-mbranch-protection=standard",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
        "-fno-addrsig",
        f"-I{el2_dir / 'include'}",
        "-c",
        str(src),
        "-o",
        str(out_ko),
    ]
    print("[el2] Compiling:", " ".join(cmd))
    subprocess.check_call(cmd)

    audit_script = el2_dir / "audit_el2_modules.py"
    if audit_script.is_file():
        subprocess.check_call([sys.executable, str(audit_script), str(out_ko)])

    print(f"[el2] Built {out_ko} ({out_ko.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
