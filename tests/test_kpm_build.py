#!/usr/bin/env python3
"""Unit tests for kpm/build.py cross-platform NDK/KernelPatch resolution and audits."""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "kpm" / "build.py"

spec = importlib.util.spec_from_file_location("kpm_build", BUILD_SCRIPT)
kpm_build = importlib.util.module_from_spec(spec)
sys.modules["kpm_build"] = kpm_build
spec.loader.exec_module(kpm_build)


def _make_fake_ndk_toolchain(ndk_dir: Path, host_tag: str, ext: str = "") -> Path:
    bin_dir = ndk_dir / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for tool in ("clang", "ld.lld", "llvm-nm", "llvm-readelf"):
        p = bin_dir / f"{tool}{ext}"
        p.write_text("#!/bin/sh\n", encoding="utf-8")
    return bin_dir


class KpmBuildTests(unittest.TestCase):
    def test_parse_version_key_natural_order(self):
        versions = ["27.0.12077973", "30.0.16248370", "9.1.0", "28.2.13676358"]
        ordered = sorted(versions, key=kpm_build.parse_version_key)
        self.assertEqual(
            ordered,
            ["9.1.0", "27.0.12077973", "28.2.13676358", "30.0.16248370"],
        )

    def test_parse_local_properties_posix_and_windows_escapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            props_file = Path(tmp) / "local.properties"
            props_file.write_text(
                "# Auto-generated\n"
                "sdk.dir=C\\:\\\\Users\\\\dev\\\\AppData\\\\Local\\\\Android\\\\Sdk\n"
                "ndk.dir=/opt/android/ndk/28.2.13676358\n",
                encoding="utf-8",
            )
            parsed = kpm_build.parse_local_properties(props_file)
            self.assertEqual(
                parsed["sdk.dir"],
                r"C:\Users\dev\AppData\Local\Android\Sdk",
            )
            self.assertEqual(parsed["ndk.dir"], "/opt/android/ndk/28.2.13676358")

    def test_resolve_ndk_bin_cross_platform_layouts_and_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Simulated Linux SDK with multiple NDKs (picks highest version)
            lin_sdk = root / "lin_home" / "Android" / "Sdk"
            _make_fake_ndk_toolchain(lin_sdk / "ndk" / "27.0.12077973", "linux-x86_64", "")
            lin_latest = _make_fake_ndk_toolchain(lin_sdk / "ndk" / "28.2.13676358", "linux-x86_64", "")
            self.assertEqual(
                kpm_build.resolve_ndk_bin(
                    env={},
                    platform_name="linux",
                    repo_root=root / "no_repo",
                    home_dir=root / "lin_home",
                ),
                lin_latest,
            )

            # Simulated macOS SDK under ~/Library/Android/sdk
            mac_sdk = root / "mac_home" / "Library" / "Android" / "sdk"
            mac_bin = _make_fake_ndk_toolchain(mac_sdk / "ndk" / "28.2.13676358", "darwin-x86_64", "")
            self.assertEqual(
                kpm_build.resolve_ndk_bin(
                    env={},
                    platform_name="darwin",
                    repo_root=root / "no_repo",
                    home_dir=root / "mac_home",
                ),
                mac_bin,
            )

            # Simulated Windows SDK under %LOCALAPPDATA%/Android/Sdk with .exe tools
            win_local = root / "win_local"
            win_bin = _make_fake_ndk_toolchain(
                win_local / "Android" / "Sdk" / "ndk" / "28.2.13676358",
                "windows-x86_64",
                ".exe",
            )
            self.assertEqual(
                kpm_build.resolve_ndk_bin(
                    env={"LOCALAPPDATA": str(win_local)},
                    platform_name="win32",
                    repo_root=root / "no_repo",
                    home_dir=root / "win_home",
                ),
                win_bin,
            )

            # Priority: explicit --ndk-bin overrides ANDROID_NDK_HOME > local.properties > ANDROID_HOME
            fake_repo = root / "repo"
            fake_repo.mkdir()
            prop_ndk = root / "prop_ndk"
            prop_bin = _make_fake_ndk_toolchain(prop_ndk, "linux-x86_64", "")
            (fake_repo / "local.properties").write_text(f"ndk.dir={prop_ndk}\n", encoding="utf-8")

            env_ndk = root / "env_ndk"
            env_bin = _make_fake_ndk_toolchain(env_ndk, "linux-x86_64", "")
            explicit_bin = _make_fake_ndk_toolchain(root / "explicit_ndk", "linux-x86_64", "")

            self.assertEqual(
                kpm_build.resolve_ndk_bin(
                    env={"ANDROID_HOME": str(lin_sdk)},
                    platform_name="linux",
                    repo_root=fake_repo,
                    home_dir=root / "empty_home",
                ),
                prop_bin,
            )
            self.assertEqual(
                kpm_build.resolve_ndk_bin(
                    env={"ANDROID_NDK_HOME": str(env_ndk), "ANDROID_HOME": str(lin_sdk)},
                    platform_name="linux",
                    repo_root=fake_repo,
                    home_dir=root / "empty_home",
                ),
                env_bin,
            )
            self.assertEqual(
                kpm_build.resolve_ndk_bin(
                    ndk_bin=explicit_bin,
                    env={"ANDROID_NDK_HOME": str(env_ndk)},
                    platform_name="linux",
                    repo_root=fake_repo,
                    home_dir=root / "empty_home",
                ),
                explicit_bin,
            )

    def test_resolve_kp_dir_and_explicit_missing_error(self):
        path, explicit = kpm_build.resolve_kp_dir(env={})
        self.assertFalse(explicit)
        self.assertEqual(path, kpm_build.DEFAULT_KP_DIR)

        with tempfile.TemporaryDirectory() as tmp:
            bad_kp = Path(tmp) / "missing_kp"
            bad_kp.mkdir()
            p2, exp2 = kpm_build.resolve_kp_dir(kp_dir=bad_kp, env={})
            self.assertTrue(exp2)
            self.assertEqual(p2, bad_kp)
            with self.assertRaises(kpm_build.BuildError):
                kpm_build.ensure_kp_headers(p2, is_explicit=True, allow_fetch=True)

            # Valid KP dir passes check
            hdr = bad_kp / "kernel" / "include" / "kpmodule.h"
            hdr.parent.mkdir(parents=True)
            hdr.write_text("/* kpmodule */\n", encoding="utf-8")
            self.assertEqual(
                kpm_build.ensure_kp_headers(bad_kp, is_explicit=True, allow_fetch=False),
                bad_kp,
            )

    def test_check_undefined_symbols(self):
        clean_nm = "\n".join([
            "                 U hook_wrap2",
            "                 U register_user_hw_breakpoint",
            "                 U compat_copy_to_user",
        ])
        self.assertEqual(kpm_build.check_undefined_symbols(clean_nm), [])

        dirty_nm = clean_nm + "\n" + "\n".join([
            "                 U __aarch64_ldadd4_acq_rel",
            "                 U __stack_chk_fail",
            "                 U kf___task_pid_nr_ns",
            "                 U memcpy",
        ])
        self.assertEqual(
            kpm_build.check_undefined_symbols(dirty_nm),
            ["__aarch64_ldadd4_acq_rel", "__stack_chk_fail", "kf___task_pid_nr_ns", "memcpy"],
        )

    def test_hwbp_new_thread_inheritance_hook_present(self):
        core = (REPO_ROOT / "kpm" / "kpm_core.c").read_text(encoding="utf-8")
        hwbp = (REPO_ROOT / "kpm" / "kpm_hwbp.c").read_text(encoding="utf-8")
        abi = (REPO_ROOT / "include" / "splyra_kpm_abi.h").read_text(encoding="utf-8")
        self.assertIn('kallsyms_lookup_name("wake_up_new_task")', core)
        self.assertIn('splyra_before_wake_up_new_task', core)
        self.assertIn('SPLYRA_HW_FLAG_ALL_THREADS', hwbp)
        self.assertIn('g_register_user_hw_breakpoint((void *)&attr', hwbp)
        self.assertIn('__atomic_load_n(&g_active_hw_watches, __ATOMIC_RELAXED) <= 0', hwbp)
        self.assertIn('g_get_pid_task(p, PIDTYPE_PID)', hwbp)
        self.assertIn('g_find_get_pid && g_put_pid && g_get_pid_task && g_put_task_struct', hwbp)
        self.assertIn('!is_proxy && attach->tid == splyra_get_current_pid()', hwbp)
        self.assertIn('g_put_task_struct(t)', hwbp)
        self.assertIn('target_tid == child_tid', hwbp)
        self.assertIn('SPLYRA_HW_FLAG_ALL_THREADS', abi)
        self.assertIn('#define SPLYRA_CMD_HWBP_ATTACH_TID 27UL', abi)
        self.assertIn('#define MAX_HW_RULES               16', abi)
        self.assertIn('#define MAX_HW_WATCHES             256', abi)

    def test_syscall_rewrite_abi_is_additive(self):
        abi = (REPO_ROOT / "include" / "splyra_kpm_abi.h").read_text(encoding="utf-8")
        self.assertIn("#define SPLYRA_CMD_SC_RULE_ADD     12UL", abi)
        self.assertIn("#define SPLYRA_CMD_SC_RULE_ADD_V2  26UL", abi)
        self.assertIn("#define SPLYRA_SC_FLAG_SET_ARGS    (1U << 6)", abi)
        self.assertIn("struct splyra_sc_rule_req_v2", abi)
        self.assertIn("uint64_t set_args[6];", abi)
        poc = (REPO_ROOT / "kpm" / "poc_client.c").read_text(encoding="utf-8")
        self.assertIn('strcmp(op, "sc-setarg")', poc)
        syscall = (REPO_ROOT / "kpm" / "kpm_syscall.c").read_text(encoding="utf-8")
        self.assertIn('cur_args[0] = syscall_argn(args, 0)', syscall)
        self.assertIn('SPLYRA_SC_FLAG_SET_RET | SPLYRA_SC_FLAG_SET_ARGS', syscall)

    def test_frozen_public_abi_command_numbers(self):
        abi = (REPO_ROOT / "include" / "splyra_kpm_abi.h").read_text(encoding="utf-8")
        self.assertIn("#define SPLYRA_KPM_ABI_VER 1U", abi)
        for command in range(1, 26):
            self.assertRegex(abi, rf"#define\s+SPLYRA_CMD_\w+\s+{command}UL\b")
        for command in range(0x100, 0x105):
            self.assertRegex(abi, rf"#define\s+SPLYRA_CMD_\w+\s+0x{command:x}UL\b")
        self.assertIn("struct splyra_hwbp_req", abi)
        self.assertIn("struct splyra_mem_req", abi)

    def test_proxy_session_abi_and_safety_checks(self):
        abi = (REPO_ROOT / "include" / "splyra_kpm_abi.h").read_text(encoding="utf-8")
        core = (REPO_ROOT / "kpm" / "kpm_core.c").read_text(encoding="utf-8")
        ctrl = (REPO_ROOT / "kpm" / "kpm_ctrl.c").read_text(encoding="utf-8")
        antidebug = (REPO_ROOT / "kpm" / "kpm_antidebug.c").read_text(encoding="utf-8")
        mem = (REPO_ROOT / "kpm" / "kpm_mem.c").read_text(encoding="utf-8")
        hwbp = (REPO_ROOT / "kpm" / "kpm_hwbp.c").read_text(encoding="utf-8")
        poc = (REPO_ROOT / "kpm" / "poc_client.c").read_text(encoding="utf-8")

        self.assertIn("#define SPLYRA_CMD_ADMIN_GRANT_PROXY  0x104UL", abi)
        self.assertIn("#define SPLYRA_DIAG_FLAG_PROXY_OPS   (1U << 9)", abi)
        self.assertIn("struct splyra_proxy_grant_req", abi)
        self.assertIn("splyra_resolve_session_locked", core)
        self.assertIn("splyra_is_session_valid_locked", core)
        self.assertIn("splyra_upsert_proxy_session_locked", core)
        self.assertIn("SPLYRA_CMD_ADMIN_GRANT_PROXY", ctrl)
        self.assertIn("SPLYRA_DIAG_FLAG_PROXY_OPS", ctrl)
        self.assertIn("g_active_proxy_sessions", antidebug)
        self.assertIn("g_sessions[i].controller_tgid == tgid", antidebug)
        self.assertIn("if (is_proxy) {\n        if (target_pid <= 0 || target_pid == cur_tgid)\n            return -EINVAL;", mem)
        self.assertIn("splyra_task_uid_matches", mem)
        self.assertIn("if (is_proxy && req.tid <= 0)", hwbp)
        self.assertIn("probe_remote_user_addr", hwbp)
        self.assertIn('"admin-grant-proxy"', poc)


if __name__ == "__main__":
    unittest.main()
