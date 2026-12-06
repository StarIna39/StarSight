from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import subprocess
import sys
from pathlib import Path
from typing import Tuple


def is_admin() -> bool:
    """检查当前进程是否具有 Windows 管理员权限."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class _SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


SEE_MASK_NOCLOSEPROCESS = 0x00000040
SW_HIDE = 0
SW_SHOWNORMAL = 1
INFINITE = 0xFFFFFFFF


def _get_python_executable() -> str:
    """优先使用 pythonw.exe 避免弹出黑框，否则回退到当前 sys.executable."""
    exe = Path(sys.executable)
    if exe.name.lower() == "python.exe":
        pythonw = exe.with_name("pythonw.exe")
        if pythonw.exists():
            return str(pythonw)
    return str(exe)


def run_elevated_readonly_scan(
    main_script: Path,
    root_path: str,
    min_size_mb: int,
    top_n: int,
    output_json: Path,
) -> Tuple[bool, str]:
    """
    通过 Windows UAC 提权运行一次性只读扫描子进程。
    - 只有在用户于应用内点击同意、并在 Windows UAC 弹窗点击“是”后才会执行。
    - 仅执行只读扫描，将结果写入 output_json 后立即退出，主界面保持普通权限。
    """
    if os.name != "nt":
        return False, "当前仅支持 Windows UAC 提权。"

    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        cmd_args = [
            "--elevated-scan",
            "--root",
            root_path,
            "--min-mb",
            str(min_size_mb),
            "--top-n",
            str(top_n),
            "--output",
            str(output_json),
        ]
        work_dir = str(Path(exe).parent)
    else:
        exe = _get_python_executable()
        cmd_args = [
            str(main_script),
            "--elevated-scan",
            "--root",
            root_path,
            "--min-mb",
            str(min_size_mb),
            "--top-n",
            str(top_n),
            "--output",
            str(output_json),
        ]
        work_dir = str(main_script.parent)

    params = subprocess.list2cmdline(cmd_args)

    sei = _SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.hwnd = None
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = params
    sei.lpDirectory = work_dir
    sei.nShow = SW_HIDE

    shell32 = ctypes.windll.shell32
    kernel32 = ctypes.windll.kernel32

    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.GetLastError()
        if err == 1223:  # ERROR_CANCELLED
            return False, "你取消了 Windows 管理员授权请求，已保持普通权限。"
        return False, f"请求管理员权限失败（Windows 错误码: {err}）。"

    try:
        if sei.hProcess:
            kernel32.WaitForSingleObject(sei.hProcess, INFINITE)
            exit_code = wintypes.DWORD(0)
            kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code))
            if exit_code.value != 0:
                return False, f"提权扫描进程异常退出（退出码: {exit_code.value}）。"
    finally:
        if sei.hProcess:
            kernel32.CloseHandle(sei.hProcess)

    if not output_json.exists():
        return False, "提权扫描完成但未生成结果文件。"

    return True, "管理员深度扫描完成。"


def relaunch_as_admin(main_script: Path) -> Tuple[bool, str]:
    """在用户明确同意后，以管理员身份重启整个客户端（用于清理需要管理员权限的临时文件）."""
    if os.name != "nt":
        return False, "仅支持 Windows。"
    exe = _get_python_executable()
    params = subprocess.list2cmdline([str(main_script)])
    ret = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", exe, params, str(main_script.parent), SW_SHOWNORMAL
    )
    if ret <= 32:
        return False, "未获得管理员权限（可能已取消 UAC 弹窗）。"
    return True, "已启动管理员实例。"
