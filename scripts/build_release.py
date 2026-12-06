"""
StarSight · 轻量绿色安装包构建脚本（面向 GitHub Release）。

产物：dist/StarSight-win64-lite.zip（约 70~100 MB）
- 包含独立 StarSight.exe + 精简 Qt6 运行库（剔除未使用的 WebEngine / PDF 大库）
- 包含内置 llama.cpp Vulkan 推理引擎（runtime/llama/）
- 不打包 940 MB 的 .gguf 模型，用户首次启动可在 Settings 里一键下载轻量 1.5B 模型。
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DIST_DIR = BASE_DIR / "dist"
BUILD_DIR = BASE_DIR / "build"
APP_OUT_DIR = DIST_DIR / "StarSight"
RUNTIME_SRC = BASE_DIR / "runtime" / "llama"
ZIP_OUT = DIST_DIR / "StarSight-win64-lite.zip"


def ensure_pyinstaller() -> None:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("[Build] Installing PyInstaller...")
        subprocess.run([sys.executable, "-m", "pip", "install", "pyinstaller"], check=True)


def build_exe() -> None:
    if APP_OUT_DIR.exists():
        shutil.rmtree(APP_OUT_DIR)
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name",
        "StarSight",
        # 剔除未使用的重型 Qt 模块，大幅减小轻量包体积
        "--exclude-module",
        "PySide6.QtWebEngine",
        "--exclude-module",
        "PySide6.QtWebEngineCore",
        "--exclude-module",
        "PySide6.QtWebEngineWidgets",
        "--exclude-module",
        "PySide6.QtPdf",
        "--exclude-module",
        "PySide6.QtPdfWidgets",
        "--exclude-module",
        "PySide6.Qt3DCore",
        "--exclude-module",
        "PySide6.QtQuick",
        "--exclude-module",
        "PySide6.QtQml",
        "--exclude-module",
        "PySide6.QtMultimedia",
        str(BASE_DIR / "main.py"),
    ]
    print("[Build] Running PyInstaller...")
    subprocess.run(cmd, cwd=str(BASE_DIR), check=True)


def assemble_lite_package() -> None:
    # 复制内置 llama.cpp Vulkan 推理引擎（仅保留运行所需 exe/dll）
    runtime_dst = APP_OUT_DIR / "runtime" / "llama"
    runtime_dst.mkdir(parents=True, exist_ok=True)
    if RUNTIME_SRC.exists():
        for f in RUNTIME_SRC.iterdir():
            if f.is_file() and f.suffix.lower() in (".exe", ".dll"):
                # 轻量包仅需 llama-server.exe 及其 DLL，排除量化/测试工具以控体积
                if f.suffix.lower() == ".exe" and f.name.lower() != "llama-server.exe":
                    continue
                shutil.copy2(f, runtime_dst / f.name)

    (APP_OUT_DIR / "models").mkdir(exist_ok=True)
    (APP_OUT_DIR / "data").mkdir(exist_ok=True)

    for doc in ("README.md", "LICENSE"):
        src = BASE_DIR / doc
        if src.exists():
            shutil.copy2(src, APP_OUT_DIR / doc)

    print(f"[Zip] Creating {ZIP_OUT} ...")
    if ZIP_OUT.exists():
        ZIP_OUT.unlink()
    with zipfile.ZipFile(ZIP_OUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for file_path in APP_OUT_DIR.rglob("*"):
            if file_path.is_file():
                arcname = Path("StarSight") / file_path.relative_to(APP_OUT_DIR)
                zf.write(file_path, arcname)

    size_mb = ZIP_OUT.stat().st_size / 1024 / 1024
    print(f"[Done] Lightweight release ready: {ZIP_OUT} ({size_mb:.1f} MB)")


def main() -> int:
    ensure_pyinstaller()
    build_exe()
    assemble_lite_package()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
