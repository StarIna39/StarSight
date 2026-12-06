from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.rules import RulesEngine, UserMemoryStore
from app.scanner import scan_disk


def get_base_dir() -> Path:
    """兼容源码运行与 PyInstaller 打包后的独立 .exe 运行."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


BASE_DIR = get_base_dir()


def _run_elevated_scan_cli(args: argparse.Namespace) -> int:
    """
    管理员只读扫描子进程入口（仅在用户明确点击同意并通过 Windows UAC 后调用）。
    绝对不执行任何删除或修改，仅将扫描摘要 JSON 写入指定输出文件后退出。
    """
    memory_store = UserMemoryStore(BASE_DIR / "data" / "user_memory.json")
    rules_engine = RulesEngine(memory_store=memory_store)
    summary = scan_disk(
        root_path=args.root,
        min_size_mb=args.min_mb,
        top_n=args.top_n,
        rules_engine=rules_engine,
    )
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(summary.to_dict(), ensure_ascii=False),
        encoding="utf-8",
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="StarSight")
    parser.add_argument("--elevated-scan", action="store_true", help="内部使用：只读管理员扫描模式")
    parser.add_argument("--root", type=str, default="C:\\")
    parser.add_argument("--min-mb", type=int, default=50)
    parser.add_argument("--top-n", type=int, default=100)
    parser.add_argument("--output", type=str, default="")
    args, unknown = parser.parse_known_args()

    if args.elevated_scan:
        return _run_elevated_scan_cli(args)

    from PySide6.QtWidgets import QApplication
    from app.ui.main_window import MainWindow

    app = QApplication([sys.argv[0]] + unknown)
    app.setApplicationName("StarSight")
    win = MainWindow(base_dir=BASE_DIR, main_script=Path(__file__).resolve())
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
