from __future__ import annotations

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.llm_analyzer import LocalLLMAnalyzer
from app.llm_engine import LocalLLMEngine
from app.models import ScanItem


def main() -> int:
    engine = LocalLLMEngine(BASE_DIR)
    ok, msg = engine.check_ready()
    print(f"[Check] ready={ok} model={Path(engine.config.model_path).name}", flush=True)
    if not ok:
        return 1

    samples = [
        ScanItem(
            path=r"C:\Users\STARINA\AppData\Local\CapCut\User Data\Cache",
            name="Cache",
            is_dir=True,
            size_bytes=4_500_000_000,
            file_count=3200,
            top_extensions={".mp4": 3_000_000_000, ".cache": 1_500_000_000},
            sample_names=["proxy_001.mp4", "render_tmp.cache"],
        ),
        ScanItem(
            path=r"C:\Users\STARINA\AppData\Local\JianyingPro\Apps",
            name="Apps",
            is_dir=True,
            size_bytes=1_800_000_000,
            file_count=2600,
            exe_count=10,
            dll_count=85,
            has_uninstaller=True,
            exe_samples=["JianyingPro.exe", "uninst.exe"],
            top_extensions={".dll": 900_000_000, ".pak": 700_000_000, ".exe": 200_000_000},
            sample_names=["JianyingPro.exe", "resources.pak", "uninst.exe"],
        ),
        ScanItem(
            path=r"D:\gimini working space",
            name="gimini working space",
            is_dir=True,
            size_bytes=600_000_000,
            file_count=420,
            top_extensions={".py": 20_000_000, ".jsonl": 15_000_000},
            sample_names=["main.py", "README.md"],
        ),
        ScanItem(
            path=r"D:\语音模型",
            name="语音模型",
            is_dir=True,
            size_bytes=6_200_000_000,
            file_count=95,
            top_extensions={".pth": 4_000_000_000, ".wav": 2_200_000_000},
            sample_names=["ref_voice.wav", "sovits.pth"],
        ),
        ScanItem(
            path=r"D:\dafeiyu",
            name="dafeiyu",
            is_dir=True,
            size_bytes=950_000_000,
            file_count=1800,
            exe_count=0,
            dll_count=20,
            top_extensions={".dll": 500_000_000, ".py": 100_000_000},
            sample_names=["python312.dll", "app.py"],
        ),
        ScanItem(
            path=r"D:\tools\antigravity-x64.exe",
            name="antigravity-x64.exe",
            is_dir=False,
            size_bytes=180_000_000,
            file_count=1,
            exe_count=1,
            exe_samples=["antigravity-x64.exe"],
            top_extensions={".exe": 180_000_000},
            sample_names=["antigravity-x64.exe"],
        ),
    ]

    try:
        # 使用临时缓存文件，确保本次完全真实推理
        tmp_cache = BASE_DIR / "data" / "_live_bench_cache.json"
        tmp_cache.unlink(missing_ok=True)
        analyzer = LocalLLMAnalyzer(engine, batch_size=3, cache_file=tmp_cache)
        count = analyzer.analyze_items(
            samples,
            progress_cb=lambda m, c, t: print(f"[Progress] {m}", flush=True),
        )
        print(f"[Result] analyzed={count}", flush=True)
        for it in samples:
            print(
                f"  - {it.path}\n"
                f"    类别={it.category} | 建议={it.risk_level.label} | 置信度={it.confidence}\n"
                f"    原因={it.reason}\n"
                f"    操作={it.suggested_action}",
                flush=True,
            )
        tmp_cache.unlink(missing_ok=True)
    finally:
        engine.stop()
        print("[Engine] 已安全关闭并释放显存。", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
