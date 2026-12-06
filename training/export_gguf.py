"""
将微调合并后的 Qwen2.5-1.5B 模型转换并量化为单个 ~1.0 GB 的 Q4_K_M GGUF 文件，
并可直接写入 data/llm_config.json 让桌面客户端开箱即用。
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
MERGED_DIR = BASE_DIR / "training" / "output" / "merged_qwen1.5b"
FP16_GGUF = BASE_DIR / "training" / "output" / "starsight-qwen1.5b-f16.gguf"
FINAL_GGUF = BASE_DIR / "models" / "starsight-qwen1.5b-q4_k_m.gguf"
QUANTIZE_EXE = BASE_DIR / "runtime" / "llama" / "llama-quantize.exe"
CONFIG_FILE = BASE_DIR / "data" / "llm_config.json"


def find_convert_script() -> Path | None:
    candidates = [
        BASE_DIR / "training" / "llama.cpp" / "convert_hf_to_gguf.py",
        BASE_DIR / "runtime" / "llama" / "convert_hf_to_gguf.py",
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def main() -> int:
    if not MERGED_DIR.exists():
        print(f"错误：未找到合并后的模型目录 {MERGED_DIR}，请先运行 training/train_qlora.py")
        return 1

    convert_py = find_convert_script()
    if convert_py is None:
        print(
            "未找到 llama.cpp 的 convert_hf_to_gguf.py。\n"
            "请先克隆（仅浅克隆，几秒钟）：\n"
            f"  git clone --depth 1 https://github.com/ggml-org/llama.cpp.git \"{BASE_DIR / 'training' / 'llama.cpp'}\"\n"
            "然后再重新运行本脚本。"
        )
        return 1

    if not QUANTIZE_EXE.exists():
        print(f"错误：未找到量化工具 {QUANTIZE_EXE}")
        return 1

    print("[Step 1/2] 转换为 FP16 GGUF...")
    subprocess.run(
        [
            sys.executable,
            str(convert_py),
            str(MERGED_DIR),
            "--outfile",
            str(FP16_GGUF),
            "--outtype",
            "f16",
        ],
        check=True,
    )

    print("[Step 2/2] 量化为 Q4_K_M (~1.0 GB)...")
    FINAL_GGUF.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(QUANTIZE_EXE), str(FP16_GGUF), str(FINAL_GGUF), "Q4_K_M"],
        check=True,
    )

    # 清理中间 FP16 大文件
    FP16_GGUF.unlink(missing_ok=True)
    print(f"[Done] 专属轻量模型已生成：{FINAL_GGUF} ({FINAL_GGUF.stat().st_size / 1024 / 1024:.1f} MB)")

    if CONFIG_FILE.exists():
        cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        cfg["model_path"] = str(FINAL_GGUF)
        CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[Config] 已自动切换客户端默认模型为：{FINAL_GGUF.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
