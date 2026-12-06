from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

import httpx

BASE_DIR = Path(__file__).resolve().parent.parent
RUNTIME_DIR = BASE_DIR / "runtime" / "llama"
MODELS_DIR = BASE_DIR / "models"
CONFIG_FILE = BASE_DIR / "data" / "llm_config.json"

MODEL_FILENAME = "qwen2.5-3b-instruct-q4_k_m.gguf"
MODEL_URLS = [
    f"https://modelscope.cn/models/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/master/{MODEL_FILENAME}",
    f"https://hf-mirror.com/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/{MODEL_FILENAME}",
    f"https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/{MODEL_FILENAME}",
]


def download_file(client: httpx.Client, url: str, dest: Path, label: str) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        with client.stream("GET", url, follow_redirects=True) as resp:
            if resp.status_code != 200:
                print(f"[{label}] HTTP {resp.status_code} from {url}")
                return False
            total = int(resp.headers.get("content-length", 0))
            downloaded = 0
            last_pct = -1
            with tmp.open("wb") as f:
                for chunk in resp.iter_bytes(chunk_size=1024 * 256):
                    if not chunk:
                        continue
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total > 0:
                        pct = int(downloaded * 100 / total)
                        if pct != last_pct and pct % 10 == 0:
                            last_pct = pct
                            print(
                                f"[{label}] {pct}% ({downloaded / 1024 / 1024:.1f} / {total / 1024 / 1024:.1f} MB)",
                                flush=True,
                            )
        tmp.replace(dest)
        print(f"[{label}] 下载完成: {dest}", flush=True)
        return True
    except Exception as exc:
        print(f"[{label}] 下载失败 ({url}): {exc}", flush=True)
        tmp.unlink(missing_ok=True)
        return False


def setup_llama_server(client: httpx.Client) -> Path:
    existing = list(RUNTIME_DIR.rglob("llama-server.exe"))
    if existing:
        print(f"[Engine] 已存在: {existing[0]}", flush=True)
        return existing[0]

    print("[Engine] 正在查询 llama.cpp 最新 Windows Vulkan 版本...", flush=True)
    resp = client.get(
        "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=15",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "SmartDisk-AI-Cleaner"},
        follow_redirects=True,
    )
    resp.raise_for_status()
    releases = resp.json()

    tag = "latest"
    target_asset = None
    for rel in releases:
        assets = rel.get("assets", [])
        for a in assets:
            name = a.get("name", "").lower()
            if "win-vulkan-x64.zip" in name:
                target_asset = a
                tag = rel.get("tag_name", "latest")
                break
        if target_asset:
            break

    if not target_asset:
        for rel in releases:
            for a in rel.get("assets", []):
                name = a.get("name", "").lower()
                if "win-cpu-x64.zip" in name:
                    target_asset = a
                    tag = rel.get("tag_name", "latest")
                    break
            if target_asset:
                break

    if not target_asset:
        raise RuntimeError("未在 llama.cpp 最近发布中找到 Windows x64 预编译包。")

    zip_url = target_asset["browser_download_url"]
    zip_path = RUNTIME_DIR / target_asset["name"]
    print(f"[Engine] 找到版本 {tag}: {target_asset['name']}", flush=True)

    if not download_file(client, zip_url, zip_path, "Engine"):
        raise RuntimeError("下载 llama.cpp 推理引擎失败。")

    print("[Engine] 正在解压推理引擎...", flush=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(RUNTIME_DIR)
    zip_path.unlink(missing_ok=True)

    found = list(RUNTIME_DIR.rglob("llama-server.exe"))
    if not found:
        raise RuntimeError("解压完成但未找到 llama-server.exe。")
    print(f"[Engine] 就绪: {found[0]}", flush=True)
    return found[0]


def setup_model(client: httpx.Client) -> Path:
    dest = MODELS_DIR / MODEL_FILENAME
    if dest.exists() and dest.stat().st_size > 1_500_000_000:
        print(f"[Model] 已存在: {dest}", flush=True)
        return dest

    for url in MODEL_URLS:
        print(f"[Model] 尝试下载: {url}", flush=True)
        if download_file(client, url, dest, "Model"):
            return dest
    raise RuntimeError("所有镜像源均未能下载模型文件。")


def main() -> int:
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    with httpx.Client(timeout=httpx.Timeout(30.0, read=120.0)) as client:
        server_exe = setup_llama_server(client)
        model_path = setup_model(client)

    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    cfg = {
        "server_exe": str(server_exe),
        "model_path": str(model_path),
        "gpu_layers": 99,
        "context_size": 4096,
        "threads": 6,
    }
    CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[Config] 已写入配置: {CONFIG_FILE}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
