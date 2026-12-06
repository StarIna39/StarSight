from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Tuple

import httpx


@dataclass
class EngineConfig:
    server_exe: str = ""          # llama-server.exe 路径
    model_path: str = ""          # .gguf 模型文件路径
    gpu_layers: int = 99          # 默认全部卸载到显卡（RTX 5060 8G 可满载 3B~8B Q4）
    context_size: int = 4096      # 上下文长度
    threads: int = 6              # CPU 线程数

    def to_dict(self) -> dict:
        return {
            "server_exe": self.server_exe,
            "model_path": self.model_path,
            "gpu_layers": self.gpu_layers,
            "context_size": self.context_size,
            "threads": self.threads,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EngineConfig":
        return cls(
            server_exe=data.get("server_exe", ""),
            model_path=data.get("model_path", ""),
            gpu_layers=int(data.get("gpu_layers", 99)),
            context_size=int(data.get("context_size", 4096)),
            threads=int(data.get("threads", 6)),
        )


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LocalLLMEngine:
    """
    内置本地推理引擎管理器（基于 llama.cpp 的 llama-server.exe）：
    - 不依赖 Ollama，程序自主启停本地推理子进程；
    - 退出软件时自动关闭子进程，立即释放 8G 显存；
    - 自动扫描项目 runtime/ 与 models/ 目录发现引擎和 GGUF 模型。
    """

    def __init__(self, base_dir: Path):
        self.base_dir = base_dir
        self.runtime_dir = base_dir / "runtime" / "llama"
        self.models_dir = base_dir / "models"
        self.config_file = base_dir / "data" / "llm_config.json"

        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.models_dir.mkdir(parents=True, exist_ok=True)

        self.config = self._load_config()
        self._auto_discover()

        self._process: Optional[subprocess.Popen] = None
        self._port: Optional[int] = None
        self._lock = threading.Lock()

    def _load_config(self) -> EngineConfig:
        if self.config_file.exists():
            try:
                return EngineConfig.from_dict(
                    json.loads(self.config_file.read_text(encoding="utf-8"))
                )
            except Exception:
                pass
        return EngineConfig()

    def save_config(self) -> None:
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(
            json.dumps(self.config.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _auto_discover(self) -> None:
        """自动在 runtime/llama 和 models/ 中查找可用的 llama-server.exe 和 .gguf 模型."""
        if not self.config.server_exe or not Path(self.config.server_exe).exists():
            for p in self.runtime_dir.rglob("llama-server.exe"):
                self.config.server_exe = str(p)
                break

        if not self.config.model_path or not Path(self.config.model_path).exists():
            ggufs = sorted(self.models_dir.rglob("*.gguf"))
            if ggufs:
                self.config.model_path = str(ggufs[0])

    def list_local_models(self) -> List[Path]:
        return sorted(self.models_dir.rglob("*.gguf"))

    @property
    def base_url(self) -> Optional[str]:
        if self._port is None:
            return None
        return f"http://127.0.0.1:{self._port}"

    def is_running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def check_ready(self) -> Tuple[bool, str]:
        """检查引擎和模型文件是否已就绪."""
        self._auto_discover()
        if not self.config.server_exe or not Path(self.config.server_exe).exists():
            return False, (
                f"未找到内置推理引擎 llama-server.exe。\n"
                f"请点击「引擎与模型配置」指定或放置到：{self.runtime_dir}"
            )
        if not self.config.model_path or not Path(self.config.model_path).exists():
            return False, (
                f"未找到本地 GGUF 模型文件。\n"
                f"请将 .gguf 模型（推荐 Qwen2.5-7B-Instruct-Q4_K_M 或 Qwen2.5-3B-Instruct-Q4_K_M）放入：{self.models_dir}"
            )
        return True, "就绪"

    def start(
        self,
        timeout_sec: int = 60,
        status_cb: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, str]:
        """线程安全地启动内置 llama-server 子进程并等待健康检查通过，防止并发双启撑爆显存."""
        with self._lock:
            return self._start_unlocked(timeout_sec=timeout_sec, status_cb=status_cb)

    def _start_unlocked(
        self,
        timeout_sec: int = 60,
        status_cb: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, str]:
        if self.is_running():
            return True, f"本地推理引擎已在运行 ({self.base_url})"

        ok, msg = self.check_ready()
        if not ok:
            return False, msg

        self._port = _find_free_port()
        cmd = [
            self.config.server_exe,
            "-m",
            self.config.model_path,
            "--host",
            "127.0.0.1",
            "--port",
            str(self._port),
            "-c",
            str(self.config.context_size),
            "-ngl",
            str(self.config.gpu_layers),
            "-t",
            str(self.config.threads),
        ]

        if status_cb:
            from app.i18n import get_language

            model_name = Path(self.config.model_path).name
            msg = (
                f"正在加载本地模型到显卡显存: {model_name} ..."
                if get_language() == "zh"
                else f"Loading local model into GPU VRAM: {model_name} ..."
            )
            status_cb(msg)

        creationflags = 0
        if os.name == "nt":
            creationflags = subprocess.CREATE_NO_WINDOW

        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=str(Path(self.config.server_exe).parent),
                creationflags=creationflags,
            )
        except Exception as exc:
            self._process = None
            return False, f"启动推理引擎失败：{exc}"

        health_url = f"http://127.0.0.1:{self._port}/health"
        deadline = time.time() + timeout_sec
        with httpx.Client(timeout=2.0) as client:
            while time.time() < deadline:
                if self._process.poll() is not None:
                    err_text = ""
                    if self._process.stderr:
                        try:
                            err_text = self._process.stderr.read().decode("utf-8", errors="ignore")[-400:]
                        except Exception:
                            pass
                    self._process = None
                    return False, f"推理引擎启动后提前退出：\n{err_text}"
                try:
                    resp = client.get(health_url)
                    if resp.status_code == 200:
                        data = resp.json()
                        if data.get("status") == "ok":
                            return True, "本地推理引擎启动成功，模型已加载。"
                except Exception:
                    pass
                time.sleep(0.5)

        self._stop_unlocked()
        return False, "等待本地模型加载超时（60秒），请检查显存或模型文件是否完整。"

    def stop(self) -> None:
        """线程安全地关闭推理子进程并释放显存."""
        with self._lock:
            self._stop_unlocked()

    def _stop_unlocked(self) -> None:
        if self._process is not None:
            try:
                self._process.terminate()
                self._process.wait(timeout=5)
            except Exception:
                try:
                    self._process.kill()
                except Exception:
                    pass
            finally:
                self._process = None
                self._port = None
