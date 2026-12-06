# StarSight

> **Local-first, privacy-preserving Windows disk cleaner with a bundled offline LLM (`llama.cpp`), TreeSize-style hierarchy breakdown, strict OS red-line guardrails, and clinical Swiss minimalist UI.**

English (Default) | [简体中文](#简体中文说明)

---

## Key Features

- **100% Offline Local AI (No Ollama Required)**: Bundles and manages `llama-server.exe` (`llama.cpp` Vulkan/CPU) automatically. File paths never leave your computer, and VRAM is released cleanly on exit.
- **Safety-First 5-Layer Architecture**:
  1. **Hard-Coded OS Red-Lines**: Protects `System32`, `WinSxS`, `SystemApps`, `Boot`, drive roots, and core user profile directories (`Desktop`, `Documents`, `Pictures`, etc.) at both UI and deletion layers.
  2. **Deterministic Rules Engine**: Instant bilingual recognition for Windows Temp, Update Cache, Browser Caches, GPU Driver Leftovers, Package Caches, WeChat/QQ, `node_modules`, etc.
  3. **Conservative Local LLM Explainer**: Explains unknown directories in plain language; **never** outputs `Safe` unilaterally, **never** locks non-redline items, and guards against misclassifying installed binaries (`.exe`/`.dll`) as cache.
  4. **Explicit-Consent Read-Only UAC Elevation**: Launches as a standard user; only requests Windows UAC to run a one-time **read-only** scan helper when you explicitly agree.
  5. **Human-in-the-Loop Recycle Bin Cleanup**: Every deletion requires explicit selection + final confirmation, moves items safely to the **Windows Recycle Bin** (`send2trash`), and writes an inspectable audit log (`data/clean_audit.jsonl`).
- **TreeSize-Style Hierarchy Breakdown**: Expand any folder lazily with proportional bars, double-click to locate in Explorer, or right-click any single sub-file/subfolder for granular AI analysis.
- **Verified User Feedback Flywheel**: Submit classification corrections with dual-stage validation (fact rules + independent local model review) to prevent dataset poisoning.
- **Bilingual UI**: Defaults to **English**, instant live switching to **简体中文** in **Settings**.

## Quick Start (From Source)

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

Or double-click `start.bat`.

### Download Local Engine & Model
- **Option A (In-App)**: Open **Settings** → click **Download Lite Model (1.5B · ~1.0 GB)**.
- **Option B (CLI)**: Run `.\.venv\Scripts\python.exe scripts\setup_local_llm.py`.

## Build Lightweight Release Package (For GitHub Releases)

Build a standalone Windows portable zip (`dist/StarSight-win64-lite.zip`, ~70–100 MB, excludes the 1 GB model so users download it on demand inside Settings):

```powershell
.\.venv\Scripts\python.exe scripts\build_release.py
```

## Optional: Fine-Tune Your Own 1.5B Model

See [`training/README_TRAIN.md`](training/README_TRAIN.md) for the complete QLoRA fine-tuning and GGUF quantization pipeline (`Qwen2.5-1.5B-Instruct` → ~940 MB `Q4_K_M.gguf`).

---

## 简体中文说明

**StarSight** 是一款面向 Windows 的本地离线智能磁盘透视与安全清理桌面客户端：

- **纯本地离线推理（不依赖 Ollama）**：内置管理 `llama.cpp`（`llama-server.exe`），文件名绝不上传云端，退出即释放显存；默认界面为英文，可在顶部 **Settings（设置）** 中一键切换为**简体中文**。
- **五层安全兜底**：硬编码系统红线（`System32`、`WinSxS`、`SystemApps`、用户核心个人目录等）+ 确定性规则引擎 + 保守型本地 AI 解释器（不越权标 `safe`、不锁定普通目录、防 `.exe`/`.dll` 软件本体误判为缓存）+ 按需只读 UAC 提权 + 默认移入 Windows 回收站与审计日志。
- **TreeSize 风格目录透视**：右侧实时按占比展开任意文件夹内部结构，支持右键对任意单个子文件/子目录发起细分 AI 分析。
- **轻量安装包打包**：运行 `.\.venv\Scripts\python.exe scripts\build_release.py` 即可生成可直接上传 GitHub Release 的轻量便携包（首次启动可在「设置」里一键下载 ~1.0 GB 轻量 1.5B 模型）。

## License

[MIT](LICENSE)
