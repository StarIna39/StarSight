from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional

import httpx

from app.i18n import get_language
from app.llm_engine import LocalLLMEngine
from app.models import AnalysisSource, RiskLevel, ScanItem, format_size
from app.rules import is_hard_protected, normalize_win_path

SYSTEM_PROMPT_EN = """You are a conservative Windows storage analyst.
Given folder/file metadata (path, size, file_count, exe_count, dll_count, top_extensions, sample_files), briefly explain what each item is and give a safe recommendation.

Rules:
1. Be conservative. Any custom workspace, project, personal media, AI model, or installed software directory MUST use risk_level "caution", NEVER "App Cache".
2. Only use risk_level "recommended" when the path/files clearly indicate cache, temp, logs, or old installers.
3. Never suggest moving to D: drive if the path is already on D: or another non-C drive.

Output strictly a JSON array (no extra text), one object per input item in the same order:
[
  {
    "index": 0,
    "category": "Short English category (e.g. Installed Program, App Cache, Personal Workspace, Media Assets, Dev Environment, Unknown Folder)",
    "risk_level": "recommended or caution or protected",
    "reason": "1-2 concise sentences explaining what this is and the impact of deleting it",
    "suggested_action": "Concrete advice (Keep / Review manually / Uninstall via Settings / Clean cache)",
    "confidence": 0.7
  }
]
"""

SYSTEM_PROMPT = """你是一位严谨、保守的 Windows 磁盘目录用途解释顾问。
你的任务是根据用户提供的文件夹/大文件元数据（路径、大小、文件数量、可执行程序数、主要后缀名、抽样文件名、最后修改时间），用简明大白话说明它是什么用途，并给出保守建议。

【核心原则】
1. 默认保守！任何不认识的自定义目录（例如个人工作区、项目目录、模型目录、音乐/视频目录、软件安装目录），risk_level 必须填 "caution"，绝不能猜成 "软件缓存" 或 "safe"！
2. 只有在路径名或抽样文件明确显示它是缓存/临时文件/日志/旧安装包（如 Cache、Temp、Logs、CrashDumps、Downloads 安装包）时，才可以填 "recommended"。
3. 严禁复读模板！如果文件已经在 D 盘或其他非 C 盘，绝对不要建议“迁移到 D 盘”。

【risk_level 取值含义】
- "recommended"：有明确证据表明是缓存、临时文件、旧安装包或可重新生成的依赖。
- "caution"：软件程序本体、个人文档、工作区、模型、媒体、游戏、或不确定的目录（绝大多数未知目录都应填此项）。
- "protected"：Windows 核心系统文件或关键系统目录。

【输出格式】
必须严格返回 JSON 数组，不要输出任何额外解释：
[
  {
    "index": 0,
    "category": "简短中文分类（如：软件安装程序 / 软件缓存 / 个人工作区 / 媒体素材 / 开发环境 / 未知目录）",
    "risk_level": "recommended 或 caution 或 protected",
    "reason": "客观说明它大概率是什么，以及删了可能的影响（不确定的请直说不确定）",
    "suggested_action": "结合所在盘符给出务实建议（保留 / 人工确认 / 规范卸载 / 清理缓存）",
    "confidence": 0.1 到 0.85 之间的诚实置信度
  }
]
"""

PERSONAL_PATH_MARKERS = (
    "\\documents\\",
    "\\desktop\\",
    "\\pictures\\",
    "\\videos\\",
    "\\music\\",
    "\\onedrive\\",
)

KEEP_ACTION_KEYWORDS = ("保留", "勿删", "不要删", "不可删", "不能删", "迁移")
PERSONAL_CATEGORY_KEYWORDS = (
    "个人",
    "工作",
    "文档",
    "照片",
    "论文",
    "代码",
    "工程",
    "系统",
    "重要",
    "模型",
    "音乐",
    "视频",
    "软件安装",
    "软件本体",
    "软件程序",
    "游戏",
)
CACHE_LIKE_CATEGORIES = ("缓存", "临时", "垃圾", "日志")

PROGRAM_FILE_EXTS = {".exe", ".dll", ".sys", ".msi", ".bat", ".cmd", ".ps1", ".scr"}

PROGRAM_PATH_MARKERS = (
    "\\program files\\",
    "\\program files (x86)\\",
    "\\appdata\\local\\programs\\",
)

EXPLICIT_CACHE_NAMES = {
    "cache",
    "caches",
    "code cache",
    "gpucache",
    "shadercache",
    "dxcache",
    "d3dscache",
    "temp",
    "tmp",
    "logs",
    "log",
    "crashdumps",
    "crashpad",
    "downloader",
    "media cache files",
}

CLEANABLE_PATH_HINTS = (
    "cache",
    "temp",
    "tmp",
    "crashdump",
    "crashpad",
    "minidump",
    "logs",
    "node_modules",
    "__pycache__",
    "softwaredistribution",
    "deliveryoptimization",
    "downloader",
)

CACHE_VERSION = 2


def is_likely_program_directory(item: ScanItem) -> bool:
    """
    判断该项是否明显为可执行程序单文件或已安装的软件程序本体目录：
    1. 单文件：.exe/.dll/.sys/.msi/.bat/.cmd/.ps1/.scr 一律拦截；
    2. 文件夹：位于 Program Files / Programs 下，或含卸载器、含 .exe、或任意盘符下含 >=5 个 .dll。
    """
    if not item.is_dir:
        ext = os.path.splitext(item.name.lower())[1]
        return ext in PROGRAM_FILE_EXTS
    name_lower = item.name.lower()
    if name_lower in EXPLICIT_CACHE_NAMES:
        return False
    path_lower = item.path.lower()
    in_program_root = any(m in path_lower for m in PROGRAM_PATH_MARKERS)
    has_binaries = item.has_uninstaller or item.exe_count >= 1 or item.dll_count >= 5
    return in_program_root or has_binaries


def _has_explicit_cleanable_signal(item: ScanItem) -> bool:
    """仅当路径/目录名本身带有明确缓存/临时/日志/依赖特征时，才允许 LLM 输出 recommended."""
    name_lower = item.name.lower()
    path_lower = item.path.lower()
    if name_lower in EXPLICIT_CACHE_NAMES:
        return True
    return any(hint in path_lower for hint in CLEANABLE_PATH_HINTS)


def _extract_json_array(text: str) -> Optional[list]:
    """容错提取模型返回的 JSON 数组."""
    text = text.strip()
    # 去掉可能的 <think>...</think> 思考块（适配 Qwen3 等推理模型）
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    # 去掉 markdown 代码块标记
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict) and "items" in parsed and isinstance(parsed["items"], list):
            return parsed["items"]
    except Exception:
        pass

    # 回退：截取最外层 [ ... ]
    start = text.find("[")
    end = text.rfind("]")
    if start != -1 and end != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, list):
                return parsed
        except Exception:
            pass
    return None


def _item_to_prompt_payload(idx: int, item: ScanItem) -> dict:
    mtime_str = (
        datetime.fromtimestamp(item.last_modified).strftime("%Y-%m-%d")
        if item.last_modified > 0
        else "未知"
    )
    top_exts = {k: format_size(v) for k, v in list(item.top_extensions.items())[:5]}
    return {
        "index": idx,
        "path": item.path,
        "type": "文件夹" if item.is_dir else "单文件",
        "size": format_size(item.size_bytes),
        "file_count": item.file_count,
        "last_modified": mtime_str,
        "exe_count": item.exe_count,
        "dll_count": item.dll_count,
        "has_uninstaller": item.has_uninstaller,
        "exe_samples": item.exe_samples[:4],
        "top_extensions": top_exts,
        "sample_files": item.sample_names[:6],
    }


class LLMAnalysisCache:
    """带版本号的本地 LLM 分析缓存：版本升级时自动作废旧缓存，确保新护栏与新 Prompt 生效."""

    def __init__(self, cache_file: Path):
        self.cache_file = cache_file
        self._data: Dict[str, dict] = {}
        self.load()

    def load(self) -> None:
        if self.cache_file.exists():
            try:
                raw = json.loads(self.cache_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and raw.get("version") == CACHE_VERSION:
                    entries = raw.get("entries", {})
                    if isinstance(entries, dict):
                        self._data = entries
                        return
                # 旧版本或无版本号缓存自动清空作废
                self._data = {}
            except Exception:
                self._data = {}

    def save(self) -> None:
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": CACHE_VERSION, "entries": self._data}
        self.cache_file.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _cache_key(self, path: str, lang: Optional[str] = None) -> str:
        use_lang = lang or get_language()
        return f"{use_lang}:{normalize_win_path(path)}"

    def get(self, path: str, lang: Optional[str] = None) -> Optional[dict]:
        return self._data.get(self._cache_key(path, lang))

    def set(self, path: str, item: ScanItem, lang: Optional[str] = None) -> None:
        self._data[self._cache_key(path, lang)] = {
            "category": item.category,
            "risk_level": item.risk_level.value,
            "reason": item.reason,
            "suggested_action": item.suggested_action,
            "confidence": item.confidence,
        }


class LocalLLMAnalyzer:
    """批量调用内置本地 LLM 对未知目录/文件进行分类与清理建议评估."""

    def __init__(
        self,
        engine: LocalLLMEngine,
        batch_size: int = 2,
        cache_file: Optional[Path] = None,
    ):
        self.engine = engine
        self.batch_size = batch_size
        self.cache = LLMAnalysisCache(
            cache_file or (engine.base_dir / "data" / "llm_cache.json")
        )

    def _apply_llm_result(self, item: ScanItem, r: dict) -> None:
        # 1. 硬编码系统红线（唯一允许程序自动锁定的情形）
        hard_prot, hard_reason = is_hard_protected(item.path)
        if hard_prot:
            item.category = "Windows 系统核心"
            item.risk_level = RiskLevel.PROTECTED
            item.reason = hard_reason
            item.suggested_action = "系统保护项，禁止删除。"
            item.locked_protected = True
            item.source = AnalysisSource.RULE
            return

        raw_risk = str(r.get("risk_level", "caution")).lower().strip()
        try:
            risk = RiskLevel(raw_risk)
        except ValueError:
            risk = RiskLevel.CAUTION

        # 2. LLM 降级为“保守解释器”：
        #    - 永不允许 LLM 锁定为 protected（仅红线和用户记忆可锁定）；
        #    - 永不允许 LLM 输出 safe（仅确定性规则引擎可输出 safe）。
        if risk in (RiskLevel.PROTECTED, RiskLevel.SAFE):
            risk = RiskLevel.CAUTION

        conf = min(0.85, max(0.0, float(r.get("confidence", 0.5))))
        is_zh = get_language() == "zh"
        category = str(r.get("category", "未分类" if is_zh else "Unclassified"))[:30]
        reason = str(r.get("reason", ""))
        action = str(r.get("suggested_action", "请人工确认" if is_zh else "Please review manually."))

        # 3. 软件程序本体 & 可执行单文件防误判护栏（含任意盘符 >=5 DLL 与单文件 .exe/.dll）
        if is_likely_program_directory(item):
            risk = RiskLevel.CAUTION
            if any(k in category.lower() for k in CACHE_LIKE_CATEGORIES + ("cache", "temp")) or not category:
                if item.is_dir:
                    category = "软件安装程序" if is_zh else "Installed Program"
                else:
                    category = "可执行程序/组件" if is_zh else "Executable / Binary"
            if not reason or "缓存" in reason or "cache" in reason.lower():
                if not item.is_dir:
                    reason = (
                        f"这是一个可执行程序或系统组件文件（{item.name}），不是缓存文件。"
                        if is_zh
                        else f"Executable or binary component ({item.name}), not a cache file."
                    )
                else:
                    hint_parts = []
                    if item.exe_count > 0:
                        hint_parts.append(f"{item.exe_count} .exe")
                    if item.dll_count >= 5:
                        hint_parts.append(f"{item.dll_count} .dll")
                    hint = f" ({', '.join(hint_parts)})" if hint_parts else ""
                    reason = (
                        f"该目录为已安装的软件程序本体{hint}，直接删除会导致对应软件无法运行或卸载异常。"
                        if is_zh
                        else f"Installed software binary directory{hint}. Deleting it directly may break the app."
                    )
            action = (
                "请保留或通过 Windows「设置 → 应用」规范卸载，切勿当作缓存直接删除。"
                if is_zh
                else "Keep, or uninstall properly via Windows Settings → Apps. Do not delete as cache."
            )

        # 4. 非明确缓存路径封顶为 caution：避免小模型对自定义目录/工作区/模型目录乱标 recommended
        path_lower = item.path.lower()
        if risk == RiskLevel.RECOMMENDED:
            has_clean_signal = _has_explicit_cleanable_signal(item)
            is_personal_path = any(m in path_lower for m in PERSONAL_PATH_MARKERS)
            is_personal_cat = any(k in category for k in PERSONAL_CATEGORY_KEYWORDS)
            if (not has_clean_signal) or is_personal_path or is_personal_cat:
                risk = RiskLevel.CAUTION
                if any(k in category.lower() for k in CACHE_LIKE_CATEGORIES + ("cache", "temp")):
                    category = "自定义/未知目录" if is_zh else "Custom / Unknown Folder"

        # 5. 清理“已经在 D 盘却建议迁到 D 盘”的荒谬复读建议
        action_lower = action.lower()
        if (not path_lower.startswith("c:\\")) and ("d 盘" in action_lower or "d盘" in action_lower or "d drive" in action_lower):
            action = (
                "该目录已位于非系统盘，请打开目录内容透视确认用途后再决定保留或清理。"
                if is_zh
                else "Already on a non-system drive. Inspect its contents in the hierarchy tree before deciding."
            )

        item.category = category
        item.risk_level = risk
        item.reason = reason
        item.suggested_action = action
        item.confidence = conf
        item.source = AnalysisSource.LLM
        item.locked_protected = False  # 最终决定权始终归用户

    def _query_batch(
        self,
        client: httpx.Client,
        url: str,
        batch: List[ScanItem],
        lang: str,
    ) -> Optional[list]:
        payload_list = [_item_to_prompt_payload(i, item) for i, item in enumerate(batch)]
        if lang == "en":
            sys_prompt = SYSTEM_PROMPT_EN
            user_msg = (
                "Analyze the following Windows storage items and return ONLY a valid JSON array:\n"
                + json.dumps(payload_list, ensure_ascii=False, indent=2)
            )
        else:
            sys_prompt = SYSTEM_PROMPT
            user_msg = (
                "请分析以下磁盘占用项目，并返回严格符合格式要求的 JSON 数组：\n"
                + json.dumps(payload_list, ensure_ascii=False, indent=2)
            )

        resp = client.post(
            url,
            json={
                "model": "local-model",
                "temperature": 0.0,
                "top_p": 1.0,
                "seed": 42,
                "max_tokens": 1536,
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": user_msg},
                ],
            },
        )
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"]
        return _extract_json_array(content)

    def _match_results_to_batch(self, batch: List[ScanItem], results: list) -> Dict[int, dict]:
        """兼容 0-based index、1-based index 或缺失 index 的位置顺序匹配."""
        matched: Dict[int, dict] = {}
        dicts = [r for r in results if isinstance(r, dict)]
        if not dicts:
            return matched

        # 先尝试按 0-based index 精确匹配
        for r in dicts:
            if "index" in r:
                try:
                    idx = int(r["index"])
                    if 0 <= idx < len(batch) and idx not in matched:
                        matched[idx] = r
                except Exception:
                    pass

        # 若数量对不上，回退按顺序逐一对齐（兼容 1-based 或无 index 输出）
        if len(matched) < len(batch) and len(dicts) == len(batch):
            matched = {i: dicts[i] for i in range(len(batch))}
        elif len(matched) < len(batch):
            for i in range(len(batch)):
                if i not in matched and i < len(dicts):
                    matched[i] = dicts[i]
        return matched

    def analyze_items(
        self,
        items: List[ScanItem],
        progress_cb: Optional[Callable[[str, int, int], None]] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
        batch_done_cb: Optional[Callable[[], None]] = None,
    ) -> int:
        """
        对尚未分类（source == PENDING）的项调用本地大模型分析。
        优先命中本地缓存，未命中的按固定顺序确定性（temperature=0, seed=42）推理；
        若批次解析失败或漏项，自动逐条重试，避免静默留成未分类。
        """
        pending_all = [it for it in items if it.source == AnalysisSource.PENDING]
        if not pending_all:
            return 0

        lang = get_language()

        # 先从本地缓存恢复已分析过的路径，保证 100% 一致性
        to_query: List[ScanItem] = []
        cached_hits = 0
        for item in pending_all:
            cached = self.cache.get(item.path, lang=lang)
            if cached:
                self._apply_llm_result(item, cached)
                cached_hits += 1
            else:
                to_query.append(item)

        if cached_hits > 0 and batch_done_cb:
            batch_done_cb()

        if not to_query:
            if progress_cb:
                msg = (
                    f"本地 AI 分类完成（全部 {cached_hits} 项命中一致性缓存）。"
                    if lang == "zh"
                    else f"Local AI classification complete ({cached_hits} cached items)."
                )
                progress_cb(msg, len(pending_all), len(pending_all))
            return cached_hits

        to_query.sort(key=lambda x: normalize_win_path(x.path))

        ok, msg = self.engine.start(
            status_cb=lambda s: progress_cb(s, 0, len(to_query)) if progress_cb else None
        )
        if not ok:
            raise RuntimeError(msg)

        url = f"{self.engine.base_url}/v1/chat/completions"
        analyzed_count = cached_hits
        cache_dirty = False

        with httpx.Client(timeout=120.0) as client:
            for start in range(0, len(to_query), self.batch_size):
                if cancel_check and cancel_check():
                    break
                batch = to_query[start : start + self.batch_size]
                if progress_cb:
                    msg = (
                        f"本地 AI 正在分析第 {start + 1}~{start + len(batch)} / {len(to_query)} 项..."
                        if lang == "zh"
                        else f"Local AI analyzing items {start + 1}–{start + len(batch)} / {len(to_query)}..."
                    )
                    progress_cb(msg, start, len(to_query))

                by_index: Dict[int, dict] = {}
                try:
                    results = self._query_batch(client, url, batch, lang)
                    if results:
                        by_index = self._match_results_to_batch(batch, results)
                except Exception:
                    by_index = {}

                # 对批次中漏掉或解析失败的项，逐条单发重试（1.5B 单条成功率接近 100%）
                for i, item in enumerate(batch):
                    if cancel_check and cancel_check():
                        break
                    r = by_index.get(i)
                    if not r and len(batch) > 1:
                        try:
                            single_res = self._query_batch(client, url, [item], lang)
                            if single_res and isinstance(single_res[0], dict):
                                r = single_res[0]
                        except Exception:
                            r = None

                    if not r:
                        item.category = "自定义/未知目录" if lang == "zh" else "Unknown Folder"
                        item.risk_level = RiskLevel.CAUTION
                        item.reason = (
                            "本地模型未能确定该目录用途，已保守归类为谨慎确认。"
                            if lang == "zh"
                            else "Local model could not reliably identify this folder; marked Caution for safety."
                        )
                        item.suggested_action = (
                            "请展开右侧目录树人工确认后再决定。"
                            if lang == "zh"
                            else "Inspect its contents in the hierarchy tree before deciding."
                        )
                        item.source = AnalysisSource.LLM
                        item.locked_protected = False
                        continue

                    self._apply_llm_result(item, r)
                    if item.source == AnalysisSource.LLM:
                        self.cache.set(item.path, item, lang=lang)
                        cache_dirty = True
                    analyzed_count += 1

                if batch_done_cb:
                    batch_done_cb()

        if cache_dirty:
            self.cache.save()

        if progress_cb:
            msg = (
                f"本地 AI 分析完成，共智能评估 {analyzed_count} 项。"
                if lang == "zh"
                else f"Local AI analysis complete ({analyzed_count} items evaluated)."
            )
            progress_cb(msg, len(to_query), len(to_query))
        return analyzed_count
