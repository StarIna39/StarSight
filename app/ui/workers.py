from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import List

from PySide6.QtCore import QThread, Signal

from app.cleaner import CleanItemResult, SafeCleaner
from app.feedback import FeedbackReviewResult, FeedbackVerifier
from app.llm_analyzer import LocalLLMAnalyzer
from app.llm_engine import LocalLLMEngine
from app.models import AnalysisSource, ScanItem, ScanSummary
from app.privileges import run_elevated_readonly_scan
from app.rules import RulesEngine
from app.scanner import FolderChildEntry, inspect_single_path, list_folder_children, scan_disk


class ScanWorker(QThread):
    progress = Signal(str, int, int)
    finished_summary = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        root_path: str,
        min_size_mb: int,
        top_n: int,
        rules_engine: RulesEngine,
    ):
        super().__init__()
        self.root_path = root_path
        self.min_size_mb = min_size_mb
        self.top_n = top_n
        self.rules_engine = rules_engine
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        try:
            summary = scan_disk(
                root_path=self.root_path,
                min_size_mb=self.min_size_mb,
                top_n=self.top_n,
                rules_engine=self.rules_engine,
                progress_cb=lambda msg, cur, tot: self.progress.emit(msg, cur, tot),
                cancel_check=lambda: self._cancelled,
            )
            self.finished_summary.emit(summary)
        except Exception as exc:
            self.failed.emit(str(exc))


class ElevatedScanWorker(QThread):
    """在后台线程等待 UAC 提权只读扫描完成，避免卡死主界面."""
    status = Signal(str)
    finished_summary = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        main_script: Path,
        root_path: str,
        min_size_mb: int,
        top_n: int,
    ):
        super().__init__()
        self.main_script = main_script
        self.root_path = root_path
        self.min_size_mb = min_size_mb
        self.top_n = top_n

    def run(self) -> None:
        tmp_dir = Path(tempfile.gettempdir()) / "starsight"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        out_json = tmp_dir / "elevated_scan_result.json"
        if out_json.exists():
            try:
                out_json.unlink()
            except Exception:
                pass

        self.status.emit("请在 Windows 弹窗中确认管理员授权，正在进行只读深度扫描...")
        ok, msg = run_elevated_readonly_scan(
            main_script=self.main_script,
            root_path=self.root_path,
            min_size_mb=self.min_size_mb,
            top_n=self.top_n,
            output_json=out_json,
        )
        if not ok:
            self.failed.emit(msg)
            return

        try:
            data = json.loads(out_json.read_text(encoding="utf-8"))
            summary = ScanSummary.from_dict(data)
            self.finished_summary.emit(summary)
        except Exception as exc:
            self.failed.emit(f"读取管理员扫描结果失败：{exc}")
        finally:
            try:
                out_json.unlink(missing_ok=True)
            except Exception:
                pass


class LLMAnalyzeWorker(QThread):
    progress = Signal(str, int, int)
    batch_updated = Signal()
    finished_count = Signal(int)
    failed = Signal(str)

    def __init__(self, engine: LocalLLMEngine, items: List[ScanItem]):
        super().__init__()
        self.engine = engine
        self.items = items
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        try:
            analyzer = LocalLLMAnalyzer(self.engine, batch_size=2)
            count = analyzer.analyze_items(
                self.items,
                progress_cb=lambda msg, cur, tot: self.progress.emit(msg, cur, tot),
                cancel_check=lambda: self._cancelled,
                batch_done_cb=lambda: self.batch_updated.emit(),
            )
            self.finished_count.emit(count)
        except Exception as exc:
            self.failed.emit(str(exc))


class CleanWorker(QThread):
    finished_results = Signal(list)

    def __init__(self, cleaner: SafeCleaner, items: List[ScanItem]):
        super().__init__()
        self.cleaner = cleaner
        self.items = items

    def run(self) -> None:
        results: List[CleanItemResult] = self.cleaner.clean_items(self.items)
        self.finished_results.emit(results)


class FolderChildrenWorker(QThread):
    """TreeSize 风格异步加载目录子项，支持多层懒展开且不阻塞主界面."""
    finished_children = Signal(str, list, int, object)  # (folder_path, entries, total_bytes, target_node)

    def __init__(self, folder_path: str, target_node: object = None):
        super().__init__()
        self.folder_path = folder_path
        self.target_node = target_node
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        entries, total_bytes = list_folder_children(
            self.folder_path,
            max_entries=120,
            cancel_check=lambda: self._cancelled,
        )
        if not self._cancelled:
            self.finished_children.emit(
                self.folder_path, entries, total_bytes, self.target_node
            )


class FeedbackVerifyWorker(QThread):
    """异步执行用户纠错的双关合理性复核（规则 + 本地模型）."""
    finished_review = Signal(object, object, str, object, str)  # (item, result, cat, risk, note)

    def __init__(
        self,
        verifier: FeedbackVerifier,
        item: ScanItem,
        proposed_category: str,
        proposed_risk,
        user_note: str,
    ):
        super().__init__()
        self.verifier = verifier
        self.item = item
        self.proposed_category = proposed_category
        self.proposed_risk = proposed_risk
        self.user_note = user_note

    def run(self) -> None:
        result: FeedbackReviewResult = self.verifier.verify_and_record(
            item=self.item,
            proposed_category=self.proposed_category,
            proposed_risk=self.proposed_risk,
            user_note=self.user_note,
        )
        self.finished_review.emit(
            self.item,
            result,
            self.proposed_category,
            self.proposed_risk,
            self.user_note,
        )


class SingleItemAnalyzeWorker(QThread):
    """对右侧目录树中右键选中的单个具体文件/子目录执行按需 AI 细分分析."""
    status = Signal(str)
    finished_item = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        target_path: str,
        rules_engine: RulesEngine,
        llm_engine: LocalLLMEngine,
    ):
        super().__init__()
        self.target_path = target_path
        self.rules_engine = rules_engine
        self.llm_engine = llm_engine

    def run(self) -> None:
        try:
            self.status.emit(f"正在提取特征：{self.target_path} ...")
            item = inspect_single_path(self.target_path, rules_engine=self.rules_engine)
            if item.source == AnalysisSource.PENDING:
                ok, msg = self.llm_engine.check_ready()
                if not ok:
                    self.failed.emit(f"本地模型未就绪：{msg}")
                    return
                analyzer = LocalLLMAnalyzer(self.llm_engine, batch_size=1)
                analyzer.analyze_items(
                    [item],
                    progress_cb=lambda m, c, t: self.status.emit(m),
                )
            self.finished_item.emit(item)
        except Exception as exc:
            self.failed.emit(f"细分分析失败：{exc}")


class ModelDownloadWorker(QThread):
    """内置轻量模型一键下载线程：优先下载 StarSight 专属微调 1.5B，自动回退通用源."""
    progress = Signal(int, float, float)  # (pct, done_mb, total_mb)
    finished_path = Signal(str)
    failed = Signal(str)

    DEFAULT_FILENAME = "starsight-qwen1.5b-q4_k_m.gguf"
    URLS = [
        "https://github.com/StarIna39/StarSight/releases/download/v0.1.0/starsight-qwen1.5b-q4_k_m.gguf",
        "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf",
        "https://hf-mirror.com/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf",
        "https://modelscope.cn/models/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/master/qwen2.5-1.5b-instruct-q4_k_m.gguf",
    ]

    def __init__(self, models_dir: Path):
        super().__init__()
        self.models_dir = models_dir
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        import httpx

        self.models_dir.mkdir(parents=True, exist_ok=True)
        dest = self.models_dir / self.DEFAULT_FILENAME
        tmp = dest.with_suffix(".gguf.part")
        last_err = "All mirrors failed."

        with httpx.Client(timeout=httpx.Timeout(25.0, read=120.0), follow_redirects=True) as client:
            for url in self.URLS:
                if self._cancelled:
                    tmp.unlink(missing_ok=True)
                    self.failed.emit("Cancelled")
                    return
                try:
                    with client.stream("GET", url) as resp:
                        if resp.status_code != 200:
                            last_err = f"HTTP {resp.status_code}"
                            continue
                        total = int(resp.headers.get("content-length", 0))
                        done = 0
                        with tmp.open("wb") as f:
                            for chunk in resp.iter_bytes(chunk_size=1024 * 256):
                                if self._cancelled:
                                    tmp.unlink(missing_ok=True)
                                    self.failed.emit("Cancelled")
                                    return
                                if not chunk:
                                    continue
                                f.write(chunk)
                                done += len(chunk)
                                pct = int(done * 100 / total) if total > 0 else 0
                                self.progress.emit(pct, done / 1024 / 1024, total / 1024 / 1024)
                    tmp.replace(dest)
                    self.finished_path.emit(str(dest))
                    return
                except Exception as exc:
                    last_err = str(exc)
                    tmp.unlink(missing_ok=True)
                    continue

        self.failed.emit(last_err)
