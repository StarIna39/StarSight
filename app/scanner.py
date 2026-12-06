from __future__ import annotations

import os
import stat
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from app.i18n import get_language
from app.models import ScanItem, ScanSummary
from app.privileges import is_admin
from app.rules import RulesEngine, normalize_win_path

ProgressCallback = Callable[[str, int, int], None]

_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _is_symlink_or_reparse(entry: os.DirEntry) -> bool:
    """识别符号链接与 Windows Junction（重解析点），避免重复统计 All Users / Documents and Settings."""
    try:
        if entry.is_symlink():
            return True
        if os.name == "nt":
            st = entry.stat(follow_symlinks=False)
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                return True
        return False
    except OSError:
        return True  # 读不到属性时保守跳过


@dataclass
class FolderChildEntry:
    """TreeSize 风格子项元数据（用于按需展开查看文件夹内部结构）."""
    name: str
    path: str
    is_dir: bool
    size_bytes: int
    file_count: int = 1
    percent: float = 0.0
    access_denied: bool = False


# 某些顶层大容器目录，需要向下钻取到更有语义的子目录层（否则只看到 C:\Users 或 AppData 没法精准清理）
DRILL_DOWN_CONTAINERS = {
    "users",
    "appdata",
    "local",
    "roaming",
    "locallow",
    "programdata",
    "program files",
    "program files (x86)",
    "windows",
    "downloads",
    "documents",
}


def _scan_subtree(
    dir_path: str,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Tuple[int, int, float, Counter, List[str], List[str], int, int, bool, List[str]]:
    """快速递归统计单个子树的大小、文件数、最近修改时间、后缀分布、示例文件名、无权限路径及可执行程序特征."""
    total_size = 0
    file_count = 0
    latest_mtime = 0.0
    ext_counter: Counter = Counter()
    samples: List[str] = []
    denied: List[str] = []
    exe_count = 0
    dll_count = 0
    has_uninstaller = False
    exe_samples: List[str] = []

    stack = [dir_path]
    while stack:
        if cancel_check and cancel_check():
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if _is_symlink_or_reparse(entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            size = st.st_size
                            total_size += size
                            file_count += 1
                            if st.st_mtime > latest_mtime:
                                latest_mtime = st.st_mtime
                            name_lower = entry.name.lower()
                            ext = os.path.splitext(name_lower)[1] or "(无后缀)"
                            ext_counter[ext] += size
                            if ext == ".exe":
                                exe_count += 1
                                if len(exe_samples) < 5:
                                    exe_samples.append(entry.name)
                                if "unins" in name_lower or "uninstall" in name_lower:
                                    has_uninstaller = True
                            elif ext == ".dll":
                                dll_count += 1
                            if len(samples) < 8:
                                samples.append(entry.name)
                    except PermissionError:
                        denied.append(entry.path)
                    except OSError:
                        continue
        except PermissionError:
            denied.append(current)
        except OSError:
            continue

    return (
        total_size,
        file_count,
        latest_mtime,
        ext_counter,
        samples,
        denied,
        exe_count,
        dll_count,
        has_uninstaller,
        exe_samples,
    )


def _collect_candidate_targets(
    root_path: str,
    max_depth: int = 3,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Tuple[List[Tuple[str, bool]], List[str]]:
    """
    智能收集候选评估节点：
    - 对通用容器目录（如 Users / AppData / Local / ProgramData / Windows）适度向下展开，
      以便精确识别具体的软件目录（如 WeChat Files、Temp、Chrome Cache 等）；
    - 对具体应用/用户子目录整体作为一个分析单元。
    """
    targets: List[Tuple[str, bool]] = []
    denied: List[str] = []

    def walk(path: str, depth: int) -> None:
        if cancel_check and cancel_check():
            return
        try:
            with os.scandir(path) as it:
                entries = list(it)
        except PermissionError:
            denied.append(path)
            return
        except OSError:
            return

        for entry in entries:
            if cancel_check and cancel_check():
                return
            try:
                if _is_symlink_or_reparse(entry):
                    continue
                if entry.is_file(follow_symlinks=False):
                    targets.append((entry.path, False))
                elif entry.is_dir(follow_symlinks=False):
                    name_lower = entry.name.lower()
                    # 判断是否是容器目录或 Users/<username> 目录
                    norm_parts = [p for p in normalize_win_path(entry.path).split("\\") if p]
                    is_user_home = len(norm_parts) == 3 and norm_parts[1] == "users"
                    should_drill = depth < max_depth and (
                        name_lower in DRILL_DOWN_CONTAINERS or is_user_home
                    )
                    if should_drill:
                        walk(entry.path, depth + 1)
                    else:
                        targets.append((entry.path, True))
            except PermissionError:
                denied.append(entry.path)
            except OSError:
                continue

    walk(root_path, 0)
    return targets, denied


def scan_disk(
    root_path: str,
    min_size_mb: int = 50,
    top_n: int = 80,
    rules_engine: Optional[RulesEngine] = None,
    progress_cb: Optional[ProgressCallback] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> ScanSummary:
    """多线程高速扫描指定磁盘/目录，并返回按体积降序排列的 Top N 评估项."""
    start = time.perf_counter()
    root_path = os.path.abspath(root_path)
    min_bytes = max(1, min_size_mb) * 1024 * 1024

    if progress_cb:
        msg = (
            f"正在构建目录索引: {root_path}"
            if get_language() == "zh"
            else f"Indexing directories: {root_path}"
        )
        progress_cb(msg, 0, 0)

    candidates, denied_paths = _collect_candidate_targets(
        root_path, max_depth=3, cancel_check=cancel_check
    )
    total_candidates = len(candidates)

    items: List[ScanItem] = []
    total_bytes = 0
    total_files = 0
    denied_set = set(denied_paths)

    def process_candidate(target_path: str, is_dir: bool) -> Tuple[Optional[ScanItem], int, int, List[str]]:
        if cancel_check and cancel_check():
            return None, 0, 0, []
        if not is_dir:
            try:
                st = os.stat(target_path, follow_symlinks=False)
                size = st.st_size
                bname = os.path.basename(target_path)
                ext = os.path.splitext(bname)[1].lower() or "(无后缀)"
                item = ScanItem(
                    path=target_path,
                    name=bname,
                    is_dir=False,
                    size_bytes=size,
                    file_count=1,
                    last_modified=st.st_mtime,
                    top_extensions={ext: size},
                    sample_names=[bname],
                    exe_count=1 if ext == ".exe" else 0,
                    dll_count=1 if ext == ".dll" else 0,
                    has_uninstaller=("unins" in bname.lower() and ext == ".exe"),
                    exe_samples=[bname] if ext == ".exe" else [],
                )
                return item, size, 1, []
            except PermissionError:
                return None, 0, 0, [target_path]
            except OSError:
                return None, 0, 0, []
        else:
            (
                size,
                fcount,
                mtime,
                ext_counter,
                samples,
                sub_denied,
                exe_cnt,
                dll_cnt,
                has_unins,
                exe_samps,
            ) = _scan_subtree(target_path, cancel_check=cancel_check)
            top_exts = dict(ext_counter.most_common(5))
            item = ScanItem(
                path=target_path,
                name=os.path.basename(target_path) or target_path,
                is_dir=True,
                size_bytes=size,
                file_count=fcount,
                last_modified=mtime,
                top_extensions=top_exts,
                sample_names=samples,
                exe_count=exe_cnt,
                dll_count=dll_cnt,
                has_uninstaller=has_unins,
                exe_samples=exe_samps,
            )
            return item, size, fcount, sub_denied

    workers = min(8, (os.cpu_count() or 4) + 2)
    completed = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(process_candidate, p, is_d): p for p, is_d in candidates
        }
        for future in as_completed(futures):
            if cancel_check and cancel_check():
                break
            completed += 1
            target_p = futures[future]
            if progress_cb and (completed % 5 == 0 or completed == total_candidates):
                msg = (
                    f"正在扫描 ({completed}/{total_candidates}): {target_p}"
                    if get_language() == "zh"
                    else f"Scanning ({completed}/{total_candidates}): {target_p}"
                )
                progress_cb(msg, completed, total_candidates)
            try:
                item, sz, fc, sub_denied = future.result()
                total_bytes += sz
                total_files += fc
                for dp in sub_denied:
                    if len(denied_set) < 500:
                        denied_set.add(dp)
                if item and item.size_bytes >= min_bytes:
                    items.append(item)
            except Exception:
                continue

    # 按体积降序截取 Top N
    items.sort(key=lambda x: x.size_bytes, reverse=True)
    items = items[:top_n]

    # 先跑一遍确定性规则引擎 + 系统红线 + 用户记忆库
    if rules_engine:
        for item in items:
            rules_engine.evaluate(item)

    elapsed = time.perf_counter() - start
    return ScanSummary(
        root_path=root_path,
        total_scanned_bytes=total_bytes,
        total_files_scanned=total_files,
        elapsed_seconds=elapsed,
        is_admin_scan=is_admin(),
        items=items,
        access_denied_paths=sorted(denied_set),
    )


def list_folder_children(
    folder_path: str,
    max_entries: int = 120,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Tuple[List[FolderChildEntry], int]:
    """
    TreeSize 风格按需统计单个文件夹的直接子目录与文件大小，按体积降序排列并计算占比。
    返回 (子项列表, 当前目录总字节数)。
    """
    entries_raw: List[Tuple[str, str, bool]] = []
    try:
        with os.scandir(folder_path) as it:
            for entry in it:
                try:
                    if entry.is_symlink():
                        continue
                    entries_raw.append(
                        (entry.name, entry.path, entry.is_dir(follow_symlinks=False))
                    )
                except OSError:
                    continue
    except PermissionError:
        return [
            FolderChildEntry(
                name="(权限不足，无法读取此目录)",
                path=folder_path,
                is_dir=False,
                size_bytes=0,
                file_count=0,
                percent=0.0,
                access_denied=True,
            )
        ], 0
    except OSError:
        return [], 0

    def measure(name: str, path: str, is_dir: bool) -> FolderChildEntry:
        if cancel_check and cancel_check():
            return FolderChildEntry(name=name, path=path, is_dir=is_dir, size_bytes=0, file_count=0)
        if not is_dir:
            try:
                st = os.stat(path, follow_symlinks=False)
                return FolderChildEntry(
                    name=name,
                    path=path,
                    is_dir=False,
                    size_bytes=st.st_size,
                    file_count=1,
                )
            except PermissionError:
                return FolderChildEntry(
                    name=name, path=path, is_dir=False, size_bytes=0, file_count=0, access_denied=True
                )
            except OSError:
                return FolderChildEntry(name=name, path=path, is_dir=False, size_bytes=0, file_count=0)
        else:
            sz, fc, _, _, _, denied, *_ = _scan_subtree(path, cancel_check=cancel_check)
            return FolderChildEntry(
                name=name,
                path=path,
                is_dir=True,
                size_bytes=sz,
                file_count=fc,
                access_denied=(len(denied) > 0 and sz == 0 and fc == 0),
            )

    results: List[FolderChildEntry] = []
    workers = min(6, max(1, len(entries_raw)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(measure, n, p, d) for n, p, d in entries_raw]
        for fut in as_completed(futures):
            if cancel_check and cancel_check():
                break
            try:
                results.append(fut.result())
            except Exception:
                continue

    total_bytes = sum(r.size_bytes for r in results)
    for r in results:
        r.percent = (r.size_bytes * 100.0 / total_bytes) if total_bytes > 0 else 0.0

    results.sort(key=lambda r: (r.size_bytes, r.is_dir), reverse=True)
    return results[:max_entries], total_bytes


def inspect_single_path(
    target_path: str,
    rules_engine: Optional[RulesEngine] = None,
) -> ScanItem:
    """对任意单个文件或子文件夹提取完整特征并执行规则引擎预检（用于右侧目录树按需细分分析）."""
    target_path = os.path.abspath(target_path)
    is_dir = os.path.isdir(target_path)
    bname = os.path.basename(target_path) or target_path

    if not is_dir:
        st = os.stat(target_path, follow_symlinks=False)
        ext = os.path.splitext(bname)[1].lower() or "(无后缀)"
        item = ScanItem(
            path=target_path,
            name=bname,
            is_dir=False,
            size_bytes=st.st_size,
            file_count=1,
            last_modified=st.st_mtime,
            top_extensions={ext: st.st_size},
            sample_names=[bname],
            exe_count=1 if ext == ".exe" else 0,
            dll_count=1 if ext == ".dll" else 0,
            has_uninstaller=("unins" in bname.lower() and ext == ".exe"),
            exe_samples=[bname] if ext == ".exe" else [],
        )
    else:
        (
            size,
            fcount,
            mtime,
            ext_counter,
            samples,
            _denied,
            exe_cnt,
            dll_cnt,
            has_unins,
            exe_samps,
        ) = _scan_subtree(target_path)
        item = ScanItem(
            path=target_path,
            name=bname,
            is_dir=True,
            size_bytes=size,
            file_count=fcount,
            last_modified=mtime,
            top_extensions=dict(ext_counter.most_common(5)),
            sample_names=samples,
            exe_count=exe_cnt,
            dll_count=dll_cnt,
            has_uninstaller=has_unins,
            exe_samples=exe_samps,
        )

    if rules_engine:
        rules_engine.evaluate(item)
    return item
