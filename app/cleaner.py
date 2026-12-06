from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List

from send2trash import send2trash

from app.models import ScanItem
from app.rules import is_hard_protected


@dataclass
class CleanItemResult:
    path: str
    size_bytes: int
    success: bool
    message: str


class SafeCleaner:
    """
    安全清理执行器：
    1. 每次删除前再次校验底层硬编码系统红线（就算上游出错也强制拦截）；
    2. 默认使用 send2trash 移入 Windows 回收站，确保可撤回；
    3. 写入本地操作审计日志。
    """

    def __init__(self, log_file: Path):
        self.log_file = log_file

    def clean_items(self, items: List[ScanItem]) -> List[CleanItemResult]:
        results: List[CleanItemResult] = []
        for item in items:
            # 最终安全防线：硬编码红线二次校验
            protected, reason = is_hard_protected(item.path)
            if protected or item.locked_protected:
                results.append(
                    CleanItemResult(
                        path=item.path,
                        size_bytes=item.size_bytes,
                        success=False,
                        message=f"已拦截（系统保护红线）：{reason or '禁止删除项'}",
                    )
                )
                continue

            if not os.path.exists(item.path):
                results.append(
                    CleanItemResult(
                        path=item.path,
                        size_bytes=0,
                        success=False,
                        message="路径已不存在，跳过。",
                    )
                )
                continue

            try:
                send2trash(item.path)
                results.append(
                    CleanItemResult(
                        path=item.path,
                        size_bytes=item.size_bytes,
                        success=True,
                        message="已安全移入 Windows 回收站。",
                    )
                )
            except PermissionError:
                results.append(
                    CleanItemResult(
                        path=item.path,
                        size_bytes=0,
                        success=False,
                        message="权限不足或文件正在被系统/软件占用，无法移除。",
                    )
                )
            except Exception as exc:
                results.append(
                    CleanItemResult(
                        path=item.path,
                        size_bytes=0,
                        success=False,
                        message=f"移除失败：{exc}",
                    )
                )

        self._write_audit_log(results)
        return results

    def _write_audit_log(self, results: List[CleanItemResult]) -> None:
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "results": [
                {
                    "path": r.path,
                    "size_bytes": r.size_bytes,
                    "success": r.success,
                    "message": r.message,
                }
                for r in results
            ],
        }
        with self.log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
