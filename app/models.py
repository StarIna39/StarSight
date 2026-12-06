from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Dict, List, Optional


class RiskLevel(str, Enum):
    SAFE = "safe"              # 安全可删（缓存、临时文件、日志等）
    RECOMMENDED = "recommended"  # 建议清理或迁移（旧安装包、聊天缓存、大依赖等）
    CAUTION = "caution"        # 需谨慎确认（个人文件、项目数据、不确定用途）
    PROTECTED = "protected"    # 禁止删除（系统核心目录、引导文件等硬编码红线）

    @property
    def label(self) -> str:
        return {
            RiskLevel.SAFE: "安全可删",
            RiskLevel.RECOMMENDED: "建议清理/迁移",
            RiskLevel.CAUTION: "谨慎确认",
            RiskLevel.PROTECTED: "系统保护(禁删)",
        }[self]


class AnalysisSource(str, Enum):
    RULE = "规则引擎"
    MEMORY = "用户记忆"
    LLM = "本地大模型"
    PENDING = "待分析"


@dataclass
class ScanItem:
    """扫描出的单个待评估目录或大文件."""
    path: str
    name: str
    is_dir: bool
    size_bytes: int
    file_count: int = 1
    last_modified: float = 0.0
    top_extensions: Dict[str, int] = field(default_factory=dict)
    sample_names: List[str] = field(default_factory=list)
    exe_count: int = 0
    dll_count: int = 0
    has_uninstaller: bool = False
    exe_samples: List[str] = field(default_factory=list)

    # 分析结果字段
    category: str = "未分类"
    risk_level: RiskLevel = RiskLevel.CAUTION
    reason: str = ""
    suggested_action: str = ""
    confidence: float = 0.0
    source: AnalysisSource = AnalysisSource.PENDING
    locked_protected: bool = False  # 底层硬编码红线，UI 禁止勾选，清理层强制拦截

    def to_dict(self) -> dict:
        d = asdict(self)
        d["risk_level"] = self.risk_level.value
        d["source"] = self.source.value
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "ScanItem":
        data = dict(data)
        data["risk_level"] = RiskLevel(data.get("risk_level", RiskLevel.CAUTION.value))
        data["source"] = AnalysisSource(data.get("source", AnalysisSource.PENDING.value))
        return cls(**data)


@dataclass
class ScanSummary:
    """一次扫描的汇总结果."""
    root_path: str
    total_scanned_bytes: int = 0
    total_files_scanned: int = 0
    elapsed_seconds: float = 0.0
    is_admin_scan: bool = False
    items: List[ScanItem] = field(default_factory=list)
    access_denied_paths: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "root_path": self.root_path,
            "total_scanned_bytes": self.total_scanned_bytes,
            "total_files_scanned": self.total_files_scanned,
            "elapsed_seconds": self.elapsed_seconds,
            "is_admin_scan": self.is_admin_scan,
            "items": [item.to_dict() for item in self.items],
            "access_denied_paths": self.access_denied_paths,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ScanSummary":
        return cls(
            root_path=data["root_path"],
            total_scanned_bytes=data.get("total_scanned_bytes", 0),
            total_files_scanned=data.get("total_files_scanned", 0),
            elapsed_seconds=data.get("elapsed_seconds", 0.0),
            is_admin_scan=data.get("is_admin_scan", False),
            items=[ScanItem.from_dict(x) for x in data.get("items", [])],
            access_denied_paths=data.get("access_denied_paths", []),
        )


def format_size(size_bytes: int) -> str:
    """将字节数格式化为人类可读大小."""
    if size_bytes < 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(size_bytes)
    for unit in units:
        if size < 1024.0 or unit == units[-1]:
            return f"{size:.2f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{size:.2f} TB"
