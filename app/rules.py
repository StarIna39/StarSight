from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from app.i18n import get_language
from app.models import AnalysisSource, RiskLevel, ScanItem


# 硬编码系统红线（精确路径或其父级绝对不允许被直接删除）
HARD_PROTECTED_EXACT = {
    "c:\\",
    "c:\\windows",
    "c:\\windows\\system32",
    "c:\\windows\\system32\\config",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\windows\\systemapps",
    "c:\\windows\\systemresources",
    "c:\\windows\\ime",
    "c:\\windows\\speech_onecore",
    "c:\\windows\\boot",
    "c:\\windows\\fonts",
    "c:\\windows\\inf",
    "c:\\windows\\servicing",
    "c:\\windows\\assembly",
    "c:\\windows\\microsoft.net",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata",
    "c:\\users",
    "c:\\users\\all users",
    "c:\\documents and settings",
    "c:\\boot",
    "c:\\recovery",
    "c:\\system volume information",
    "c:\\perflogs",
}

# 红线前缀：位于这些目录下的任何内容都禁止直接删除
HARD_PROTECTED_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\winsxs\\",
    "c:\\windows\\systemapps\\",
    "c:\\windows\\systemresources\\",
    "c:\\windows\\ime\\",
    "c:\\windows\\speech_onecore\\",
    "c:\\windows\\boot\\",
    "c:\\windows\\servicing\\",
    "c:\\windows\\drivers\\",
    "c:\\boot\\",
    "c:\\recovery\\",
    "c:\\system volume information\\",
)

# 受保护的用户个人根目录（仅保护这一层目录本身，防止整目录误删）
USER_PERSONAL_ROOTS = {
    "desktop",
    "documents",
    "pictures",
    "videos",
    "music",
    "onedrive",
    "downloads",
}

# 关键系统文件（禁止直接删除）
HARD_PROTECTED_FILENAMES = {
    "pagefile.sys",
    "swapfile.sys",
    "bootmgr",
    "bootnxt",
    "ntuser.dat",
    "usrclass.dat",
}


def normalize_win_path(path: str) -> str:
    return os.path.normpath(path).lower()


def _pick(zh: str, en: str) -> str:
    return zh if get_language() == "zh" else en


def is_hard_protected(path: str) -> Tuple[bool, str]:
    """底层安全红线检查：返回 (是否禁止删除, 双语原因)."""
    norm = normalize_win_path(path)
    if len(norm) <= 3 and norm.endswith(":\\"):
        return True, _pick(
            "磁盘根目录绝对禁止删除。",
            "Drive root directory is strictly protected from deletion.",
        )

    if norm in HARD_PROTECTED_EXACT:
        return True, _pick(
            "Windows 系统核心目录，直接删除会导致系统无法启动或软件崩溃。",
            "Critical Windows OS directory. Deleting it can break the operating system.",
        )

    for prefix in HARD_PROTECTED_PREFIXES:
        if norm.startswith(prefix):
            return True, _pick(
                "位于 Windows 系统核心受保护区域内，禁止直接删除。",
                "Located inside a critical Windows protected system zone.",
            )

    parts = [p for p in norm.split("\\") if p]
    if len(parts) == 3 and parts[0] == "c:" and parts[1] == "users":
        return True, _pick(
            "Windows 用户主目录根文件夹，包含桌面、文档和配置，禁止整体删除。",
            "Windows user profile root folder containing Desktop, Documents, and settings.",
        )
    if (
        len(parts) == 4
        and parts[0] == "c:"
        and parts[1] == "users"
        and parts[3] in USER_PERSONAL_ROOTS
    ):
        return True, _pick(
            f"Windows 用户核心个人目录 ({parts[3]})，禁止整体删除。",
            f"Core personal user directory ({parts[3]}). Whole-folder deletion is blocked.",
        )

    basename = os.path.basename(norm)
    if basename in HARD_PROTECTED_FILENAMES:
        return True, _pick(
            f"系统关键文件 ({basename})，禁止直接删除。",
            f"Critical Windows system file ({basename}). Direct deletion is blocked.",
        )

    return False, ""


class RuleSpec:
    def __init__(
        self,
        pattern: str,
        category_zh: str,
        category_en: str,
        risk_level: RiskLevel,
        reason_zh: str,
        reason_en: str,
        action_zh: str,
        action_en: str,
        confidence: float = 0.95,
    ):
        self.regex = re.compile(pattern, re.IGNORECASE)
        self.category_zh = category_zh
        self.category_en = category_en
        self.risk_level = risk_level
        self.reason_zh = reason_zh
        self.reason_en = reason_en
        self.action_zh = action_zh
        self.action_en = action_en
        self.confidence = confidence

    @property
    def category(self) -> str:
        return _pick(self.category_zh, self.category_en)

    @property
    def reason(self) -> str:
        return _pick(self.reason_zh, self.reason_en)

    @property
    def suggested_action(self) -> str:
        return _pick(self.action_zh, self.action_en)


# 确定性规则库（中英双语，按优先级从上到下匹配）
BUILTIN_RULES: List[RuleSpec] = [
    RuleSpec(
        r"\\appdata\\local\\temp($|\\)|^c:\\windows\\temp($|\\)",
        "系统/应用临时文件",
        "System / App Temp Files",
        RiskLevel.SAFE,
        "Windows 或应用程序运行时产生的临时缓存文件，清理后软件需要时会自动重建。",
        "Temporary files created by Windows and apps at runtime; safely recreated as needed.",
        "可以直接勾选移入回收站清理。",
        "Safe to select and move to Recycle Bin.",
    ),
    RuleSpec(
        r"^c:\\windows\\softwaredistribution\\download($|\\)",
        "Windows 更新缓存",
        "Windows Update Cache",
        RiskLevel.SAFE,
        "Windows Update 已下载的更新安装包缓存，更新完成后保留这些文件没有必要。",
        "Downloaded Windows Update package cache; no longer needed once updates finish.",
        "建议安全清理以释放空间。",
        "Safe to clean to reclaim disk space.",
    ),
    RuleSpec(
        r"\\deliveryoptimization\\cache($|\\)",
        "Windows 传递优化缓存",
        "Delivery Optimization Cache",
        RiskLevel.SAFE,
        "系统更新 P2P 分发缓存，可安全清理。",
        "Windows Update peer-to-peer delivery cache; safe to remove.",
        "可直接清理。",
        "Safe to move to Recycle Bin.",
    ),
    RuleSpec(
        r"\\(google\\chrome|microsoft\\edge|bravesoftware|mozilla\\firefox)\\.*(cache|code cache|gpucache|shadercache)",
        "浏览器缓存",
        "Browser Cache",
        RiskLevel.SAFE,
        "浏览器网页图片、脚本和 GPU 渲染缓存，不会删除书签、密码和历史记录。",
        "Browser web assets and GPU shader cache. Bookmarks, passwords, and history are untouched.",
        "可安全清理，下次访问网页会重新缓存。",
        "Safe to clean; pages will re-cache automatically.",
    ),
    RuleSpec(
        r"\\crashdumps($|\\)|\\windows\\minidump($|\\)|\\wer\\reportarchive($|\\)",
        "崩溃日志与转储文件",
        "Crash Dumps & Logs",
        RiskLevel.SAFE,
        "程序或系统崩溃时生成的诊断日志，普通用户日常无需保留。",
        "Diagnostic memory dumps generated after app/system crashes; unneeded for daily use.",
        "可安全清理。",
        "Safe to move to Recycle Bin.",
    ),
    RuleSpec(
        r"^c:\\nvidia($|\\)|\\programdata\\nvidia corporation\\downloader($|\\)",
        "显卡驱动安装包残留",
        "GPU Driver Installer Leftovers",
        RiskLevel.SAFE,
        "NVIDIA 驱动更新后残留的解压安装文件，驱动装好后即可删除。",
        "Extracted NVIDIA driver installer leftovers; safe to delete once driver is installed.",
        "可安全清理，不影响现有显卡驱动运行。",
        "Safe to clean; does not affect the installed GPU driver.",
    ),
    RuleSpec(
        r"\\hiberfil\.sys$",
        "系统休眠文件",
        "Windows Hibernation File",
        RiskLevel.PROTECTED,
        "Windows 休眠功能占用文件（通常占内存的 40%~100%）。不能直接手动删除。",
        "Windows hibernation file (typically 40%–100% of RAM). Cannot be deleted directly.",
        "如不需要休眠功能，可用管理员命令行执行 powercfg -h off 安全关闭并释放空间。",
        "If you don't use Hibernate, run `powercfg -h off` in an admin terminal to reclaim space.",
    ),
    RuleSpec(
        r"\\wechat files($|\\)|\\xwechat_files($|\\)",
        "微信聊天记录与文件",
        "WeChat Chat Data & Files",
        RiskLevel.RECOMMENDED,
        "微信本地存储的聊天图片、视频和接收文件，通常占用极大，但包含个人聊天资料。",
        "Local WeChat chat media and received files. Often very large, contains personal data.",
        "不要直接删除！建议打开微信「设置 → 文件管理」将其迁移到 D 盘或清理缓存。",
        "Do not delete directly! Move storage location or clean cache inside WeChat Settings.",
    ),
    RuleSpec(
        r"\\tencent files($|\\)|\\ntqq($|\\)",
        "QQ 聊天记录与缓存",
        "QQ Chat Data & Cache",
        RiskLevel.RECOMMENDED,
        "QQ 本地保存的聊天图片、视频和接收文件。",
        "Local QQ chat media, history, and received files.",
        "不要直接删除整个目录！建议在 QQ 设置中修改文件保存路径或使用 QQ 内置清理。",
        "Do not delete the whole folder! Change storage path or clean cache inside QQ Settings.",
    ),
    RuleSpec(
        r"\\node_modules($|\\)",
        "前端开发依赖 (node_modules)",
        "Node.js Dependencies (node_modules)",
        RiskLevel.RECOMMENDED,
        "Node.js 项目依赖包，文件极多但随时可通过 npm/pnpm install 重新安装。",
        "Node.js project dependencies; can be restored anytime via `npm install` / `pnpm install`.",
        "如果对应的项目长期不维护，可安全删除释放空间。",
        "Safe to remove for inactive projects to reclaim space.",
    ),
    RuleSpec(
        r"\\(pip\\cache|uv\\cache|npm-cache|pnpm-store|yarn\\cache|\.gradle\\caches|\.m2\\repository|conda\\pkgs)($|\\)",
        "开发工具包缓存",
        "Package Manager Cache",
        RiskLevel.SAFE,
        "编程语言包管理器下载的离线安装缓存，清理后不影响已安装的环境，下次装包会重新下载。",
        "Offline package archive cache for dev tools; does not affect already-installed environments.",
        "可安全清理。",
        "Safe to clean; packages will re-download if needed.",
    ),
    RuleSpec(
        r"\\\.cache\\huggingface($|\\)|\\\.ollama\\models($|\\)",
        "AI 模型权重缓存",
        "Local AI Model Weights",
        RiskLevel.CAUTION,
        "本地下载的 AI 大模型权重文件，体积通常很大（数 GB 到数十 GB）。",
        "Downloaded local AI model weights (typically several GBs to tens of GBs).",
        "请确认里面是否包含你正在使用的模型，再决定删除或迁移至其他盘。",
        "Verify whether active models are stored here before deleting or moving to another drive.",
    ),
    RuleSpec(
        r"\\steamapps\\common($|\\)|\\epic games($|\\)",
        "游戏安装目录",
        "Installed PC Games",
        RiskLevel.CAUTION,
        "已安装的 PC 游戏主体文件，体积巨大。",
        "Installed PC game binaries and assets.",
        "如需释放空间，建议在 Steam/Epic 客户端中卸载或将游戏库移动到其他磁盘。",
        "Uninstall or move the game library via Steam / Epic client instead of manual deletion.",
    ),
    RuleSpec(
        r"\\downloads\\.*\.(exe|msi|iso|zip|rar|7z)$",
        "下载目录安装包/压缩包",
        "Downloaded Installer / Archive",
        RiskLevel.RECOMMENDED,
        "位于「下载」文件夹中的大体积安装包或镜像文件，安装完成后通常无需继续留在 C 盘。",
        "Large installer or archive in Downloads; typically unnecessary once software is installed.",
        "确认软件已安装且不再需要安装包后，可勾选清理。",
        "Safe to remove if already installed and no longer needed.",
    ),
    RuleSpec(
        r"\\windows\\installer($|\\)",
        "Windows 安装程序数据库",
        "Windows Installer Database",
        RiskLevel.PROTECTED,
        "存放已安装软件的 MSI 修复与卸载信息，直接清空可能导致软件无法正常卸载或更新。",
        "Stores MSI repair/uninstall metadata for installed apps; deleting breaks uninstallers.",
        "系统保护目录，不建议直接删除。",
        "Protected OS directory; do not delete directly.",
    ),
]


class UserMemoryStore:
    """本地用户偏好记忆库：记住用户标为“永久保留”或自定义的目录，无需微调模型."""

    def __init__(self, memory_file: Path):
        self.memory_file = memory_file
        self._records: Dict[str, dict] = {}
        self.load()

    def load(self) -> None:
        if self.memory_file.exists():
            try:
                self._records = json.loads(self.memory_file.read_text(encoding="utf-8"))
            except Exception:
                self._records = {}

    def save(self) -> None:
        self.memory_file.parent.mkdir(parents=True, exist_ok=True)
        self.memory_file.write_text(
            json.dumps(self._records, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def get(self, path: str) -> Optional[dict]:
        return self._records.get(normalize_win_path(path))

    def remember_keep(self, path: str, note: str = "") -> None:
        self._records[normalize_win_path(path)] = {
            "category_zh": "用户重要数据",
            "category_en": "User Protected Data",
            "risk_level": RiskLevel.PROTECTED.value,
            "reason_zh": note or "用户标记为永久保留",
            "reason_en": note or "Marked as Keep Permanently by user",
            "action_zh": "已加入本地保留记忆库，后续扫描将自动跳过删除。",
            "action_en": "Saved to local Keep Permanently list; skipped in future cleanups.",
        }
        self.save()

    def forget(self, path: str) -> None:
        key = normalize_win_path(path)
        if key in self._records:
            del self._records[key]
            self.save()


class RulesEngine:
    """规则引擎：先检查系统红线，再查本地用户记忆，最后查内置规则."""

    def __init__(self, memory_store: Optional[UserMemoryStore] = None):
        self.memory_store = memory_store

    def evaluate(self, item: ScanItem) -> bool:
        """如果规则命中并完成了分类，返回 True；否则返回 False 交给本地 LLM 分析."""
        # 1. 硬编码系统红线（最高优先级，绝对不可覆盖）
        protected, reason = is_hard_protected(item.path)
        if protected:
            item.category = _pick("Windows 系统核心", "Windows System Core")
            item.risk_level = RiskLevel.PROTECTED
            item.reason = reason
            item.suggested_action = _pick(
                "系统保护项，程序已锁定禁止删除。",
                "System-protected red-line item; locked from deletion.",
            )
            item.confidence = 1.0
            item.source = AnalysisSource.RULE
            item.locked_protected = True
            return True

        # 2. 用户本地记忆库
        if self.memory_store:
            mem = self.memory_store.get(item.path)
            if mem:
                item.category = _pick(
                    mem.get("category_zh", mem.get("category", "用户标记目录")),
                    mem.get("category_en", mem.get("category", "User Protected Data")),
                )
                item.risk_level = RiskLevel(mem.get("risk_level", RiskLevel.CAUTION.value))
                item.reason = _pick(
                    mem.get("reason_zh", mem.get("reason", "根据你的历史偏好记录。")),
                    mem.get("reason_en", mem.get("reason", "Saved from your user preference.")),
                )
                item.suggested_action = _pick(
                    mem.get("action_zh", mem.get("suggested_action", "保留")),
                    mem.get("action_en", mem.get("suggested_action", "Keep")),
                )
                item.confidence = 1.0
                item.source = AnalysisSource.MEMORY
                item.locked_protected = item.risk_level == RiskLevel.PROTECTED
                return True

        # 3. 内置确定性规则
        norm = normalize_win_path(item.path)
        for rule in BUILTIN_RULES:
            if rule.regex.search(norm):
                item.category = rule.category
                item.risk_level = rule.risk_level
                item.reason = rule.reason
                item.suggested_action = rule.suggested_action
                item.confidence = rule.confidence
                item.source = AnalysisSource.RULE
                item.locked_protected = rule.risk_level == RiskLevel.PROTECTED
                return True

        return False
