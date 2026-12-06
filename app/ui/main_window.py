from __future__ import annotations

import os
import string
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStyledItemDelegate,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.cleaner import CleanItemResult, SafeCleaner
from app.feedback import FeedbackReviewResult, FeedbackVerifier
from app.i18n import init_language, risk_label, t
from app.llm_analyzer import LLMAnalysisCache
from app.llm_engine import LocalLLMEngine
from app.models import AnalysisSource, RiskLevel, ScanItem, ScanSummary, format_size
from app.privileges import is_admin
from app.rules import RulesEngine, UserMemoryStore
from app.scanner import FolderChildEntry
from app.ui.dialogs import (
    AdminConsentDialog,
    AuditLogDialog,
    CorrectionDialog,
    DeleteConfirmDialog,
    LLMEngineDialog,
)
from app.ui.theme import MINIMAL_WARM_STYLESHEET, RISK_COLORS, apply_soft_shadow
from app.ui.workers import (
    CleanWorker,
    ElevatedScanWorker,
    FeedbackVerifyWorker,
    FolderChildrenWorker,
    LLMAnalyzeWorker,
    ScanWorker,
    SingleItemAnalyzeWorker,
)


ROLE_ENTRY_PATH = Qt.UserRole + 1
ROLE_ENTRY_IS_DIR = Qt.UserRole + 2
ROLE_ENTRY_LOADED = Qt.UserRole + 3
ROLE_ENTRY_SIZE = Qt.UserRole + 4
ROLE_ENTRY_PERCENT = Qt.UserRole + 5


class NumericSizeItem(QTableWidgetItem):
    """支持按真实字节数排序的表格单元格."""

    def __init__(self, text: str, size_bytes: int):
        super().__init__(text)
        self._size_bytes = size_bytes

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, NumericSizeItem):
            return self._size_bytes < other._size_bytes
        return super().__lt__(other)


class TreeSizeBarDelegate(QStyledItemDelegate):
    """瑞士信息图表风格：精密平直水平比例尺 + 等宽百分比数字."""

    def paint(self, painter: QPainter, option, index) -> None:
        super().paint(painter, option, index)
        pct = index.data(ROLE_ENTRY_PERCENT)
        if pct is None:
            return
        pct = max(0.0, min(100.0, float(pct)))

        painter.save()
        rect = option.rect.adjusted(6, 0, -6, 0)

        # 上半部：等宽右对齐百分比数字
        text_rect = QRectF(rect.left(), rect.top() + 2, rect.width(), rect.height() * 0.55)
        mono = QFont("Consolas", 8)
        painter.setFont(mono)
        painter.setPen(QPen(QColor("#3F3F3C")))
        painter.drawText(text_rect, Qt.AlignRight | Qt.AlignVCenter, f"{pct:5.1f}%")

        # 下半部：3px 极简瑞士精密比例尺
        bar_y = rect.top() + rect.height() * 0.72
        bar_h = 3.0
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor("#EAEAE6"))
        painter.drawRect(QRectF(rect.left(), bar_y, rect.width(), bar_h))

        if pct > 0.2:
            fill_w = max(2.0, rect.width() * (pct / 100.0))
            bar_color = QColor("#C8700A") if pct >= 25.0 else QColor("#0B0B0C")
            painter.setBrush(bar_color)
            painter.drawRect(QRectF(rect.left(), bar_y, fill_w, bar_h))

        painter.restore()


def _list_windows_drives() -> List[str]:
    if os.name == "nt":
        import ctypes
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        drives = [
            f"{letter}:\\"
            for i, letter in enumerate(string.ascii_uppercase)
            if bitmask & (1 << i)
        ]
        return drives or ["C:\\"]
    return ["/"]


class MainWindow(QMainWindow):
    def __init__(self, base_dir: Path, main_script: Path):
        super().__init__()
        self.base_dir = base_dir
        self.main_script = main_script
        init_language(base_dir / "data" / "app_settings.json")

        self.memory_store = UserMemoryStore(base_dir / "data" / "user_memory.json")
        self.rules_engine = RulesEngine(memory_store=self.memory_store)
        self.cleaner = SafeCleaner(base_dir / "data" / "clean_audit.jsonl")
        self.llm_engine = LocalLLMEngine(base_dir)
        self.feedback_verifier = FeedbackVerifier(
            self.llm_engine, base_dir / "data" / "train_feedback.jsonl"
        )
        self._feedback_worker: Optional[FeedbackVerifyWorker] = None
        self._single_analyze_worker: Optional[SingleItemAnalyzeWorker] = None
        self._active_detail_item: Optional[ScanItem] = None

        self.current_summary: Optional[ScanSummary] = None
        self.visible_items: List[ScanItem] = []
        self.checked_paths: set[str] = set()
        self.active_filter: Optional[RiskLevel] = None

        self._scan_worker: Optional[ScanWorker] = None
        self._elevated_worker: Optional[ElevatedScanWorker] = None
        self._llm_worker: Optional[LLMAnalyzeWorker] = None
        self._clean_worker: Optional[CleanWorker] = None
        self._tree_workers: List[FolderChildrenWorker] = []
        self._current_tree_root_path: str = ""

        self.setWindowTitle(t("window_title"))
        self.resize(1260, 800)
        self.setStyleSheet(MINIMAL_WARM_STYLESHEET)

        self._build_ui()
        self._apply_language()

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # 1. 瑞士国际主义报头（1px 底部网格线）
        masthead = QFrame()
        masthead.setObjectName("mastheadBar")
        header_row = QHBoxLayout(masthead)
        header_row.setContentsMargins(24, 14, 24, 14)
        header_row.setSpacing(12)

        brand_title = QLabel("STARSIGHT")
        brand_title.setStyleSheet(
            "font-size: 18px; font-weight: 800; letter-spacing: 3px; color: #0B0B0C;"
        )
        header_row.addWidget(brand_title)

        self.brand_kicker = QLabel(t("brand_kicker"))
        self.brand_kicker.setStyleSheet(
            "font-family: 'Consolas', monospace; font-size: 11px; letter-spacing: 1px; color: #8C8C88;"
        )
        header_row.addWidget(self.brand_kicker)

        header_row.addStretch()

        self.engine_badge = QLabel("")
        header_row.addWidget(self.engine_badge)

        priv_text = "PRIV · ADMIN" if is_admin() else "PRIV · STANDARD"
        priv_style = (
            "font-family: 'Consolas', monospace; font-size: 11px; font-weight: 600; "
            "color: #C8700A; background-color: #FFFBF2; border: 1px solid #E8C988; padding: 3px 9px;"
            if is_admin()
            else "font-family: 'Consolas', monospace; font-size: 11px; "
            "color: #787873; background-color: #F9F9F8; border: 1px solid #E5E5E3; padding: 3px 9px;"
        )
        self.priv_badge = QLabel(priv_text)
        self.priv_badge.setStyleSheet(priv_style)
        header_row.addWidget(self.priv_badge)

        root_layout.addWidget(masthead)

        # 2. 精密指令栏（1px 底部网格线）
        cmd_strip = QFrame()
        cmd_strip.setObjectName("commandStrip")
        top_bar = QHBoxLayout(cmd_strip)
        top_bar.setContentsMargins(24, 10, 24, 10)
        top_bar.setSpacing(10)

        self.target_lbl = QLabel(t("target_label"))
        self.target_lbl.setStyleSheet(
            "font-family: 'Consolas', monospace; font-size: 10px; font-weight: 700; "
            "letter-spacing: 1.5px; color: #787873;"
        )
        top_bar.addWidget(self.target_lbl)

        self.drive_combo = QComboBox()
        self.drive_combo.setMinimumWidth(155)
        for d in _list_windows_drives():
            self.drive_combo.addItem(d)
        top_bar.addWidget(self.drive_combo)

        self.browse_btn = QPushButton(t("choose_folder"))
        self.browse_btn.clicked.connect(self._choose_custom_folder)
        top_bar.addWidget(self.browse_btn)

        self.size_lbl = QLabel(t("min_threshold"))
        self.size_lbl.setStyleSheet(
            "font-family: 'Consolas', monospace; font-size: 10px; font-weight: 700; "
            "letter-spacing: 1.2px; color: #787873; margin-left: 10px;"
        )
        top_bar.addWidget(self.size_lbl)

        self.min_mb_spin = QSpinBox()
        self.min_mb_spin.setRange(1, 10240)
        self.min_mb_spin.setValue(50)
        self.min_mb_spin.setFixedWidth(96)
        top_bar.addWidget(self.min_mb_spin)

        top_bar.addStretch()

        self.audit_btn = QPushButton(t("audit_btn"))
        self.audit_btn.clicked.connect(self._open_audit_log)
        top_bar.addWidget(self.audit_btn)

        self.config_btn = QPushButton(t("settings_btn"))
        self.config_btn.clicked.connect(self._open_llm_config)
        top_bar.addWidget(self.config_btn)

        self.cancel_btn = QPushButton(t("cancel_btn"))
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel_active_task)
        top_bar.addWidget(self.cancel_btn)

        self.scan_btn = QPushButton(t("run_scan"))
        self.scan_btn.setObjectName("primaryBtn")
        self.scan_btn.clicked.connect(self._start_scan)
        top_bar.addWidget(self.scan_btn)

        root_layout.addWidget(cmd_strip)

        # 3. 临床暖琥珀高亮横幅（管理员授权提示，默认隐藏）
        self.admin_banner = QFrame()
        self.admin_banner.setObjectName("warmBanner")
        banner_layout = QHBoxLayout(self.admin_banner)
        banner_layout.setContentsMargins(24, 9, 24, 9)
        banner_layout.setSpacing(12)

        self.banner_tag = QLabel(t("elevation_tag"))
        self.banner_tag.setStyleSheet(
            "font-family: 'Consolas', monospace; font-size: 10px; font-weight: 700; "
            "letter-spacing: 1px; color: #FFFFFF; background-color: #C8700A; padding: 2px 7px;"
        )
        banner_layout.addWidget(self.banner_tag)

        self.admin_banner_label = QLabel("")
        self.admin_banner_label.setStyleSheet("color: #3D2605; font-size: 12px; font-weight: 500;")
        banner_layout.addWidget(self.admin_banner_label, stretch=1)

        self.elevate_btn = QPushButton("授权管理员只读深度扫描")
        self.elevate_btn.setObjectName("warmGlowBtn")
        self.elevate_btn.clicked.connect(self._request_elevated_scan)
        banner_layout.addWidget(self.elevate_btn)
        self.admin_banner.setVisible(False)
        root_layout.addWidget(self.admin_banner)

        # 4. 瑞士底线筛选标签栏（Underline Tabs）
        tab_strip = QFrame()
        tab_strip.setObjectName("tabStrip")
        filter_bar = QHBoxLayout(tab_strip)
        filter_bar.setContentsMargins(16, 0, 24, 0)
        filter_bar.setSpacing(4)

        self.filter_buttons: Dict[Optional[RiskLevel], QPushButton] = {}
        filter_specs = [
            (None, "全部"),
            (RiskLevel.SAFE, "安全可删"),
            (RiskLevel.RECOMMENDED, "建议清理 / 迁移"),
            (RiskLevel.CAUTION, "谨慎确认"),
            (RiskLevel.PROTECTED, "系统保护"),
        ]
        for level, text in filter_specs:
            btn = QPushButton(text)
            btn.setProperty("filterPill", True)
            btn.setCheckable(True)
            btn.clicked.connect(lambda checked, lv=level: self._set_filter(lv))
            filter_bar.addWidget(btn)
            self.filter_buttons[level] = btn
        self.filter_buttons[None].setChecked(True)
        filter_bar.addStretch()

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText(t("search_placeholder"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setFixedWidth(220)
        self.search_edit.textChanged.connect(lambda _: self._populate_table())
        filter_bar.addWidget(self.search_edit)

        self.summary_label = QLabel("READY // 选择目标磁盘并点击「开始智能扫描」")
        self.summary_label.setStyleSheet(
            "font-family: 'Consolas', 'Microsoft YaHei UI', monospace; color: #787873; font-size: 11px; margin-left: 8px;"
        )
        filter_bar.addWidget(self.summary_label)
        root_layout.addWidget(tab_strip)

        # 5. 主体瑞士两栏建筑网格（1px 竖向基准线）
        splitter = QSplitter(Qt.Horizontal)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["SEL", "名称", "大小", "类别", "建议等级", "路径"]
        )
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(38)

        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.Stretch)
        self.table.setColumnWidth(1, 195)

        self.table.itemChanged.connect(self._on_table_item_changed)
        self.table.currentCellChanged.connect(self._on_row_selected)
        splitter.addWidget(self.table)

        # 右侧临床极简分栏：上 = 02 诊断建议；下 = 03 目录层级透视
        right_splitter = QSplitter(Qt.Vertical)

        detail_card = QFrame()
        detail_card.setObjectName("rightPanel")
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(20, 14, 20, 14)
        detail_layout.setSpacing(10)

        self.detail_title = QLabel(t("section_detail"))
        self.detail_title.setStyleSheet(
            "font-family: 'Consolas', 'Microsoft YaHei UI', monospace; font-size: 10px; "
            "font-weight: 700; color: #787873; letter-spacing: 1.4px;"
        )
        detail_layout.addWidget(self.detail_title)

        self.detail_box = QTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setStyleSheet(
            "QTextEdit { background: transparent; border: none; padding: 0px; color: #0B0B0C; }"
        )
        self.detail_box.setPlaceholderText(
            "点击左侧任意项目，查看用途诊断与建议操作。"
        )
        detail_layout.addWidget(self.detail_box, stretch=1)

        detail_actions = QHBoxLayout()
        detail_actions.setSpacing(8)
        self.open_folder_btn = QPushButton("定位文件夹")
        self.open_folder_btn.setEnabled(False)
        self.open_folder_btn.clicked.connect(self._open_selected_in_explorer)
        detail_actions.addWidget(self.open_folder_btn)

        self.keep_btn = QPushButton("设为永久保留")
        self.keep_btn.setEnabled(False)
        self.keep_btn.clicked.connect(self._mark_selected_keep)
        detail_actions.addWidget(self.keep_btn)

        self.correct_btn = QPushButton("纠错入库")
        self.correct_btn.setEnabled(False)
        self.correct_btn.clicked.connect(self._open_correction_dialog)
        detail_actions.addWidget(self.correct_btn)
        detail_layout.addLayout(detail_actions)

        right_splitter.addWidget(detail_card)

        # 下半区：03 目录层级透视（TreeSize 精密比例尺）
        tree_card = QFrame()
        tree_card.setObjectName("rightPanel")
        tree_layout = QVBoxLayout(tree_card)
        tree_layout.setContentsMargins(20, 12, 20, 12)
        tree_layout.setSpacing(8)

        tree_header = QHBoxLayout()
        self.tree_title = QLabel(t("section_tree"))
        self.tree_title.setStyleSheet(
            "font-family: 'Consolas', 'Microsoft YaHei UI', monospace; font-size: 10px; "
            "font-weight: 700; color: #787873; letter-spacing: 1.4px;"
        )
        tree_header.addWidget(self.tree_title)
        tree_header.addStretch()

        self.tree_status_label = QLabel("点击左侧文件夹展开 · 右键可单项 AI 分析")
        self.tree_status_label.setStyleSheet("color: #8C8C88; font-size: 11px;")
        tree_header.addWidget(self.tree_status_label)
        tree_layout.addLayout(tree_header)

        self.folder_tree = QTreeWidget()
        self.folder_tree.setColumnCount(4)
        self.folder_tree.setHeaderLabels(["名称", "占比", "大小", "文件数"])
        self.folder_tree.setAlternatingRowColors(False)
        self.folder_tree.setUniformRowHeights(True)
        self.folder_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.folder_tree.setItemDelegateForColumn(1, TreeSizeBarDelegate(self.folder_tree))

        th = self.folder_tree.header()
        th.setSectionResizeMode(0, QHeaderView.Stretch)
        th.setSectionResizeMode(1, QHeaderView.Fixed)
        th.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        th.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.folder_tree.setColumnWidth(1, 92)

        self.folder_tree.itemExpanded.connect(self._on_tree_item_expanded)
        self.folder_tree.itemDoubleClicked.connect(self._on_tree_item_double_clicked)
        self.folder_tree.customContextMenuRequested.connect(self._on_tree_context_menu)
        tree_layout.addWidget(self.folder_tree, stretch=1)

        right_splitter.addWidget(tree_card)
        right_splitter.setSizes([310, 310])

        splitter.addWidget(right_splitter)
        splitter.setSizes([780, 480])
        root_layout.addWidget(splitter, stretch=1)

        # 6. 2px 精密暖琥珀进度线 + 临床高亮信号提示条
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setVisible(False)
        root_layout.addWidget(self.progress_bar)

        status_bar_frame = QFrame()
        status_bar_frame.setObjectName("highlightStatusBar")
        status_layout = QHBoxLayout(status_bar_frame)
        status_layout.setContentsMargins(24, 7, 24, 7)
        status_layout.setSpacing(10)

        self.status_tag = QLabel(t("signal_tag"))
        self.status_tag.setStyleSheet(
            "font-family: 'Consolas', monospace; font-size: 10px; font-weight: 700; "
            "letter-spacing: 1px; color: #FFFFFF; background-color: #C8700A; padding: 2px 7px;"
        )
        status_layout.addWidget(self.status_tag)

        self.status_label = QLabel("就绪 · 扫描时自动同步完成本地 AI 分类，右键目录树子项可细分分析，最终删除权完全归你。")
        self.status_label.setStyleSheet("color: #3D2605; font-size: 12px; font-weight: 500;")
        status_layout.addWidget(self.status_label, stretch=1)
        root_layout.addWidget(status_bar_frame)

        # 7. 底部瑞士精密操作栏
        dock = QFrame()
        dock.setObjectName("dockStrip")
        bottom_bar = QHBoxLayout(dock)
        bottom_bar.setContentsMargins(24, 10, 24, 10)
        bottom_bar.setSpacing(10)

        self.select_safe_btn = QPushButton("勾选全部“安全可删”")
        self.select_safe_btn.setEnabled(False)
        self.select_safe_btn.clicked.connect(self._select_all_safe)
        bottom_bar.addWidget(self.select_safe_btn)

        self.clear_select_btn = QPushButton("清空勾选")
        self.clear_select_btn.setEnabled(False)
        self.clear_select_btn.clicked.connect(self._clear_selection)
        bottom_bar.addWidget(self.clear_select_btn)

        bottom_bar.addStretch()

        self.selected_info_label = QLabel("SELECTED · 0 项 · 0 B")
        self.selected_info_label.setStyleSheet(
            "font-family: 'Consolas', 'Microsoft YaHei UI', monospace; font-size: 12px; "
            "font-weight: 700; color: #0B0B0C; margin-right: 10px;"
        )
        bottom_bar.addWidget(self.selected_info_label)

        self.clean_btn = QPushButton("移入回收站清理所选")
        self.clean_btn.setObjectName("dangerBtn")
        self.clean_btn.setEnabled(False)
        self.clean_btn.clicked.connect(self._clean_selected)
        bottom_bar.addWidget(self.clean_btn)

        root_layout.addWidget(dock)

    # ---------- 辅助状态更新 & 即时语言切换 ----------

    def _apply_language(self) -> None:
        """实时刷新全部界面文案（英文默认 / 简体中文即时切换，无需重启）."""
        self.setWindowTitle(t("window_title"))
        self.brand_kicker.setText(t("brand_kicker"))
        self.priv_badge.setText(t("priv_admin") if is_admin() else t("priv_standard"))
        self.target_lbl.setText(t("target_label"))
        self.browse_btn.setText(t("choose_folder"))
        self.size_lbl.setText(t("min_threshold"))
        self.audit_btn.setText(t("audit_btn"))
        self.config_btn.setText(t("settings_btn"))
        self.cancel_btn.setText(t("cancel_btn"))
        self.scan_btn.setText(t("run_scan"))
        self.search_edit.setPlaceholderText(t("search_placeholder"))
        self.banner_tag.setText(t("elevation_tag"))
        self.elevate_btn.setText(t("elevate_btn"))

        filter_key_map = {
            None: "filter_all",
            RiskLevel.SAFE: "filter_safe",
            RiskLevel.RECOMMENDED: "filter_recommended",
            RiskLevel.CAUTION: "filter_caution",
            RiskLevel.PROTECTED: "filter_protected",
        }
        for lv, btn in self.filter_buttons.items():
            btn.setText(t(filter_key_map[lv]))

        self.table.setHorizontalHeaderLabels(
            [
                t("col_sel"),
                t("col_name"),
                t("col_size"),
                t("col_category"),
                t("col_status"),
                t("col_path"),
            ]
        )
        self.detail_title.setText(t("section_detail"))
        self.detail_box.setPlaceholderText(t("detail_placeholder"))
        self.open_folder_btn.setText(t("btn_locate"))
        self.correct_btn.setText(t("btn_correct"))
        if self._active_detail_item and self.memory_store.get(self._active_detail_item.path):
            self.keep_btn.setText(t("btn_unkeep"))
        else:
            self.keep_btn.setText(t("btn_keep"))

        self.tree_title.setText(t("section_tree"))
        self.folder_tree.setHeaderLabels(
            [
                t("tree_col_name"),
                t("tree_col_pct"),
                t("tree_col_size"),
                t("tree_col_files"),
            ]
        )
        self.status_tag.setText(t("signal_tag"))
        self.select_safe_btn.setText(t("btn_select_safe"))
        self.clear_select_btn.setText(t("btn_clear_sel"))
        self.clean_btn.setText(t("btn_trash"))

        if self.current_summary is None:
            self.summary_label.setText(t("summary_ready"))
            self.tree_status_label.setText(t("tree_hint_default"))
            self.status_label.setText(t("status_ready"))
        else:
            mode_tag = t("mode_admin") if self.current_summary.is_admin_scan else t("mode_standard")
            self.summary_label.setText(
                t(
                    "summary_done",
                    mode=mode_tag,
                    elapsed=self.current_summary.elapsed_seconds,
                    files=self.current_summary.total_files_scanned,
                    items=len(self.current_summary.items),
                )
            )
            if self.admin_banner.isVisible():
                self.admin_banner_label.setText(
                    t("admin_banner_msg", count=len(self.current_summary.access_denied_paths))
                )

        # 切换语言时重新刷新规则引擎/用户记忆命中项的文案，确保立即中英同步
        if self.current_summary is not None:
            for it in self.current_summary.items:
                if it.source in (AnalysisSource.RULE, AnalysisSource.MEMORY):
                    self.rules_engine.evaluate(it)

        self._refresh_engine_badge()
        self._populate_table()
        if self._active_detail_item is not None:
            is_sub = self._active_detail_item not in self.visible_items
            self._render_item_detail(self._active_detail_item, subitem_badge=is_sub)

    def _refresh_engine_badge(self) -> None:
        ok, _ = self.llm_engine.check_ready()
        if ok:
            model_name = Path(self.llm_engine.config.model_path).stem.upper()
            short_name = model_name[:20] + "…" if len(model_name) > 22 else model_name
            self.engine_badge.setText(t("model_ready", name=short_name))
            self.engine_badge.setStyleSheet(
                "font-family: 'Consolas', monospace; font-size: 11px; font-weight: 600; "
                "background-color: #FFFBF2; color: #C8700A; border: 1px solid #E8C988; padding: 3px 9px;"
            )
        else:
            self.engine_badge.setText(t("model_unconfigured"))
            self.engine_badge.setStyleSheet(
                "font-family: 'Consolas', monospace; font-size: 11px; "
                "background-color: #F9F9F8; color: #787873; border: 1px solid #E5E5E3; padding: 3px 9px;"
            )

    def _set_busy(self, busy: bool, msg: str = "") -> None:
        self.scan_btn.setEnabled(not busy)
        self.cancel_btn.setVisible(busy)
        self.cancel_btn.setEnabled(busy)
        self.elevate_btn.setEnabled(not busy)
        self.clean_btn.setEnabled((not busy) and len(self.checked_paths) > 0)
        self.progress_bar.setVisible(busy)
        if busy:
            self.progress_bar.setRange(0, 0)
        if msg:
            self.status_label.setText(msg)

    def _cancel_active_task(self) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.cancel()
        if self._llm_worker and self._llm_worker.isRunning():
            self._llm_worker.cancel()
        self.cancel_btn.setEnabled(False)
        self.status_label.setText(t("status_cancelling"))

    def _open_audit_log(self) -> None:
        dlg = AuditLogDialog(self.cleaner.log_file, self)
        dlg.exec()

    # ---------- 扫描 + 同步自动 AI 分类 ----------

    def _choose_custom_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, t("choose_folder"))
        if folder:
            idx = self.drive_combo.findText(folder)
            if idx == -1:
                self.drive_combo.addItem(folder)
                idx = self.drive_combo.count() - 1
            self.drive_combo.setCurrentIndex(idx)

    def _start_scan(self) -> None:
        target = self.drive_combo.currentText().strip()
        if not target or not os.path.exists(target):
            QMessageBox.warning(self, t("msg_invalid_path_title"), t("msg_invalid_path_body", target=target))
            return

        self.checked_paths.clear()
        self.admin_banner.setVisible(False)
        self._set_busy(True, t("status_scanning", target=target))

        self._scan_worker = ScanWorker(
            root_path=target,
            min_size_mb=self.min_mb_spin.value(),
            top_n=100,
            rules_engine=self.rules_engine,
        )
        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.finished_summary.connect(self._on_scan_finished)
        self._scan_worker.failed.connect(self._on_task_failed)
        self._scan_worker.start()

    def _on_scan_progress(self, msg: str, cur: int, tot: int) -> None:
        self.status_label.setText(msg)
        if tot > 0:
            self.progress_bar.setRange(0, tot)
            self.progress_bar.setValue(cur)

    def _on_scan_finished(self, summary: ScanSummary) -> None:
        self.current_summary = summary
        mode_tag = t("mode_admin") if summary.is_admin_scan else t("mode_standard")
        self.summary_label.setText(
            t(
                "summary_done",
                mode=mode_tag,
                elapsed=summary.elapsed_seconds,
                files=summary.total_files_scanned,
                items=len(summary.items),
            )
        )

        if not summary.is_admin_scan and summary.access_denied_paths:
            self.admin_banner_label.setText(
                t("admin_banner_msg", count=len(summary.access_denied_paths))
            )
            self.admin_banner.setVisible(True)
        else:
            self.admin_banner.setVisible(False)

        self.select_safe_btn.setEnabled(len(summary.items) > 0)
        self.clear_select_btn.setEnabled(len(summary.items) > 0)
        self._populate_table()

        pending = [it for it in summary.items if it.source == AnalysisSource.PENDING]
        if pending:
            ok, _ = self.llm_engine.check_ready()
            if ok:
                self._start_llm_auto_classification(pending)
                return
            else:
                self._set_busy(
                    False,
                    t("status_scan_no_model", pending=len(pending)),
                )
                return

        self._set_busy(False, t("status_scan_all_done"))

    def _start_llm_auto_classification(self, pending: List[ScanItem]) -> None:
        """在扫描流程中自动同步调用本地大模型分类，分批实时刷新界面."""
        self._set_busy(True, t("status_ai_running", count=len(pending)))
        self._llm_worker = LLMAnalyzeWorker(self.llm_engine, self.current_summary.items)
        self._llm_worker.progress.connect(self._on_scan_progress)
        self._llm_worker.batch_updated.connect(self._on_llm_batch_updated)
        self._llm_worker.finished_count.connect(self._on_llm_finished)
        self._llm_worker.failed.connect(self._on_task_failed)
        self._llm_worker.start()

    def _on_llm_batch_updated(self) -> None:
        """每完成一批 AI 分类，立即刷新表格与当前选中项详情."""
        cur_row = self.table.currentRow()
        self._populate_table()
        if 0 <= cur_row < len(self.visible_items):
            self.table.selectRow(cur_row)
            self._on_row_selected(cur_row, 0, -1, -1)

    def _on_llm_finished(self, count: int) -> None:
        self._set_busy(False, t("status_ai_done", count=count))
        self._populate_table()

    def _request_elevated_scan(self) -> None:
        if not self.current_summary:
            return
        dlg = AdminConsentDialog(self.current_summary.access_denied_paths, self)
        if dlg.exec() != AdminConsentDialog.Accepted:
            self.status_label.setText(t("status_elevate_cancel"))
            return

        self._set_busy(True, t("status_elevate_wait"))
        self._elevated_worker = ElevatedScanWorker(
            main_script=self.main_script,
            root_path=self.current_summary.root_path,
            min_size_mb=self.min_mb_spin.value(),
            top_n=100,
        )
        self._elevated_worker.status.connect(lambda s: self.status_label.setText(s))
        self._elevated_worker.finished_summary.connect(self._on_scan_finished)
        self._elevated_worker.failed.connect(self._on_task_failed)
        self._elevated_worker.start()

    def _open_llm_config(self) -> None:
        dlg = LLMEngineDialog(self.llm_engine, self)
        if dlg.exec() == LLMEngineDialog.Accepted:
            self._apply_language()
            self.status_label.setText(t("status_settings_saved"))

    def _on_task_failed(self, err: str) -> None:
        self._set_busy(False, err)
        QMessageBox.warning(self, t("msg_notice"), err)

    # ---------- 表格与详情展示 ----------

    def _set_filter(self, level: Optional[RiskLevel]) -> None:
        self.active_filter = level
        for lv, btn in self.filter_buttons.items():
            btn.setChecked(lv == level)
        self._populate_table()

    def _populate_table(self) -> None:
        self.table.blockSignals(True)
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)
        self.visible_items = []
        self._items_by_path: Dict[str, ScanItem] = {}

        if not self.current_summary:
            self.table.setSortingEnabled(True)
            self.table.blockSignals(False)
            return

        query = self.search_edit.text().strip().lower() if hasattr(self, "search_edit") else ""
        for item in self.current_summary.items:
            if self.active_filter is not None and item.risk_level != self.active_filter:
                continue
            if query:
                hay = f"{item.name} {item.category} {item.path}".lower()
                if query not in hay:
                    continue
            self.visible_items.append(item)
            self._items_by_path[item.path] = item

        self.table.setRowCount(len(self.visible_items))
        for row, item in enumerate(self.visible_items):
            # 0: 选择（挂载 path 以便列头排序后仍能精准定位 ScanItem）
            chk = QTableWidgetItem()
            chk.setData(ROLE_ENTRY_PATH, item.path)
            if item.locked_protected or item.risk_level == RiskLevel.PROTECTED:
                chk.setFlags(Qt.ItemIsSelectable | Qt.ItemIsEnabled)
                chk.setText(t("locked_text"))
                chk.setForeground(QColor("#B91C1C"))
                self.checked_paths.discard(item.path)
            else:
                chk.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled | Qt.ItemIsSelectable)
                chk.setCheckState(
                    Qt.Checked if item.path in self.checked_paths else Qt.Unchecked
                )
            self.table.setItem(row, 0, chk)

            # 1: 名称
            prefix = "▸ " if item.is_dir else "· "
            name_item = QTableWidgetItem(prefix + item.name)
            name_item.setForeground(QColor("#18181B"))
            self.table.setItem(row, 1, name_item)

            # 2: 大小（按真实字节数排序，等宽数字右对齐）
            size_item = NumericSizeItem(format_size(item.size_bytes), item.size_bytes)
            size_item.setFont(QFont("Consolas", 9))
            size_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            size_item.setForeground(QColor("#0B0B0C"))
            self.table.setItem(row, 2, size_item)

            # 3: 类别（未配置模型时显示 Unclassified / 未分类，避免误导为一直在分析）
            model_ready, _ = self.llm_engine.check_ready()
            if item.source == AnalysisSource.PENDING:
                cat_text = t("analyzing_short") if model_ready else t("unclassified_short")
                cat_color = QColor("#B46916") if model_ready else QColor("#8C8C88")
            else:
                cat_text = item.category
                cat_color = QColor("#52525B")
            cat_item = QTableWidgetItem(cat_text)
            cat_item.setForeground(cat_color)
            self.table.setItem(row, 3, cat_item)

            # 4: 建议等级
            risk_item = QTableWidgetItem(risk_label(item.risk_level))
            risk_item.setForeground(QColor(RISK_COLORS[item.risk_level]))
            self.table.setItem(row, 4, risk_item)

            # 5: 完整路径
            path_item = QTableWidgetItem(item.path)
            path_item.setForeground(QColor("#71717A"))
            self.table.setItem(row, 5, path_item)

        self.table.setSortingEnabled(True)
        self.table.blockSignals(False)
        self._update_selected_summary()

    def _item_at_table_row(self, row: int) -> Optional[ScanItem]:
        if row < 0 or row >= self.table.rowCount():
            return None
        chk = self.table.item(row, 0)
        if not chk:
            return None
        path = chk.data(ROLE_ENTRY_PATH)
        return self._items_by_path.get(path) if path else None

    def _on_table_item_changed(self, table_item: QTableWidgetItem) -> None:
        if table_item.column() != 0:
            return
        scan_item = self._item_at_table_row(table_item.row())
        if scan_item is not None:
            if table_item.checkState() == Qt.Checked and not scan_item.locked_protected:
                self.checked_paths.add(scan_item.path)
            else:
                self.checked_paths.discard(scan_item.path)
            self._update_selected_summary()

    def _on_row_selected(self, row: int, _col: int, _prev_row: int, _prev_col: int) -> None:
        item = self._item_at_table_row(row)
        if item is None:
            self._active_detail_item = None
            self.open_folder_btn.setEnabled(False)
            self.keep_btn.setEnabled(False)
            self.correct_btn.setEnabled(False)
            return
        self._render_item_detail(item)
        self._load_folder_tree_root(item)

    def _render_item_detail(self, item: ScanItem, subitem_badge: bool = False) -> None:
        self._active_detail_item = item
        self.open_folder_btn.setEnabled(True)
        self.keep_btn.setEnabled(True)
        self.correct_btn.setEnabled(True)
        if self.memory_store.get(item.path):
            self.keep_btn.setText(t("btn_unkeep"))
        else:
            self.keep_btn.setText(t("btn_keep"))

        mtime_str = (
            datetime.fromtimestamp(item.last_modified).strftime("%Y-%m-%d %H:%M")
            if item.last_modified > 0
            else t("detail_unknown")
        )
        exts_str = ", ".join(
            f"{k} ({format_size(v)})" for k, v in list(item.top_extensions.items())[:5]
        ) or t("detail_none")
        samples_str = ", ".join(item.sample_names[:6]) or t("detail_none")
        risk_color = RISK_COLORS[item.risk_level]

        model_ready, _ = self.llm_engine.check_ready()
        if item.reason:
            reason_html = item.reason
        elif not model_ready and item.source == AnalysisSource.PENDING:
            reason_html = t("no_model_reason")
        else:
            reason_html = t("detail_pending_reason")

        if item.suggested_action:
            action_html = item.suggested_action
        elif not model_ready and item.source == AnalysisSource.PENDING:
            action_html = t("no_model_action")
        else:
            action_html = t("detail_pending_action")
        badge_html = (
            f'<span style="font-family: Consolas, monospace; font-size:10px; font-weight:700; '
            f'color:#FFFFFF; background:#C8700A; padding:2px 6px; margin-left:8px;">{t("subitem_badge")}</span>'
            if subitem_badge
            else ""
        )

        html = f"""
        <div style="font-family: 'Microsoft YaHei UI', sans-serif; line-height: 1.6;">
            <div style="font-size: 17px; font-weight: 700; color: #0B0B0C; margin-bottom: 3px;">{item.name}{badge_html}</div>
            <div style="font-family: Consolas, monospace; font-size: 11px; color: #787873; margin-bottom: 12px; word-break: break-all;">{item.path}</div>

            <table width="100%" cellspacing="0" cellpadding="6" style="border-top: 1px solid #0B0B0C; border-bottom: 1px solid #E5E5E3; margin-bottom: 12px; font-size: 12px;">
                <tr>
                    <td style="color: #787873; font-family: Consolas, monospace; font-size: 10px;">{t("detail_size")}</td>
                    <td style="color: #0B0B0C; font-family: Consolas, monospace; font-weight: 700;">{format_size(item.size_bytes)}</td>
                    <td style="color: #787873; font-family: Consolas, monospace; font-size: 10px;">{t("detail_files")}</td>
                    <td style="color: #0B0B0C; font-family: Consolas, monospace; font-weight: 700;">{item.file_count:,}</td>
                </tr>
                <tr>
                    <td style="color: #787873; font-family: Consolas, monospace; font-size: 10px;">{t("detail_category")}</td>
                    <td style="color: #0B0B0C; font-weight: 600;">{item.category or t("unclassified_short")}</td>
                    <td style="color: #787873; font-family: Consolas, monospace; font-size: 10px;">{t("detail_status")}</td>
                    <td style="color: {risk_color}; font-weight: 700;">{risk_label(item.risk_level)}</td>
                </tr>
            </table>

            <div style="font-family: Consolas, monospace; font-size: 10px; font-weight: 700; letter-spacing: 1px; color: #787873; margin-bottom: 4px;">{t("detail_diagnosis")}</div>
            <div style="color: #18181A; margin-bottom: 12px;">{reason_html}</div>

            <div style="background: #FFFBF2; border: 1px solid #E8C988; border-left: 3px solid #C8700A; padding: 9px 12px; margin-bottom: 12px;">
                <div style="font-family: Consolas, monospace; font-size: 10px; font-weight: 700; letter-spacing: 1px; color: #C8700A; margin-bottom: 3px;">{t("detail_advisory")}</div>
                <div style="color: #3D2605; font-weight: 500;">{action_html}</div>
            </div>

            <div style="font-family: Consolas, 'Microsoft YaHei UI', monospace; font-size: 11px; color: #787873;">
                <b>{t("detail_modified")}:</b> {mtime_str} &nbsp;|&nbsp; <b>{t("detail_ext")}:</b> {exts_str}<br>
                <b>{t("detail_samples")}:</b> {samples_str}
            </div>
        </div>
        """
        self.detail_box.setHtml(html)

    # ---------- TreeSize 风格目录内容透视 ----------

    def _load_folder_tree_root(self, item: ScanItem) -> None:
        """选中左侧某一行时，在右侧下方加载其目录内容（像 TreeSize 一样按体积展开）."""
        self.folder_tree.clear()
        self._current_tree_root_path = item.path

        if not item.is_dir:
            self.tree_status_label.setText(t("tree_single_file"))
            node = QTreeWidgetItem([f"· {item.name}", "", format_size(item.size_bytes), "1"])
            node.setData(0, ROLE_ENTRY_PATH, item.path)
            node.setData(0, ROLE_ENTRY_IS_DIR, False)
            node.setData(0, ROLE_ENTRY_SIZE, item.size_bytes)
            node.setData(1, ROLE_ENTRY_PERCENT, 100.0)
            node.setTextAlignment(2, Qt.AlignRight | Qt.AlignVCenter)
            node.setTextAlignment(3, Qt.AlignRight | Qt.AlignVCenter)
            self.folder_tree.addTopLevelItem(node)
            return

        self.tree_status_label.setText(t("tree_scanning", name=item.name))
        loading_node = QTreeWidgetItem([t("tree_loading"), "", "", ""])
        loading_node.setForeground(0, QColor("#71717A"))
        self.folder_tree.addTopLevelItem(loading_node)

        worker = FolderChildrenWorker(item.path, target_node=None)
        worker.finished_children.connect(self._on_folder_children_loaded)
        self._tree_workers.append(worker)
        worker.finished.connect(lambda w=worker: self._cleanup_tree_worker(w))
        worker.start()

    def _cleanup_tree_worker(self, worker: FolderChildrenWorker) -> None:
        if worker in self._tree_workers:
            self._tree_workers.remove(worker)

    def _on_folder_children_loaded(
        self,
        folder_path: str,
        entries: List[FolderChildEntry],
        total_bytes: int,
        target_node: object,
    ) -> None:
        if target_node is None:
            # 防止快速切换行时旧请求覆盖新选中的目录
            if folder_path != self._current_tree_root_path:
                return
            self.folder_tree.clear()
            if not entries:
                self.tree_status_label.setText(t("tree_empty"))
                return
            self.tree_status_label.setText(
                t("tree_loaded", count=len(entries), total=format_size(total_bytes))
            )
            for e in entries:
                self.folder_tree.addTopLevelItem(self._make_tree_node(e))
        else:
            parent_item: QTreeWidgetItem = target_node
            try:
                parent_item.takeChildren()
            except RuntimeError:
                return  # 父节点已被清空
            if not entries:
                empty_node = QTreeWidgetItem([t("tree_empty_node"), "", "0 B", "0"])
                empty_node.setForeground(0, QColor("#A1A1AA"))
                parent_item.addChild(empty_node)
                return
            for e in entries:
                parent_item.addChild(self._make_tree_node(e))
            parent_item.setData(0, ROLE_ENTRY_LOADED, True)

    def _make_tree_node(self, entry: FolderChildEntry) -> QTreeWidgetItem:
        prefix = "▸ " if entry.is_dir else "· "
        node = QTreeWidgetItem(
            [
                prefix + entry.name,
                "",
                format_size(entry.size_bytes),
                f"{entry.file_count:,}" if entry.file_count > 0 else "0",
            ]
        )
        node.setData(0, ROLE_ENTRY_PATH, entry.path)
        node.setData(0, ROLE_ENTRY_IS_DIR, entry.is_dir)
        node.setData(0, ROLE_ENTRY_LOADED, False)
        node.setData(0, ROLE_ENTRY_SIZE, entry.size_bytes)
        node.setData(1, ROLE_ENTRY_PERCENT, entry.percent)
        node.setToolTip(0, entry.path)
        node.setTextAlignment(2, Qt.AlignRight | Qt.AlignVCenter)
        node.setTextAlignment(3, Qt.AlignRight | Qt.AlignVCenter)

        if entry.access_denied:
            node.setForeground(0, QColor("#B91C1C"))
        elif entry.is_dir:
            node.setForeground(0, QColor("#18181B"))
            # 添加占位子节点，使目录左侧出现展开箭头（点击时懒加载）
            placeholder = QTreeWidgetItem([t("tree_expanding"), "", "", ""])
            placeholder.setForeground(0, QColor("#A1A1AA"))
            node.addChild(placeholder)
        else:
            node.setForeground(0, QColor("#52525B"))
        return node

    def _on_tree_item_expanded(self, node: QTreeWidgetItem) -> None:
        is_dir = node.data(0, ROLE_ENTRY_IS_DIR)
        loaded = node.data(0, ROLE_ENTRY_LOADED)
        path = node.data(0, ROLE_ENTRY_PATH)
        if not is_dir or loaded or not path:
            return
        node.setData(0, ROLE_ENTRY_LOADED, True)
        worker = FolderChildrenWorker(path, target_node=node)
        worker.finished_children.connect(self._on_folder_children_loaded)
        self._tree_workers.append(worker)
        worker.finished.connect(lambda w=worker: self._cleanup_tree_worker(w))
        worker.start()

    def _on_tree_item_double_clicked(self, node: QTreeWidgetItem, _col: int) -> None:
        path = node.data(0, ROLE_ENTRY_PATH)
        if path and os.path.exists(path):
            subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])

    def _on_tree_context_menu(self, pos) -> None:
        node = self.folder_tree.itemAt(pos)
        if not node:
            return
        path = node.data(0, ROLE_ENTRY_PATH)
        if not path or not os.path.exists(path):
            return

        menu = QMenu(self)
        act_analyze = menu.addAction(t("ctx_ai_analyze"))
        menu.addSeparator()
        act_open = menu.addAction(t("ctx_locate"))
        act_trash = menu.addAction(t("ctx_trash"))
        chosen = menu.exec(self.folder_tree.viewport().mapToGlobal(pos))

        if chosen == act_analyze:
            self._analyze_tree_subitem(path)
        elif chosen == act_open:
            subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
        elif chosen == act_trash:
            size_bytes = int(node.data(0, ROLE_ENTRY_SIZE) or 0)
            is_dir = bool(node.data(0, ROLE_ENTRY_IS_DIR))
            sub_item = ScanItem(
                path=path,
                name=os.path.basename(path) or path,
                is_dir=is_dir,
                size_bytes=size_bytes,
            )
            self.rules_engine.evaluate(sub_item)
            if sub_item.locked_protected:
                QMessageBox.warning(
                    self,
                    t("msg_redline_title"),
                    t("msg_redline_body", path=path, reason=sub_item.reason),
                )
                return
            dlg = DeleteConfirmDialog([sub_item], self)
            if dlg.exec() == DeleteConfirmDialog.Accepted:
                results = self.cleaner.clean_items([sub_item])
                if results and results[0].success:
                    parent = node.parent()
                    if parent:
                        parent.removeChild(node)
                    else:
                        idx = self.folder_tree.indexOfTopLevelItem(node)
                        if idx >= 0:
                            self.folder_tree.takeTopLevelItem(idx)
                    self.status_label.setText(
                        t("status_subitem_trashed", name=sub_item.name, size=format_size(size_bytes))
                    )
                elif results:
                    QMessageBox.warning(self, t("msg_remove_failed"), results[0].message)

    def _analyze_tree_subitem(self, target_path: str) -> None:
        """右键对右侧目录树中的某个具体子文件/子目录执行按需 AI 细分分析."""
        self._set_busy(True, t("status_subitem_analyzing", name=os.path.basename(target_path) or target_path))
        self._single_analyze_worker = SingleItemAnalyzeWorker(
            target_path=target_path,
            rules_engine=self.rules_engine,
            llm_engine=self.llm_engine,
        )
        self._single_analyze_worker.status.connect(lambda s: self.status_label.setText(s))
        self._single_analyze_worker.finished_item.connect(self._on_single_item_analyzed)
        self._single_analyze_worker.failed.connect(self._on_task_failed)
        self._single_analyze_worker.start()

    def _on_single_item_analyzed(self, item: ScanItem) -> None:
        self._set_busy(
            False,
            t("status_subitem_done", name=item.name, category=item.category, risk=risk_label(item.risk_level)),
        )
        self._render_item_detail(item, subitem_badge=True)

    def _open_selected_in_explorer(self) -> None:
        item = self._active_detail_item
        if item and os.path.exists(item.path):
            subprocess.Popen(["explorer", "/select,", os.path.normpath(item.path)])

    def _mark_selected_keep(self) -> None:
        item = self._active_detail_item
        if not item:
            return
        is_sub = item not in self.visible_items
        if self.memory_store.get(item.path):
            self.memory_store.forget(item.path)
            item.locked_protected = False
            item.source = AnalysisSource.PENDING
            item.risk_level = RiskLevel.CAUTION
            item.category = "待重新评估"
            item.reason = "已取消永久保留标记，你可以自行决定是否清理。"
            item.suggested_action = "请人工确认。"
            self.rules_engine.evaluate(item)
            if not is_sub:
                cur_row = self.table.currentRow()
                self._populate_table()
                if 0 <= cur_row < len(self.visible_items):
                    self.table.selectRow(cur_row)
            self._render_item_detail(item, subitem_badge=is_sub)
            self.status_label.setText(t("status_unkept", name=item.name))
        else:
            self.memory_store.remember_keep(item.path)
            self.rules_engine.evaluate(item)
            self.checked_paths.discard(item.path)
            if not is_sub:
                cur_row = self.table.currentRow()
                self._populate_table()
                if 0 <= cur_row < len(self.visible_items):
                    self.table.selectRow(cur_row)
            self._render_item_detail(item, subitem_badge=is_sub)
            self.status_label.setText(t("status_kept", name=item.name))

    def _open_correction_dialog(self) -> None:
        item = self._active_detail_item
        if not item:
            return
        dlg = CorrectionDialog(item, self)
        if dlg.exec() != CorrectionDialog.Accepted:
            return
        cat, risk, note = dlg.get_correction()
        self._set_busy(True, t("status_reviewing_fb", name=item.name))
        self._feedback_worker = FeedbackVerifyWorker(
            verifier=self.feedback_verifier,
            item=item,
            proposed_category=cat,
            proposed_risk=risk,
            user_note=note,
        )
        self._feedback_worker.finished_review.connect(self._on_feedback_reviewed)
        self._feedback_worker.start()

    def _on_feedback_reviewed(
        self,
        item: ScanItem,
        result: FeedbackReviewResult,
        cat: str,
        risk: RiskLevel,
        note: str,
    ) -> None:
        self._set_busy(False)
        if result.accepted:
            item.category = cat
            item.risk_level = risk
            item.reason = note or result.verdict_reason
            item.source = AnalysisSource.LLM
            item.locked_protected = False
            cache = LLMAnalysisCache(self.base_dir / "data" / "llm_cache.json")
            cache.set(item.path, item)
            cache.save()

            is_sub = item not in self.visible_items
            if not is_sub:
                cur_row = self.table.currentRow()
                self._populate_table()
                if 0 <= cur_row < len(self.visible_items):
                    self.table.selectRow(cur_row)
            self._render_item_detail(item, subitem_badge=is_sub)
            self.status_label.setText(result.verdict_reason)
            QMessageBox.information(self, t("msg_fb_ok_title"), result.verdict_reason)
        else:
            self.status_label.setText(result.verdict_reason)
            QMessageBox.warning(self, t("msg_fb_reject_title"), result.verdict_reason)

    # ---------- 勾选与安全清理 ----------

    def _select_all_safe(self) -> None:
        if not self.current_summary:
            return
        for item in self.current_summary.items:
            if item.risk_level == RiskLevel.SAFE and not item.locked_protected:
                self.checked_paths.add(item.path)
        self._populate_table()

    def _clear_selection(self) -> None:
        self.checked_paths.clear()
        self._populate_table()

    def _update_selected_summary(self) -> None:
        if not self.current_summary:
            self.selected_info_label.setText(t("selected_summary", count=0, size="0 B"))
            self.clean_btn.setEnabled(False)
            return
        selected = [it for it in self.current_summary.items if it.path in self.checked_paths]
        total_bytes = sum(it.size_bytes for it in selected)
        self.selected_info_label.setText(
            t("selected_summary", count=len(selected), size=format_size(total_bytes))
        )
        self.clean_btn.setEnabled(len(selected) > 0)

    def _clean_selected(self) -> None:
        if not self.current_summary:
            return
        selected = [it for it in self.current_summary.items if it.path in self.checked_paths]
        if not selected:
            return

        dlg = DeleteConfirmDialog(selected, self)
        if dlg.exec() != DeleteConfirmDialog.Accepted:
            return

        self._set_busy(True, t("status_cleaning", count=len(selected)))
        self._clean_worker = CleanWorker(self.cleaner, selected)
        self._clean_worker.finished_results.connect(self._on_clean_finished)
        self._clean_worker.start()

    def _on_clean_finished(self, results: List[CleanItemResult]) -> None:
        self._set_busy(False)
        ok_items = [r for r in results if r.success]
        fail_items = [r for r in results if not r.success]
        freed = sum(r.size_bytes for r in ok_items)

        succeeded_paths = {r.path for r in ok_items}
        if self.current_summary:
            self.current_summary.items = [
                it for it in self.current_summary.items if it.path not in succeeded_paths
            ]
        self.checked_paths -= succeeded_paths
        self._populate_table()

        summary_msg = t("msg_clean_result_ok", ok=len(ok_items), size=format_size(freed))
        if fail_items:
            details = "\n".join(f"• {r.path}: {r.message}" for r in fail_items[:8])
            summary_msg += t("msg_clean_result_fail", fail=len(fail_items), details=details)
        QMessageBox.information(self, t("msg_clean_result_title"), summary_msg)
        self.status_label.setText(t("status_cleaned", size=format_size(freed)))

    def closeEvent(self, event) -> None:
        """关闭窗口时自动停止内置 LLM 子进程与后台扫描线程，彻底释放显卡显存."""
        for w in list(self._tree_workers):
            w.cancel()
        self.llm_engine.stop()
        super().closeEvent(event)
