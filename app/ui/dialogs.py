from __future__ import annotations

import json
from pathlib import Path
from typing import List

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.i18n import get_language, risk_label, set_language, t
from app.llm_engine import LocalLLMEngine
from app.models import RiskLevel, ScanItem, format_size
from app.ui.theme import MINIMAL_WARM_STYLESHEET
from app.ui.workers import ModelDownloadWorker


class AdminConsentDialog(QDialog):
    """在触发 Windows UAC 前，先用清晰易懂的弹窗向用户说明并征得同意."""

    def __init__(self, denied_paths: List[str], parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("dlg_admin_title"))
        self.resize(560, 400)
        self.setStyleSheet(MINIMAL_WARM_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)

        title = QLabel(t("dlg_admin_heading"))
        title.setStyleSheet("font-size: 16px; font-weight: 600; color: #0B0B0C;")
        layout.addWidget(title)

        desc = QLabel(t("dlg_admin_desc"))
        desc.setWordWrap(True)
        desc.setStyleSheet(
            "color: #3D2605; background: #FFFBF2; border: 1px solid #E8C988; "
            "border-left: 3px solid #C8700A; border-radius: 0px; padding: 12px 14px; line-height: 1.65;"
        )
        layout.addWidget(desc)

        list_label = QLabel(t("dlg_admin_list", count=len(denied_paths)))
        list_label.setStyleSheet("color: #787873; font-size: 12px;")
        layout.addWidget(list_label)

        lst = QListWidget()
        for p in denied_paths[:40]:
            lst.addItem(p)
        if len(denied_paths) > 40:
            lst.addItem(f"... (+{len(denied_paths) - 40})")
        layout.addWidget(lst)

        btns = QDialogButtonBox()
        agree_btn = btns.addButton(t("dlg_admin_agree"), QDialogButtonBox.AcceptRole)
        agree_btn.setObjectName("primaryBtn")
        btns.addButton(t("dlg_admin_cancel"), QDialogButtonBox.RejectRole)
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)


class LLMEngineDialog(QDialog):
    """设置窗口：界面语言（默认 English / 可切换 简体中文）+ 内置本地 LLM 引擎配置."""

    def __init__(self, engine: LocalLLMEngine, parent=None):
        super().__init__(parent)
        self.engine = engine
        self.language_changed = False
        self.setWindowTitle(t("dlg_settings_title"))
        self.resize(650, 390)
        self.setStyleSheet(MINIMAL_WARM_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(14)

        title = QLabel(t("dlg_settings_heading"))
        title.setStyleSheet("font-size: 16px; font-weight: 600; color: #0B0B0C;")
        layout.addWidget(title)

        tip = QLabel(t("dlg_settings_tip"))
        tip.setWordWrap(True)
        tip.setStyleSheet(
            "color: #3D2605; background: #FFFBF2; border: 1px solid #E8C988; "
            "border-left: 3px solid #C8700A; border-radius: 0px; padding: 12px 14px;"
        )
        layout.addWidget(tip)

        form = QFormLayout()
        form.setSpacing(10)

        # 语言切换（默认 English，可切 简体中文）
        self.lang_combo = QComboBox()
        self.lang_combo.addItem("English", "en")
        self.lang_combo.addItem("简体中文", "zh")
        cur_lang = get_language()
        for i in range(self.lang_combo.count()):
            if self.lang_combo.itemData(i) == cur_lang:
                self.lang_combo.setCurrentIndex(i)
                break
        form.addRow(t("dlg_lang_label"), self.lang_combo)

        exe_row = QHBoxLayout()
        self.exe_edit = QLineEdit(self.engine.config.server_exe)
        self.exe_edit.setPlaceholderText(str(self.engine.runtime_dir / "llama-server.exe"))
        exe_btn = QPushButton(t("dlg_browse"))
        exe_btn.clicked.connect(self._browse_exe)
        exe_row.addWidget(self.exe_edit)
        exe_row.addWidget(exe_btn)
        form.addRow(t("dlg_exe_label"), exe_row)

        model_row = QHBoxLayout()
        self.model_edit = QLineEdit(self.engine.config.model_path)
        self.model_edit.setPlaceholderText(str(self.engine.models_dir / "starsight-qwen1.5b-q4_k_m.gguf"))
        model_btn = QPushButton(t("dlg_browse"))
        model_btn.clicked.connect(self._browse_model)
        model_row.addWidget(self.model_edit)
        model_row.addWidget(model_btn)
        form.addRow(t("dlg_model_label"), model_row)

        self.gpu_spin = QSpinBox()
        self.gpu_spin.setRange(0, 200)
        self.gpu_spin.setValue(self.engine.config.gpu_layers)
        form.addRow(t("dlg_gpu_label"), self.gpu_spin)

        self.ctx_spin = QSpinBox()
        self.ctx_spin.setRange(1024, 16384)
        self.ctx_spin.setSingleStep(1024)
        self.ctx_spin.setValue(self.engine.config.context_size)
        form.addRow(t("dlg_ctx_label"), self.ctx_spin)

        layout.addLayout(form)

        dir_hint = QLabel(
            f"Engine dir: {self.engine.runtime_dir}\n"
            f"Models dir: {self.engine.models_dir}"
        )
        dir_hint.setTextInteractionFlags(Qt.TextSelectableByMouse)
        dir_hint.setStyleSheet("color: #787873; font-size: 11px; font-family: 'Consolas', monospace;")
        layout.addWidget(dir_hint)

        # 一键下载轻量模型（面向 GitHub 轻量安装包用户）
        dl_row = QHBoxLayout()
        self.dl_btn = QPushButton(t("dlg_dl_btn"))
        self.dl_btn.setObjectName("warmGlowBtn")
        self.dl_btn.clicked.connect(self._start_model_download)
        dl_row.addWidget(self.dl_btn)

        self.dl_status = QLabel("")
        self.dl_status.setStyleSheet("color: #787873; font-size: 11px; font-family: 'Consolas', monospace;")
        dl_row.addWidget(self.dl_status, stretch=1)
        layout.addLayout(dl_row)

        self.dl_progress = QProgressBar()
        self.dl_progress.setRange(0, 100)
        self.dl_progress.setVisible(False)
        layout.addWidget(self.dl_progress)
        self._dl_worker: ModelDownloadWorker | None = None

        btns = QDialogButtonBox()
        save_btn = btns.addButton(t("dlg_save"), QDialogButtonBox.AcceptRole)
        save_btn.setObjectName("primaryBtn")
        btns.addButton(t("dlg_cancel"), QDialogButtonBox.RejectRole)
        btns.accepted.connect(self._save)
        btns.rejected.connect(self._on_cancel)
        layout.addWidget(btns)

    def _start_model_download(self) -> None:
        self.dl_btn.setEnabled(False)
        self.dl_progress.setVisible(True)
        self.dl_progress.setValue(0)
        self.dl_status.setText("Connecting…")
        self._dl_worker = ModelDownloadWorker(self.engine.models_dir)
        self._dl_worker.progress.connect(self._on_dl_progress)
        self._dl_worker.finished_path.connect(self._on_dl_done)
        self._dl_worker.failed.connect(self._on_dl_fail)
        self._dl_worker.start()

    def _on_dl_progress(self, pct: int, done_mb: float, total_mb: float) -> None:
        self.dl_progress.setValue(pct)
        self.dl_status.setText(t("dlg_dl_downloading", pct=pct, done=done_mb, total=total_mb))

    def _on_dl_done(self, path: str) -> None:
        self.dl_btn.setEnabled(True)
        self.dl_progress.setValue(100)
        self.model_edit.setText(path)
        self.dl_status.setText(t("dlg_dl_done", name=Path(path).name))

    def _on_dl_fail(self, err: str) -> None:
        self.dl_btn.setEnabled(True)
        self.dl_progress.setVisible(False)
        self.dl_status.setText(t("dlg_dl_fail", err=err))

    def _on_cancel(self) -> None:
        if self._dl_worker and self._dl_worker.isRunning():
            self._dl_worker.cancel()
        self.reject()

    def _browse_exe(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select llama-server.exe",
            str(self.engine.runtime_dir),
            "Executables (*.exe);;All Files (*.*)",
        )
        if path:
            self.exe_edit.setText(path)

    def _browse_model(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Local GGUF Model",
            str(self.engine.models_dir),
            "GGUF Models (*.gguf);;All Files (*.*)",
        )
        if path:
            self.model_edit.setText(path)

    def _save(self) -> None:
        new_lang = self.lang_combo.currentData()
        if new_lang != get_language():
            set_language(new_lang)
            self.language_changed = True

        new_exe = self.exe_edit.text().strip()
        new_model = self.model_edit.text().strip()
        new_gpu = self.gpu_spin.value()
        new_ctx = self.ctx_spin.value()

        engine_changed = (
            new_exe != self.engine.config.server_exe
            or new_model != self.engine.config.model_path
            or new_gpu != self.engine.config.gpu_layers
            or new_ctx != self.engine.config.context_size
        )
        if engine_changed:
            self.engine.config.server_exe = new_exe
            self.engine.config.model_path = new_model
            self.engine.config.gpu_layers = new_gpu
            self.engine.config.context_size = new_ctx
            self.engine.save_config()
            self.engine.stop()

        self.accept()


class DeleteConfirmDialog(QDialog):
    """最终删除二次确认弹窗，确保最终决定权完全在用户手里."""

    def __init__(self, items: List[ScanItem], parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("dlg_del_title"))
        self.resize(620, 420)
        self.setStyleSheet(MINIMAL_WARM_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)

        total_size = sum(it.size_bytes for it in items)
        header = QLabel(t("dlg_del_heading", count=len(items), size=format_size(total_size)))
        header.setStyleSheet("font-size: 15px; font-weight: 600; color: #0B0B0C;")
        layout.addWidget(header)

        note = QLabel(t("dlg_del_note"))
        note.setStyleSheet(
            "color: #3D2605; background: #FFFBF2; border: 1px solid #E8C988; "
            "border-left: 3px solid #C8700A; border-radius: 0px; padding: 9px 12px; font-size: 12px;"
        )
        layout.addWidget(note)

        lst = QListWidget()
        for it in items:
            lst.addItem(f"[{risk_label(it.risk_level)}]  {format_size(it.size_bytes):>10}   {it.path}")
        layout.addWidget(lst)

        btns = QDialogButtonBox()
        ok_btn = btns.addButton(t("dlg_del_confirm"), QDialogButtonBox.AcceptRole)
        ok_btn.setObjectName("dangerBtn")
        btns.addButton(t("dlg_cancel"), QDialogButtonBox.RejectRole)
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)


class CorrectionDialog(QDialog):
    """用户纠错弹窗：提交后由系统规则 + 本地模型复核合理性，通过后才存入训练集."""

    PRESET_CATEGORIES_ZH = [
        "软件安装程序",
        "软件缓存",
        "软件用户数据",
        "旧安装包/压缩包",
        "开发工具与环境",
        "开发依赖/包缓存",
        "游戏安装目录",
        "媒体/剪辑素材",
        "个人文档/资料",
        "系统临时/日志",
    ]
    PRESET_CATEGORIES_EN = [
        "Installed Program",
        "App Cache",
        "User App Data",
        "Installer / Archive",
        "Dev Tools & Runtime",
        "Dev Dependencies / Cache",
        "Game Installation",
        "Media / Editing Assets",
        "Personal Documents",
        "System Temp / Logs",
    ]

    def __init__(self, item: ScanItem, parent=None):
        super().__init__(parent)
        self.item = item
        self.setWindowTitle(t("dlg_corr_title"))
        self.resize(540, 340)
        self.setStyleSheet(MINIMAL_WARM_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)

        title = QLabel(t("dlg_corr_heading", name=item.name))
        title.setStyleSheet("font-size: 15px; font-weight: 600; color: #0B0B0C;")
        layout.addWidget(title)

        path_lbl = QLabel(item.path)
        path_lbl.setWordWrap(True)
        path_lbl.setStyleSheet("color: #787873; font-size: 11px; font-family: 'Consolas', monospace;")
        layout.addWidget(path_lbl)

        note = QLabel(t("dlg_corr_note"))
        note.setWordWrap(True)
        note.setStyleSheet(
            "color: #3D2605; background: #FFFBF2; border: 1px solid #E8C988; "
            "border-left: 3px solid #C8700A; border-radius: 0px; padding: 11px 14px; font-size: 12px;"
        )
        layout.addWidget(note)

        form = QFormLayout()
        form.setSpacing(10)

        self.cat_combo = QComboBox()
        self.cat_combo.setEditable(True)
        presets = self.PRESET_CATEGORIES_ZH if get_language() == "zh" else self.PRESET_CATEGORIES_EN
        self.cat_combo.addItems(presets)
        if item.category:
            self.cat_combo.setCurrentText(item.category)
        form.addRow(t("dlg_corr_cat"), self.cat_combo)

        self.risk_combo = QComboBox()
        self.risk_combo.addItem(t("risk_opt_safe"), RiskLevel.SAFE)
        self.risk_combo.addItem(t("risk_opt_recommended"), RiskLevel.RECOMMENDED)
        self.risk_combo.addItem(t("risk_opt_caution"), RiskLevel.CAUTION)
        for i in range(self.risk_combo.count()):
            if self.risk_combo.itemData(i) == item.risk_level:
                self.risk_combo.setCurrentIndex(i)
                break
        form.addRow(t("dlg_corr_risk"), self.risk_combo)

        self.reason_edit = QLineEdit()
        self.reason_edit.setPlaceholderText(t("dlg_corr_placeholder"))
        form.addRow(t("dlg_corr_reason"), self.reason_edit)

        layout.addLayout(form)

        btns = QDialogButtonBox()
        ok_btn = btns.addButton(t("dlg_corr_submit"), QDialogButtonBox.AcceptRole)
        ok_btn.setObjectName("primaryBtn")
        btns.addButton(t("dlg_cancel"), QDialogButtonBox.RejectRole)
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def get_correction(self):
        return (
            self.cat_combo.currentText().strip() or "Unclassified",
            self.risk_combo.currentData(),
            self.reason_edit.text().strip(),
        )


class AuditLogDialog(QDialog):
    """瑞士极简风格清理历史审计日志查看器（读取 data/clean_audit.jsonl）."""

    def __init__(self, log_file: Path, parent=None):
        super().__init__(parent)
        self.setWindowTitle(t("dlg_audit_title"))
        self.resize(840, 480)
        self.setStyleSheet(MINIMAL_WARM_STYLESHEET)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        heading = QLabel(t("dlg_audit_heading"))
        heading.setStyleSheet("font-size: 15px; font-weight: 600; color: #0B0B0C;")
        layout.addWidget(heading)

        rows = []
        if log_file.exists():
            for line in reversed(log_file.read_text(encoding="utf-8").splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    ts = entry.get("timestamp", "")
                    for r in entry.get("results", []):
                        rows.append((ts, r))
                except Exception:
                    continue

        if not rows:
            empty = QLabel(t("dlg_audit_empty"))
            empty.setStyleSheet("color: #787873; padding: 24px 0;")
            layout.addWidget(empty, stretch=1)
        else:
            table = QTableWidget(len(rows), 5)
            table.setHorizontalHeaderLabels(
                [
                    t("dlg_audit_col_time"),
                    t("dlg_audit_col_status"),
                    t("dlg_audit_col_size"),
                    t("dlg_audit_col_path"),
                    t("dlg_audit_col_note"),
                ]
            )
            table.setShowGrid(False)
            table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            table.setSelectionBehavior(QAbstractItemView.SelectRows)
            table.verticalHeader().setVisible(False)
            hdr = table.horizontalHeader()
            hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
            hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
            hdr.setSectionResizeMode(2, QHeaderView.ResizeToContents)
            hdr.setSectionResizeMode(3, QHeaderView.Stretch)
            hdr.setSectionResizeMode(4, QHeaderView.Interactive)
            table.setColumnWidth(4, 180)

            for idx, (ts, r) in enumerate(rows):
                ts_item = QTableWidgetItem(ts)
                ts_item.setFont(QFont("Consolas", 9))
                table.setItem(idx, 0, ts_item)

                ok = bool(r.get("success", False))
                st_item = QTableWidgetItem(t("dlg_audit_ok") if ok else t("dlg_audit_fail"))
                st_item.setForeground(QColor("#0F6B43" if ok else "#B42318"))
                table.setItem(idx, 1, st_item)

                sz_item = QTableWidgetItem(format_size(int(r.get("size_bytes", 0))))
                sz_item.setFont(QFont("Consolas", 9))
                sz_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                table.setItem(idx, 2, sz_item)

                table.setItem(idx, 3, QTableWidgetItem(str(r.get("path", ""))))
                table.setItem(idx, 4, QTableWidgetItem(str(r.get("message", ""))))

            layout.addWidget(table, stretch=1)

        btns = QDialogButtonBox()
        close_btn = btns.addButton(t("dlg_audit_close"), QDialogButtonBox.AcceptRole)
        close_btn.setObjectName("primaryBtn")
        btns.accepted.connect(self.accept)
        layout.addWidget(btns)
