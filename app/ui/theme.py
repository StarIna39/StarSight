"""临床极简（Clinical Minimalism）× 瑞士国际主义排版（Swiss Typography）设计系统."""

from PySide6.QtWidgets import QWidget

from app.models import RiskLevel

# 临床高对比克制信号色板
RISK_COLORS = {
    RiskLevel.SAFE: "#0F6B43",         # 临床深松绿（安全可删）
    RiskLevel.RECOMMENDED: "#C8700A",  # 国际暖琥珀信号色（建议清理/迁移）
    RiskLevel.CAUTION: "#52524E",      # 中性瑞士灰（谨慎确认）
    RiskLevel.PROTECTED: "#B42318",    # 警示朱红（系统保护）
}


def apply_soft_shadow(widget: QWidget, *args, **kwargs) -> None:
    """临床极简风格严格禁用模糊投影，仅依靠 1px 建筑网格线构建秩序."""
    widget.setGraphicsEffect(None)


MINIMAL_WARM_STYLESHEET = """
/* ===== 全局画布：手术纯白，零装饰 ===== */
QMainWindow, QDialog {
    background-color: #FFFFFF;
    color: #0B0B0C;
    font-family: "Microsoft YaHei UI", "Segoe UI", "Helvetica Neue", sans-serif;
    font-size: 13px;
}

QWidget {
    color: #0B0B0C;
}

QLabel {
    color: #0B0B0C;
    background: transparent;
}

/* ===== 精密按钮：锐利 2px 直角 + 1px 细黑/细灰框 ===== */
QPushButton {
    background-color: #FFFFFF;
    color: #18181A;
    border: 1px solid #D4D4D0;
    border-radius: 2px;
    padding: 6px 14px;
    font-size: 12px;
    font-weight: 500;
}
QPushButton:hover {
    background-color: #F5F5F3;
    border-color: #0B0B0C;
    color: #0B0B0C;
}
QPushButton:pressed {
    background-color: #EAEAE6;
}
QPushButton:disabled {
    background-color: #FAFAFA;
    color: #B4B4AF;
    border-color: #EAEAE6;
}

/* ===== 主操作按钮：瑞士纯黑高对比方块 ===== */
QPushButton#primaryBtn {
    background-color: #0B0B0C;
    color: #FFFFFF;
    border: 1px solid #0B0B0C;
    border-radius: 2px;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.8px;
    padding: 7px 18px;
}
QPushButton#primaryBtn:hover {
    background-color: #2A2A2D;
    border-color: #2A2A2D;
}
QPushButton#primaryBtn:disabled {
    background-color: #D4D4D0;
    border-color: #D4D4D0;
    color: #FFFFFF;
}

/* ===== 临床暖琥珀信号按钮（仅用于关键提示操作） ===== */
QPushButton#warmGlowBtn {
    background-color: #C8700A;
    color: #FFFFFF;
    border: 1px solid #C8700A;
    border-radius: 2px;
    font-size: 12px;
    font-weight: 600;
    padding: 6px 16px;
}
QPushButton#warmGlowBtn:hover {
    background-color: #A85B06;
    border-color: #A85B06;
}
QPushButton#warmGlowBtn:disabled {
    background-color: #E5E5E3;
    border-color: #E5E5E3;
    color: #A1A19C;
}

/* ===== 清理执行按钮：纯黑，悬停转为警示朱红 ===== */
QPushButton#dangerBtn {
    background-color: #0B0B0C;
    color: #FFFFFF;
    border: 1px solid #0B0B0C;
    border-radius: 2px;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.5px;
    padding: 7px 18px;
}
QPushButton#dangerBtn:hover {
    background-color: #B42318;
    border-color: #B42318;
}
QPushButton#dangerBtn:disabled {
    background-color: #E5E5E3;
    border-color: #E5E5E3;
    color: #A1A19C;
}

/* ===== 瑞士底线筛选标签（Underline Tabs，无气泡无底框） ===== */
QPushButton[filterPill="true"] {
    background-color: transparent;
    color: #787873;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0px;
    padding: 9px 14px 7px 14px;
    font-size: 12px;
    font-weight: 500;
}
QPushButton[filterPill="true"]:hover {
    color: #0B0B0C;
    background-color: transparent;
}
QPushButton[filterPill="true"]:checked {
    color: #0B0B0C;
    border-bottom: 2px solid #0B0B0C;
    font-weight: 700;
}

/* ===== 精密输入控件 ===== */
QComboBox, QSpinBox, QLineEdit {
    background-color: #FFFFFF;
    color: #0B0B0C;
    border: 1px solid #D4D4D0;
    border-radius: 2px;
    padding: 5px 10px;
    font-family: "Consolas", "Microsoft YaHei UI", monospace;
    font-size: 12px;
}
QComboBox:hover, QSpinBox:hover, QLineEdit:hover {
    border-color: #8C8C88;
}
QComboBox:focus, QSpinBox:focus, QLineEdit:focus {
    border-color: #0B0B0C;
}
QComboBox::drop-down {
    border: none;
    width: 22px;
}
QComboBox QAbstractItemView {
    background-color: #FFFFFF;
    color: #0B0B0C;
    border: 1px solid #0B0B0C;
    selection-background-color: #0B0B0C;
    selection-color: #FFFFFF;
}

/* ===== 建筑网格分割线容器 ===== */
QFrame#mastheadBar, QFrame#commandStrip, QFrame#tabStrip {
    background-color: #FFFFFF;
    border: none;
    border-bottom: 1px solid #E5E5E3;
}

QFrame#dockStrip {
    background-color: #F9F9F8;
    border: none;
    border-top: 1px solid #E5E5E3;
}

/* ===== 临床暖琥珀高亮提示条（管理员授权 / 系统提示） ===== */
QFrame#warmBanner {
    background-color: #FFFBF2;
    border: none;
    border-bottom: 1px solid #E8C988;
    border-left: 3px solid #C8700A;
}

QFrame#highlightStatusBar {
    background-color: #FFFBF2;
    border: none;
    border-top: 1px solid #E8C988;
    border-left: 3px solid #C8700A;
}

/* ===== 瑞士表格：零外框、极细水平基准线、等宽数字对齐 ===== */
QTableWidget {
    background-color: #FFFFFF;
    alternate-background-color: #FCFCFB;
    color: #0B0B0C;
    border: none;
    gridline-color: transparent;
    outline: 0;
    selection-background-color: #FFF6E0;
    selection-color: #0B0B0C;
}
QTableWidget::item {
    padding: 6px 12px;
    border-bottom: 1px solid #F0F0EC;
}
QTableWidget::item:selected {
    background-color: #FFF6E0;
    color: #0B0B0C;
}
QHeaderView::section {
    background-color: #F9F9F8;
    color: #787873;
    padding: 9px 12px;
    border: none;
    border-bottom: 1px solid #E5E5E3;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.6px;
}

/* ===== 右侧诊断与目录树面板 ===== */
QFrame#rightPanel {
    background-color: #FFFFFF;
    border: none;
    border-left: 1px solid #E5E5E3;
}
QFrame#sectionDivider {
    background-color: #E5E5E3;
    max-height: 1px;
    min-height: 1px;
}

QTextEdit, QListWidget, QTreeWidget {
    background-color: #FFFFFF;
    color: #0B0B0C;
    border: 1px solid #E5E5E3;
    border-radius: 0px;
    padding: 4px;
    outline: 0;
}
QTreeWidget {
    border: none;
}
QTreeWidget::item {
    padding: 5px 6px;
    border-bottom: 1px solid #F3F3F0;
}
QTreeWidget::item:selected {
    background-color: #FFF6E0;
    color: #0B0B0C;
}
QListWidget::item {
    padding: 6px 8px;
    border-bottom: 1px solid #F0F0EC;
}
QListWidget::item:selected {
    background-color: #FFF6E0;
    color: #0B0B0C;
}

/* ===== 2px 精密暖琥珀进度线 ===== */
QProgressBar {
    background-color: #EFEFED;
    border: none;
    border-radius: 0px;
    max-height: 2px;
    min-height: 2px;
}
QProgressBar::chunk {
    background-color: #C8700A;
}

/* ===== 1px 瑞士网格分割柄与极细滚动条 ===== */
QSplitter::handle {
    background-color: #E5E5E3;
    width: 1px;
    height: 1px;
}
QScrollBar:vertical {
    background: #FFFFFF;
    width: 6px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: #D4D4D0;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover {
    background: #8C8C88;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
"""
