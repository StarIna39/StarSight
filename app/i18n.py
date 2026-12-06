"""Lightweight i18n module supporting English (default) and Simplified Chinese."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict

from app.models import RiskLevel

SUPPORTED_LANGUAGES = ("en", "zh")
DEFAULT_LANGUAGE = "en"

_TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "en": {
        "window_title": "STARSIGHT · Local AI Storage Diagnostic",
        "brand_kicker": "00 / LOCAL STORAGE DIAGNOSTIC",
        "priv_admin": "PRIV · ADMIN",
        "priv_standard": "PRIV · STANDARD",
        "model_ready": "MODEL · {name}",
        "model_unconfigured": "MODEL · UNCONFIGURED",
        "target_label": "TARGET",
        "choose_folder": "Browse Folder",
        "min_threshold": "MIN THRESHOLD (MB)",
        "settings_btn": "Settings",
        "audit_btn": "Audit Log",
        "run_scan": "Run Smart Scan",
        "cancel_btn": "Cancel",
        "search_placeholder": "Filter name / category / path…",
        "status_cancelling": "Cancelling current operation…",
        "dlg_audit_title": "Cleanup Audit Log",
        "dlg_audit_heading": "Cleanup History (Moved to Windows Recycle Bin)",
        "dlg_audit_empty": "No cleanup records yet.",
        "dlg_audit_col_time": "Timestamp",
        "dlg_audit_col_status": "Result",
        "dlg_audit_col_size": "Size",
        "dlg_audit_col_path": "Path",
        "dlg_audit_col_note": "Note",
        "dlg_audit_ok": "OK",
        "dlg_audit_fail": "SKIPPED",
        "dlg_audit_close": "Close",
        "dlg_dl_btn": "Download Lite Model (1.5B · ~1.0 GB)",
        "dlg_dl_downloading": "Downloading model… {pct}% ({done:.1f} / {total:.1f} MB)",
        "dlg_dl_done": "Model downloaded and selected: {name}",
        "dlg_dl_fail": "Download failed: {err}",
        "elevation_tag": "ELEVATION",
        "elevate_btn": "Authorize Read-Only Admin Scan",
        "admin_banner_msg": "{count} protected system directories were skipped due to permissions. Authorize a one-time read-only admin scan to inspect them.",
        "filter_all": "All",
        "filter_safe": "Safe",
        "filter_recommended": "Recommended",
        "filter_caution": "Caution",
        "filter_protected": "Protected",
        "summary_ready": "READY // Select a drive and click Run Smart Scan",
        "summary_done": "{mode} · {elapsed:.1f}s · {files:,} files · Top {items} items",
        "mode_admin": "ADMIN SCAN",
        "mode_standard": "STANDARD",
        "col_sel": "SEL",
        "col_name": "Name",
        "col_size": "Size",
        "col_category": "Category",
        "col_status": "Status",
        "col_path": "Path",
        "locked_text": "LOCKED",
        "analyzing_short": "Analyzing…",
        "unclassified_short": "Unclassified",
        "no_model_reason": "No local AI model is configured yet, so this folder has not been analyzed by AI.",
        "no_model_action": "Open Settings (top right) → click \"Download Lite Model (1.5B · ~1.0 GB)\" to enable offline AI analysis.",
        "section_detail": "02 · DIAGNOSTIC ADVISORY",
        "detail_placeholder": "Select any item on the left to inspect its purpose and recommendation.",
        "btn_locate": "Locate in Explorer",
        "btn_keep": "Keep Permanently",
        "btn_unkeep": "Remove Keep Lock",
        "btn_correct": "Report Correction",
        "section_tree": "03 · HIERARCHY BREAKDOWN",
        "tree_hint_default": "Click a folder to expand · Right-click for single-item AI analysis",
        "tree_col_name": "Name",
        "tree_col_pct": "Share",
        "tree_col_size": "Size",
        "tree_col_files": "Files",
        "tree_single_file": "Selected item is a single file",
        "tree_scanning": "Measuring contents of \"{name}\"…",
        "tree_loading": "Scanning subfolders and file sizes…",
        "tree_empty": "Directory is empty or unreadable",
        "tree_loaded": "Showing top {count} items ({total}) · Double-click to locate / Right-click to inspect",
        "tree_expanding": "Expanding…",
        "tree_empty_node": "(Empty)",
        "ctx_ai_analyze": "AI Analyze This Item (What is it / Safe to delete?)",
        "ctx_locate": "Locate in Explorer",
        "ctx_trash": "Move This Item to Recycle Bin",
        "signal_tag": "SIGNAL",
        "status_ready": "Ready · Local AI classifies items automatically during scan. Right-click any sub-item in the tree for granular analysis. You always make the final decision.",
        "btn_select_safe": "Select All Safe",
        "btn_clear_sel": "Clear Selection",
        "selected_summary": "SELECTED · {count} items · {size}",
        "btn_trash": "Move Selected to Recycle Bin",
        "status_scanning": "Scanning {target} ...",
        "status_scan_no_model": "Scan complete ({pending} items unclassified) — open Settings → Download Lite Model (1.5B · ~1.0 GB) to enable local AI.",
        "status_scan_all_done": "Scan and classification complete. Review recommendations and select items manually.",
        "status_ai_running": "Running local AI classification on {count} directories...",
        "status_ai_done": "Smart scan & local AI classification complete ({count} items evaluated). Final decision is yours.",
        "status_elevate_cancel": "Admin authorization cancelled. Remaining in standard mode.",
        "status_elevate_wait": "Waiting for Windows UAC approval to run read-only deep scan...",
        "status_settings_saved": "Settings saved.",
        "status_subitem_analyzing": "Analyzing sub-item: {name} ...",
        "status_subitem_done": "Analysis complete: \"{name}\" → {category} · {risk}",
        "status_kept": "Saved \"{name}\" to Keep Permanently list.",
        "status_unkept": "Removed permanent keep lock from \"{name}\".",
        "status_cleaning": "Safely moving {count} items to Windows Recycle Bin...",
        "status_cleaned": "Cleanup finished: freed approx. {size} (logged to data/clean_audit.jsonl).",
        "status_subitem_trashed": "Moved \"{name}\" to Windows Recycle Bin (freed {size}).",
        "status_reviewing_fb": "Reviewing your correction for \"{name}\" with rules & local model…",
        "msg_invalid_path_title": "Invalid Path",
        "msg_invalid_path_body": "Directory does not exist: {target}",
        "msg_notice": "Notice",
        "msg_redline_title": "Protected System Red-Line",
        "msg_redline_body": "This path is a protected OS red-line and cannot be deleted:\n{path}\n\nReason: {reason}",
        "msg_remove_failed": "Could Not Remove",
        "msg_clean_result_title": "Cleanup Summary",
        "msg_clean_result_ok": "Cleanup complete: moved {ok} items to Recycle Bin, freed approx. {size}.",
        "msg_clean_result_fail": "\n\n{fail} items could not be removed:\n{details}",
        "msg_fb_ok_title": "Correction Accepted & Saved",
        "msg_fb_reject_title": "Correction Rejected",
        "detail_size": "SIZE",
        "detail_files": "FILES",
        "detail_category": "CATEGORY",
        "detail_status": "STATUS",
        "detail_diagnosis": "DIAGNOSIS",
        "detail_advisory": "ADVISORY",
        "detail_modified": "MODIFIED",
        "detail_ext": "EXT",
        "detail_samples": "SAMPLES",
        "detail_pending_reason": "Analyzing directory purpose and cleanup risk with local AI…",
        "detail_pending_action": "Please wait or inspect the folder manually.",
        "detail_none": "None",
        "detail_unknown": "Unknown",
        "subitem_badge": "SUB-ITEM",
        # Dialogs
        "dlg_settings_title": "Settings · Language & Local AI Engine",
        "dlg_settings_heading": "Application & Local Engine Settings",
        "dlg_settings_tip": "All file paths are processed 100% offline via the bundled llama.cpp engine (no Ollama needed). GPU layers = 99 offloads the full model to VRAM.",
        "dlg_lang_label": "Interface Language:",
        "dlg_exe_label": "Engine (llama-server.exe):",
        "dlg_model_label": "Local Model (.gguf):",
        "dlg_gpu_label": "GPU Offload Layers (-ngl):",
        "dlg_ctx_label": "Context Window (-c):",
        "dlg_browse": "Browse",
        "dlg_save": "Save",
        "dlg_cancel": "Cancel",
        "dlg_admin_title": "Request Administrator Permission (Read-Only Scan)",
        "dlg_admin_heading": "Authorize Administrator access to inspect protected system directories?",
        "dlg_admin_desc": (
            "• Some Windows protected directories were skipped during the standard scan.\n"
            "• Clicking Authorize will open the official Windows UAC prompt.\n"
            "• The elevated helper performs a READ-ONLY scan and exits immediately — it never deletes anything.\n"
            "• You retain 100% final control over every deletion."
        ),
        "dlg_admin_list": "Restricted directories sample ({count} total):",
        "dlg_admin_agree": "Authorize Read-Only Admin Scan",
        "dlg_admin_cancel": "Keep Standard Mode",
        "dlg_del_title": "Final Confirmation · Move to Recycle Bin",
        "dlg_del_heading": "Move {count} selected items ({size}) to Windows Recycle Bin?",
        "dlg_del_note": "NOTE / Safety net: Items are moved to Recycle Bin (not shredded) and can be restored anytime.",
        "dlg_del_confirm": "Confirm Move to Recycle Bin",
        "dlg_corr_title": "Submit Classification Correction (Model Reviewed)",
        "dlg_corr_heading": "Item: {name}",
        "dlg_corr_note": "Anti-poisoning guard: Your correction is checked by deterministic rules and independently reviewed by the local model before being saved to data/train_feedback.jsonl.",
        "dlg_corr_cat": "Correct Category:",
        "dlg_corr_risk": "Correct Risk Level:",
        "dlg_corr_reason": "Optional Note:",
        "dlg_corr_placeholder": "e.g., This is an installed app binary directory, not cache",
        "dlg_corr_submit": "Submit for Review",
        "risk_opt_safe": "Safe to Clean (pure cache / temp)",
        "risk_opt_recommended": "Recommended (clean or migrate)",
        "risk_opt_caution": "Caution (app binary / personal data / keep)",
    },
    "zh": {
        "window_title": "STARSIGHT · 本地 AI 存储透视与安全清理",
        "brand_kicker": "00 / 本地存储智能诊断",
        "priv_admin": "权限 · 管理员",
        "priv_standard": "权限 · 普通模式",
        "model_ready": "模型 · {name}",
        "model_unconfigured": "模型 · 未配置",
        "target_label": "目标位置",
        "choose_folder": "选择目录",
        "min_threshold": "最小阈值 (MB)",
        "settings_btn": "设置",
        "audit_btn": "清理日志",
        "run_scan": "开始智能扫描",
        "cancel_btn": "取消",
        "search_placeholder": "搜索名称 / 类别 / 路径…",
        "status_cancelling": "正在取消当前操作…",
        "dlg_audit_title": "清理历史审计日志",
        "dlg_audit_heading": "历史清理记录（所有项目均已安全移入 Windows 回收站）",
        "dlg_audit_empty": "暂无清理记录。",
        "dlg_audit_col_time": "时间",
        "dlg_audit_col_status": "结果",
        "dlg_audit_col_size": "体积",
        "dlg_audit_col_path": "路径",
        "dlg_audit_col_note": "说明",
        "dlg_audit_ok": "成功",
        "dlg_audit_fail": "跳过/拦截",
        "dlg_audit_close": "关闭",
        "dlg_dl_btn": "一键下载轻量模型 (1.5B · ~1.0 GB)",
        "dlg_dl_downloading": "正在下载模型… {pct}% ({done:.1f} / {total:.1f} MB)",
        "dlg_dl_done": "模型下载完成并已自动选中：{name}",
        "dlg_dl_fail": "下载失败：{err}",
        "elevation_tag": "权限提升",
        "elevate_btn": "授权管理员只读深度扫描",
        "admin_banner_msg": "检测到 {count} 个系统受保护目录因权限不足跳过。可授权一次只读管理员深度扫描查看完整占用。",
        "filter_all": "全部",
        "filter_safe": "安全可删",
        "filter_recommended": "建议清理 / 迁移",
        "filter_caution": "谨慎确认",
        "filter_protected": "系统保护",
        "summary_ready": "READY // 选择目标磁盘并点击「开始智能扫描」",
        "summary_done": "{mode} · {elapsed:.1f}s · {files:,} 文件 · Top {items} 大项",
        "mode_admin": "管理员深度扫描",
        "mode_standard": "普通权限",
        "col_sel": "选择",
        "col_name": "名称",
        "col_size": "大小",
        "col_category": "类别",
        "col_status": "建议等级",
        "col_path": "路径",
        "locked_text": "锁定",
        "analyzing_short": "分析中…",
        "unclassified_short": "未分类",
        "no_model_reason": "尚未配置本地 AI 模型，因此暂未对该目录进行智能分析。",
        "no_model_action": "请点击右上角「设置」→「一键下载轻量模型 (1.5B · ~1.0 GB)」即可启用离线 AI 分析。",
        "section_detail": "02 · 诊断建议 / DIAGNOSTIC ADVISORY",
        "detail_placeholder": "点击左侧任意项目，查看用途诊断与建议操作。",
        "btn_locate": "定位文件夹",
        "btn_keep": "设为永久保留",
        "btn_unkeep": "取消永久保留",
        "btn_correct": "纠错入库",
        "section_tree": "03 · 目录内容透视 / HIERARCHY",
        "tree_hint_default": "点击左侧文件夹展开 · 右键可单项 AI 分析",
        "tree_col_name": "名称",
        "tree_col_pct": "占比",
        "tree_col_size": "大小",
        "tree_col_files": "文件数",
        "tree_single_file": "当前选中的是单个文件",
        "tree_scanning": "正在统计「{name}」内部占用…",
        "tree_loading": "正在扫描子目录与文件大小…",
        "tree_empty": "该目录为空或暂无可读取项",
        "tree_loaded": "共展示前 {count} 项（合计 {total}）· 双击定位 / 右键细分分析",
        "tree_expanding": "正在展开…",
        "tree_empty_node": "(空目录)",
        "ctx_ai_analyze": "✦ AI 分析此项（这是什么 / 能否删除）",
        "ctx_locate": "在资源管理器中定位",
        "ctx_trash": "将此项移入 Windows 回收站",
        "signal_tag": "提示",
        "status_ready": "就绪 · 扫描时自动同步完成本地 AI 分类，右键目录树子项可细分分析，最终删除权完全归你。",
        "btn_select_safe": "勾选全部“安全可删”",
        "btn_clear_sel": "清空勾选",
        "selected_summary": "已选 · {count} 项 · {size}",
        "btn_trash": "移入回收站清理所选",
        "status_scanning": "正在扫描 {target} ...",
        "status_scan_no_model": "扫描完成（{pending} 项未分类）— 请点击右上角「设置」→「一键下载轻量模型」以启用本地 AI。",
        "status_scan_all_done": "智能扫描与分类已全部完成，请查看下方建议并自主勾选。",
        "status_ai_running": "正在调用本地大模型智能分类 {count} 个目录...",
        "status_ai_done": "智能扫描与本地 AI 分类已全部完成（共评估 {count} 个未知目录），请自主决定清理项。",
        "status_elevate_cancel": "已取消管理员授权，继续保持普通权限。",
        "status_elevate_wait": "正在等待 Windows UAC 管理员授权并执行只读深度扫描...",
        "status_settings_saved": "设置已保存。",
        "status_subitem_analyzing": "正在细分分析：{name} ...",
        "status_subitem_done": "细分分析完成：「{name}」→ {category} · {risk}",
        "status_kept": "已记住将「{name}」设为永久保留，后续扫描自动跳过删除。",
        "status_unkept": "已取消「{name}」的永久保留锁定。",
        "status_cleaning": "正在将 {count} 个项目安全移入 Windows 回收站...",
        "status_cleaned": "清理完成，释放约 {size}（已记录至 data/clean_audit.jsonl）。",
        "status_subitem_trashed": "已将「{name}」安全移入 Windows 回收站（释放 {size}）。",
        "status_reviewing_fb": "正在由规则与本地模型复核对「{name}」的纠错是否合理…",
        "msg_invalid_path_title": "路径无效",
        "msg_invalid_path_body": "目录不存在：{target}",
        "msg_notice": "提示",
        "msg_redline_title": "系统保护红线",
        "msg_redline_body": "该路径属于系统核心保护项，禁止删除：\n{path}\n\n原因：{reason}",
        "msg_remove_failed": "未能移除",
        "msg_clean_result_title": "清理结果",
        "msg_clean_result_ok": "清理完成：成功移入回收站 {ok} 项，释放约 {size}。",
        "msg_clean_result_fail": "\n\n有 {fail} 项未能移除：\n{details}",
        "msg_fb_ok_title": "纠错已采纳并入库",
        "msg_fb_reject_title": "纠错未通过合理性复核",
        "detail_size": "空间",
        "detail_files": "文件数",
        "detail_category": "类别",
        "detail_status": "建议",
        "detail_diagnosis": "用途与风险诊断",
        "detail_advisory": "建议操作",
        "detail_modified": "修改时间",
        "detail_ext": "主要后缀",
        "detail_samples": "抽样文件",
        "detail_pending_reason": "正在由本地模型分析该目录用途与清理风险…",
        "detail_pending_action": "请稍候或打开文件夹人工确认。",
        "detail_none": "无",
        "detail_unknown": "未知",
        "subitem_badge": "子项细分",
        # Dialogs
        "dlg_settings_title": "设置 · 语言与本地 AI 引擎",
        "dlg_settings_heading": "软件语言与本地推理引擎设置",
        "dlg_settings_tip": "所有文件信息均通过内置 llama.cpp 引擎 100% 离线处理（无需 Ollama）。GPU 卸载层数设为 99 可将模型全部载入显存极速推理。",
        "dlg_lang_label": "界面语言：",
        "dlg_exe_label": "推理引擎 (llama-server.exe)：",
        "dlg_model_label": "本地模型 (.gguf)：",
        "dlg_gpu_label": "GPU 卸载层数 (-ngl)：",
        "dlg_ctx_label": "上下文长度 (-c)：",
        "dlg_browse": "浏览",
        "dlg_save": "保存设置",
        "dlg_cancel": "取消",
        "dlg_admin_title": "请求管理员权限（仅只读扫描）",
        "dlg_admin_heading": "是否授权管理员权限以读取受保护的系统目录？",
        "dlg_admin_desc": (
            "• 普通扫描中有部分 Windows 受保护目录因权限不足未能完整读取。\n"
            "• 点击「同意并授权」后，将弹出 Windows 官方 UAC 授权确认窗口。\n"
            "• 提权进程仅执行只读扫描，绝不会修改或删除任何文件，扫完即自动退出。\n"
            "• 最终是否清理仍完全由你逐项决定。"
        ),
        "dlg_admin_list": "受限目录示例（共 {count} 处）：",
        "dlg_admin_agree": "同意并请求管理员授权",
        "dlg_admin_cancel": "暂不授权",
        "dlg_del_title": "最终确认 · 移入 Windows 回收站",
        "dlg_del_heading": "即将把 {count} 个项目（共 {size}）移入 Windows 回收站",
        "dlg_del_note": "NOTE / 安全兜底：移入回收站而非永久粉碎，如误删可随时在系统回收站还原。",
        "dlg_del_confirm": "确认移入回收站",
        "dlg_corr_title": "提交分类纠错（需模型合理性复核）",
        "dlg_corr_heading": "纠错对象：{name}",
        "dlg_corr_note": "防脏数据保护：提交后将先过系统事实规则，再由本地模型独立判断你的纠错是否与该目录特征相符；仅复核通过的合理纠错才会写入 data/train_feedback.jsonl。",
        "dlg_corr_cat": "正确类别：",
        "dlg_corr_risk": "正确建议等级：",
        "dlg_corr_reason": "补充说明：",
        "dlg_corr_placeholder": "可选：简述原因，例如“这是软件主程序目录，不是缓存”",
        "dlg_corr_submit": "提交并由模型复核",
        "risk_opt_safe": "安全可删（纯垃圾/缓存）",
        "risk_opt_recommended": "建议清理/迁移",
        "risk_opt_caution": "谨慎确认（程序本体/个人数据/保留）",
    },
}

_RISK_LABELS: Dict[str, Dict[RiskLevel, str]] = {
    "en": {
        RiskLevel.SAFE: "Safe",
        RiskLevel.RECOMMENDED: "Recommended",
        RiskLevel.CAUTION: "Caution",
        RiskLevel.PROTECTED: "Protected",
    },
    "zh": {
        RiskLevel.SAFE: "安全可删",
        RiskLevel.RECOMMENDED: "建议清理/迁移",
        RiskLevel.CAUTION: "谨慎确认",
        RiskLevel.PROTECTED: "系统保护(禁删)",
    },
}

_current_lang: str = DEFAULT_LANGUAGE
_settings_path: Path | None = None


def init_language(settings_file: Path) -> str:
    """从 data/app_settings.json 加载语言设置，默认英文 ('en')."""
    global _current_lang, _settings_path
    _settings_path = settings_file
    if settings_file.exists():
        try:
            data = json.loads(settings_file.read_text(encoding="utf-8"))
            lang = str(data.get("language", DEFAULT_LANGUAGE)).lower()
            if lang in SUPPORTED_LANGUAGES:
                _current_lang = lang
                return _current_lang
        except Exception:
            pass
    _current_lang = DEFAULT_LANGUAGE
    return _current_lang


def get_language() -> str:
    return _current_lang


def set_language(lang: str) -> None:
    global _current_lang
    if lang not in SUPPORTED_LANGUAGES:
        lang = DEFAULT_LANGUAGE
    _current_lang = lang
    if _settings_path is not None:
        _settings_path.parent.mkdir(parents=True, exist_ok=True)
        data = {}
        if _settings_path.exists():
            try:
                data = json.loads(_settings_path.read_text(encoding="utf-8"))
            except Exception:
                data = {}
        data["language"] = lang
        _settings_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


def t(key: str, **kwargs) -> str:
    table = _TRANSLATIONS.get(_current_lang, _TRANSLATIONS[DEFAULT_LANGUAGE])
    text = table.get(key) or _TRANSLATIONS[DEFAULT_LANGUAGE].get(key, key)
    if kwargs:
        try:
            return text.format(**kwargs)
        except Exception:
            return text
    return text


def risk_label(level: RiskLevel, lang: str | None = None) -> str:
    use_lang = lang or _current_lang
    return _RISK_LABELS.get(use_lang, _RISK_LABELS[DEFAULT_LANGUAGE])[level]
