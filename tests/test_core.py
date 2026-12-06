from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from app.cleaner import SafeCleaner
from app.feedback import FeedbackVerifier
from app.llm_analyzer import LLMAnalysisCache, LocalLLMAnalyzer, _extract_json_array
from app.llm_engine import LocalLLMEngine
from app.models import AnalysisSource, RiskLevel, ScanItem
from app.rules import RulesEngine, UserMemoryStore, is_hard_protected
from app.scanner import inspect_single_path, list_folder_children, scan_disk


class TestSmartDiskCore(unittest.TestCase):
    def test_hard_protected_redlines(self):
        for dangerous in [
            "C:\\",
            "C:\\Windows\\System32",
            "C:\\Windows\\System32\\drivers\\etc",
            "C:\\Windows\\System32\\config",
            "C:\\Windows\\WinSxS\\amd64_test",
            "C:\\Windows\\SystemApps",
            "C:\\Windows\\SystemApps\\Microsoft.Windows.Search_cw5n1h2txyewy",
            "C:\\Windows\\SystemResources",
            "C:\\Windows\\IME",
            "C:\\Windows\\Speech_OneCore",
            "C:\\Users\\All Users",
            "C:\\Documents and Settings",
            "C:\\Users\\STARINA",
            "C:\\Users\\STARINA\\Documents",
            "C:\\Users\\STARINA\\Desktop",
            "C:\\Users\\STARINA\\Pictures",
            "C:\\pagefile.sys",
        ]:
            protected, reason = is_hard_protected(dangerous)
            self.assertTrue(protected, f"Expected protected: {dangerous}")
            self.assertTrue(len(reason) > 0)

        # Normal user temp and subfolder inside Documents should NOT be hard protected
        protected, _ = is_hard_protected("C:\\Users\\STARINA\\AppData\\Local\\Temp\\foo")
        self.assertFalse(protected)
        protected_sub, _ = is_hard_protected("C:\\Users\\STARINA\\Documents\\WeChat Files")
        self.assertFalse(protected_sub)

    def test_rules_and_user_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            mem = UserMemoryStore(Path(tmp) / "mem.json")
            engine = RulesEngine(memory_store=mem)

            temp_item = ScanItem(
                path="C:\\Users\\STARINA\\AppData\\Local\\Temp\\junk",
                name="junk",
                is_dir=True,
                size_bytes=200 * 1024 * 1024,
            )
            self.assertTrue(engine.evaluate(temp_item))
            self.assertEqual(temp_item.risk_level, RiskLevel.SAFE)
            self.assertEqual(temp_item.source, AnalysisSource.RULE)

            unknown_path = "D:\\Projects\\MySecretFootage"
            unknown_item = ScanItem(
                path=unknown_path,
                name="MySecretFootage",
                is_dir=True,
                size_bytes=500 * 1024 * 1024,
            )
            self.assertFalse(engine.evaluate(unknown_item))
            self.assertEqual(unknown_item.source, AnalysisSource.PENDING)

            # Mark as permanent keep in user memory
            mem.remember_keep(unknown_path)
            self.assertTrue(engine.evaluate(unknown_item))
            self.assertEqual(unknown_item.risk_level, RiskLevel.PROTECTED)
            self.assertEqual(unknown_item.source, AnalysisSource.MEMORY)
            self.assertTrue(unknown_item.locked_protected)

    def test_cleaner_blocks_redline(self):
        with tempfile.TemporaryDirectory() as tmp:
            cleaner = SafeCleaner(Path(tmp) / "audit.jsonl")
            bad_item = ScanItem(
                path="C:\\Windows\\System32",
                name="System32",
                is_dir=True,
                size_bytes=1024,
                locked_protected=False,  # 即使上游漏标，底层也必须拦截
            )
            results = cleaner.clean_items([bad_item])
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].success)
            self.assertIn("拦截", results[0].message)

    def test_scan_disk_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            big_dir = Path(tmp) / "big_cache"
            big_dir.mkdir()
            (big_dir / "data.bin").write_bytes(b"0" * (2 * 1024 * 1024))
            summary = scan_disk(tmp, min_size_mb=1, top_n=10)
            self.assertEqual(len(summary.items), 1)
            self.assertEqual(summary.items[0].name, "big_cache")
            self.assertGreaterEqual(summary.items[0].size_bytes, 2 * 1024 * 1024)

    def test_treesize_list_folder_children(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub_a = Path(tmp) / "sub_a"
            sub_a.mkdir()
            (sub_a / "a1.bin").write_bytes(b"1" * 3000)
            (sub_a / "a2.bin").write_bytes(b"2" * 1000)
            (Path(tmp) / "small.txt").write_bytes(b"3" * 1000)

            entries, total = list_folder_children(tmp)
            self.assertEqual(total, 5000)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0].name, "sub_a")
            self.assertTrue(entries[0].is_dir)
            self.assertEqual(entries[0].file_count, 2)
            self.assertAlmostEqual(entries[0].percent, 80.0, places=1)
            self.assertEqual(entries[1].name, "small.txt")
            self.assertAlmostEqual(entries[1].percent, 20.0, places=1)

            # 验证单路径按需细分特征提取（支持文件夹与单文件）
            inspected_dir = inspect_single_path(str(sub_a))
            self.assertTrue(inspected_dir.is_dir)
            self.assertEqual(inspected_dir.size_bytes, 4000)
            self.assertEqual(inspected_dir.file_count, 2)

            inspected_file = inspect_single_path(str(Path(tmp) / "small.txt"))
            self.assertFalse(inspected_file.is_dir)
            self.assertEqual(inspected_file.size_bytes, 1000)

    def test_llm_json_extraction(self):
        raw = """<think>let me analyze this folder</think>
```json
[
  {"index": 0, "category": "软件缓存", "risk_level": "safe", "reason": "缓存", "suggested_action": "清理", "confidence": 0.9}
]
```"""
        parsed = _extract_json_array(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["risk_level"], "safe")

    def test_llm_cannot_lock_non_redline_and_cache_is_consistent(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            engine = LocalLLMEngine(base)
            analyzer = LocalLLMAnalyzer(engine, cache_file=base / "llm_cache.json")

            normal_item = ScanItem(
                path="C:\\Users\\STARINA\\AppData\\Local\\SomeApp",
                name="SomeApp",
                is_dir=True,
                size_bytes=200 * 1024 * 1024,
            )
            # 即使模型误返回 protected，非红线目录也绝不锁定，降级为 caution 把决定权留给用户
            analyzer._apply_llm_result(
                normal_item,
                {
                    "category": "软件数据",
                    "risk_level": "protected",
                    "reason": "某软件数据目录",
                    "suggested_action": "不建议删除",
                    "confidence": 0.85,
                },
            )
            self.assertEqual(normal_item.risk_level, RiskLevel.CAUTION)
            self.assertFalse(normal_item.locked_protected)

            # 写入缓存并验证第二次读取 100% 一致
            analyzer.cache.set(normal_item.path, normal_item)
            analyzer.cache.save()

            reloaded = LLMAnalysisCache(base / "llm_cache.json")
            cached = reloaded.get(normal_item.path)
            self.assertIsNotNone(cached)
            self.assertEqual(cached["risk_level"], RiskLevel.CAUTION.value)
            self.assertEqual(cached["category"], "软件数据")

    def test_program_body_guardrail_blocks_cache_misclassification(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            engine = LocalLLMEngine(base)
            analyzer = LocalLLMAnalyzer(engine, cache_file=base / "llm_cache.json")

            bad_llm_out = {
                "category": "软件缓存",
                "risk_level": "recommended",
                "reason": "看起来是缓存",
                "suggested_action": "建议在软件设置中清理缓存或将缓存目录迁移到 D 盘。",
                "confidence": 0.95,
            }

            # 1) 含 .exe / 卸载器的程序目录
            app_item = ScanItem(
                path=r"C:\Users\STARINA\AppData\Local\JianyingPro\Apps",
                name="Apps",
                is_dir=True,
                size_bytes=1_500_000_000,
                exe_count=8,
                dll_count=60,
                has_uninstaller=True,
                exe_samples=["JianyingPro.exe", "uninst.exe"],
            )
            analyzer._apply_llm_result(app_item, bad_llm_out)
            self.assertEqual(app_item.category, "Installed Program")
            self.assertEqual(app_item.risk_level, RiskLevel.CAUTION)

            # 2) 非 Program Files 下的多 DLL 目录（如 D:\dafeiyu, dll=20, exe=0）
            dll_dir = ScanItem(
                path=r"D:\dafeiyu",
                name="dafeiyu",
                is_dir=True,
                size_bytes=800_000_000,
                exe_count=0,
                dll_count=20,
            )
            analyzer._apply_llm_result(dll_dir, bad_llm_out)
            self.assertEqual(dll_dir.category, "Installed Program")
            self.assertEqual(dll_dir.risk_level, RiskLevel.CAUTION)

            # 3) 单文件 .exe（如 antigravity-x64.exe）绝不允许标为缓存或 recommended
            single_exe = ScanItem(
                path=r"D:\tools\antigravity-x64.exe",
                name="antigravity-x64.exe",
                is_dir=False,
                size_bytes=150_000_000,
                exe_count=1,
            )
            analyzer._apply_llm_result(single_exe, bad_llm_out)
            self.assertEqual(single_exe.risk_level, RiskLevel.CAUTION)
            self.assertNotIn("缓存", single_exe.category)

            # 4) 自定义工作区/模型目录（无明确缓存特征）绝不能被 3B 标成 recommended，且消除“迁到 D 盘”复读
            workspace_dir = ScanItem(
                path=r"D:\gimini working space",
                name="gimini working space",
                is_dir=True,
                size_bytes=500_000_000,
            )
            analyzer._apply_llm_result(workspace_dir, bad_llm_out)
            self.assertEqual(workspace_dir.risk_level, RiskLevel.CAUTION)
            self.assertNotIn("D 盘", workspace_dir.suggested_action)
            self.assertLessEqual(workspace_dir.confidence, 0.85)

            # 5) 真正的缓存子目录仍允许 recommended（但 LLM 永不出 safe）
            real_cache = ScanItem(
                path=r"C:\Users\STARINA\AppData\Local\CapCut\User Data\Cache",
                name="Cache",
                is_dir=True,
                size_bytes=2_000_000_000,
            )
            analyzer._apply_llm_result(
                real_cache,
                {
                    "category": "软件缓存",
                    "risk_level": "recommended",
                    "reason": "剪辑渲染缓存",
                    "suggested_action": "建议清理缓存。",
                    "confidence": 0.8,
                },
            )
            self.assertEqual(real_cache.risk_level, RiskLevel.RECOMMENDED)

    def test_cache_version_invalidates_old_v1_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "llm_cache.json"
            # 写入旧版 v1 扁平格式（无 version 字段）
            cache_file.write_text(
                json.dumps(
                    {
                        "d:\\dsh": {
                            "category": "软件缓存",
                            "risk_level": "recommended",
                            "reason": "旧垃圾缓存",
                            "suggested_action": "迁移到 D 盘",
                            "confidence": 0.9,
                        }
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            cache = LLMAnalysisCache(cache_file)
            # 旧版缓存必须自动失效
            self.assertIsNone(cache.get(r"D:\dsh"))

    def test_i18n_defaults_english_and_switches_to_chinese(self):
        from app.i18n import get_language, init_language, risk_label, set_language, t

        with tempfile.TemporaryDirectory() as tmp:
            settings_file = Path(tmp) / "app_settings.json"
            lang = init_language(settings_file)
            self.assertEqual(lang, "en")
            self.assertEqual(t("settings_btn"), "Settings")
            self.assertEqual(risk_label(RiskLevel.SAFE), "Safe")

            set_language("zh")
            self.assertEqual(get_language(), "zh")
            self.assertEqual(t("settings_btn"), "设置")
            self.assertEqual(risk_label(RiskLevel.SAFE), "安全可删")

            # 重新加载持久化配置
            reloaded = init_language(settings_file)
            self.assertEqual(reloaded, "zh")

            # 验证规则引擎双语输出无中英混杂
            engine = RulesEngine()
            temp_item = ScanItem(
                path=r"C:\Users\STARINA\AppData\Local\Temp\junk",
                name="junk",
                is_dir=True,
                size_bytes=100 * 1024 * 1024,
            )
            set_language("en")
            engine.evaluate(temp_item)
            self.assertEqual(temp_item.category, "System / App Temp Files")
            self.assertIn("Temporary files", temp_item.reason)

            set_language("zh")
            engine.evaluate(temp_item)
            self.assertEqual(temp_item.category, "系统/应用临时文件")
            # 恢复默认英文
            set_language("en")

    def test_feedback_verifier_rejects_unreasonable_corrections(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            engine = LocalLLMEngine(base)
            verifier = FeedbackVerifier(engine, base / "train_feedback.jsonl")

            # 1. 用户试图把含 .exe 的软件程序强行纠错为“软件缓存 / safe” -> 必须拒绝
            prog_item = ScanItem(
                path=r"C:\Program Files\MyEditor",
                name="MyEditor",
                is_dir=True,
                size_bytes=500_000_000,
                exe_count=3,
                has_uninstaller=True,
            )
            res = verifier.rule_precheck(prog_item, "软件缓存", RiskLevel.SAFE)
            self.assertIsNotNone(res)
            self.assertFalse(res.accepted)

            # 2. 用户试图把个人文档强行纠错为 safe -> 必须拒绝
            doc_item = ScanItem(
                path=r"C:\Users\STARINA\Documents\论文",
                name="论文",
                is_dir=True,
                size_bytes=100_000_000,
            )
            res2 = verifier.rule_precheck(doc_item, "临时文件", RiskLevel.SAFE)
            self.assertIsNotNone(res2)
            self.assertFalse(res2.accepted)

            # 3. 合理纠错（纠正为软件安装程序 / caution）-> 通过第一关进入模型复核
            res3 = verifier.rule_precheck(prog_item, "软件安装程序", RiskLevel.CAUTION)
            self.assertIsNone(res3)

    def test_distilled_dataset_integrity(self):
        ds_file = Path(__file__).resolve().parent.parent / "training" / "dataset_distilled.jsonl"
        self.assertTrue(ds_file.exists())
        lines = [ln for ln in ds_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1200)
        sample = json.loads(lines[0])
        self.assertEqual(len(sample["messages"]), 3)
        assistant_json = json.loads(sample["messages"][2]["content"])
        self.assertIsInstance(assistant_json, list)
        self.assertIn("risk_level", assistant_json[0])

    def test_gui_modules_importable(self):
        from app.ui.dialogs import AdminConsentDialog, DeleteConfirmDialog, LLMEngineDialog
        from app.ui.main_window import MainWindow
        from app.ui.workers import CleanWorker, ElevatedScanWorker, LLMAnalyzeWorker, ScanWorker

        self.assertIsNotNone(MainWindow)
        self.assertIsNotNone(AdminConsentDialog)
        self.assertIsNotNone(LLMEngineDialog)
        self.assertIsNotNone(DeleteConfirmDialog)
        self.assertIsNotNone(ScanWorker)
        self.assertIsNotNone(ElevatedScanWorker)
        self.assertIsNotNone(LLMAnalyzeWorker)
        self.assertIsNotNone(CleanWorker)


if __name__ == "__main__":
    unittest.main()
