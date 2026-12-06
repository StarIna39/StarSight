from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx

from app.llm_analyzer import (
    CACHE_LIKE_CATEGORIES,
    PERSONAL_PATH_MARKERS,
    SYSTEM_PROMPT,
    _item_to_prompt_payload,
    is_likely_program_directory,
)
from app.llm_engine import LocalLLMEngine
from app.models import RiskLevel, ScanItem
from app.rules import is_hard_protected

REVIEW_SYSTEM_PROMPT = """你是一位严谨的 Windows 磁盘分类数据审核专家。
用户对某个文件夹/文件的分类提出了“纠错意见”，准备将其加入模型微调训练集。
你必须【独立、客观、理性】地根据该目录的真实元数据（路径、大小、是否含 .exe/.dll/卸载程序、文件后缀、抽样文件名），判断用户的纠错是否合理：

【审核准则】
1. 不能盲目迎合用户！如果用户把软件安装程序（含 .exe/.dll 或在 Program Files 下）强行纠错成“软件缓存/安全可删”，必须拒绝（accepted: false）。
2. 如果用户把明显是个人文档/系统核心目录强行纠错成“安全可删”，必须拒绝（accepted: false）。
3. 如果用户的纠错符合客观事实（例如原判断把某软件程序误判成缓存，用户纠正为“软件安装程序 / caution”；或某未知目录确实是某特定软件的缓存/数据且与路径、后缀吻合），则应采纳（accepted: true）。

请严格返回单个 JSON 对象（不要输出其他文字）：
{
  "accepted": true 或 false,
  "reason": "一两句简明中文说明采纳或拒绝的客观依据"
}
"""


@dataclass
class FeedbackReviewResult:
    accepted: bool
    verdict_reason: str
    saved_to_dataset: bool = False


def _extract_json_obj(text: str) -> Optional[dict]:
    text = re.sub(r"<think>.*?</think>", "", text.strip(), flags=re.DOTALL).strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    s = text.find("{")
    e = text.rfind("}")
    if s != -1 and e != -1 and e > s:
        try:
            obj = json.loads(text[s : e + 1])
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return None


class FeedbackVerifier:
    """
    用户纠错双关审核器：
    1. 硬事实规则核验（红线目录、含 .exe 软件本体、个人文档目录拦截）；
    2. 本地模型客观复核（判断用户纠错是否与路径/后缀/文件特征一致）；
    仅审核通过后才将标准 ChatML 样本写入 data/train_feedback.jsonl。
    """

    def __init__(self, engine: LocalLLMEngine, feedback_file: Path):
        self.engine = engine
        self.feedback_file = feedback_file

    def rule_precheck(
        self,
        item: ScanItem,
        proposed_category: str,
        proposed_risk: RiskLevel,
    ) -> Optional[FeedbackReviewResult]:
        # 1. 系统红线绝不允许标为可清理
        hard_prot, hard_reason = is_hard_protected(item.path)
        if hard_prot and proposed_risk in (RiskLevel.SAFE, RiskLevel.RECOMMENDED):
            return FeedbackReviewResult(
                accepted=False,
                verdict_reason=f"审核未通过：{hard_reason}（系统核心红线不可标注为可清理项，已拦截写入训练集）。",
            )

        # 2. 软件本体绝不允许标为缓存或安全可删
        if is_likely_program_directory(item):
            if proposed_risk == RiskLevel.SAFE or any(
                k in proposed_category for k in CACHE_LIKE_CATEGORIES
            ):
                return FeedbackReviewResult(
                    accepted=False,
                    verdict_reason=(
                        f"审核未通过：该目录位于程序安装区或包含可执行文件（{item.exe_count} 个 .exe），"
                        "属于软件程序本体而非缓存，为防止污染训练集未予采纳。"
                    ),
                )

        # 3. 个人文档/媒体目录不允许标为安全可删
        path_lower = item.path.lower()
        if proposed_risk == RiskLevel.SAFE and any(m in path_lower for m in PERSONAL_PATH_MARKERS):
            return FeedbackReviewResult(
                accepted=False,
                verdict_reason="审核未通过：该路径位于个人文档/桌面/图片等个人目录下，不可标注为“安全可删”写入训练集。",
            )

        return None

    def verify_and_record(
        self,
        item: ScanItem,
        proposed_category: str,
        proposed_risk: RiskLevel,
        user_note: str = "",
    ) -> FeedbackReviewResult:
        # 第一关：确定性事实预检
        blocked = self.rule_precheck(item, proposed_category, proposed_risk)
        if blocked is not None:
            return blocked

        # 第二关：本地模型独立理性复核
        ok, msg = self.engine.start()
        if not ok:
            return FeedbackReviewResult(
                accepted=False,
                verdict_reason=f"无法启动本地模型进行合理性复核：{msg}",
            )

        payload = _item_to_prompt_payload(0, item)
        review_input = {
            "directory_metadata": payload,
            "previous_prediction": {
                "category": item.category,
                "risk_level": item.risk_level.value,
                "reason": item.reason,
            },
            "user_correction": {
                "proposed_category": proposed_category,
                "proposed_risk_level": proposed_risk.value,
                "user_note": user_note or "(用户未填写补充说明)",
            },
        }

        url = f"{self.engine.base_url}/v1/chat/completions"
        try:
            with httpx.Client(timeout=60.0) as client:
                resp = client.post(
                    url,
                    json={
                        "model": "local-model",
                        "temperature": 0.0,
                        "top_p": 1.0,
                        "seed": 42,
                        "max_tokens": 512,
                        "messages": [
                            {"role": "system", "content": REVIEW_SYSTEM_PROMPT},
                            {
                                "role": "user",
                                "content": "请审核以下用户纠错是否客观合理：\n"
                                + json.dumps(review_input, ensure_ascii=False, indent=2),
                            },
                        ],
                    },
                )
                resp.raise_for_status()
                content = resp.json()["choices"][0]["message"]["content"]
                verdict = _extract_json_obj(content)
        except Exception as exc:
            return FeedbackReviewResult(
                accepted=False,
                verdict_reason=f"模型复核调用失败，暂未写入训练集：{exc}",
            )

        if not verdict or "accepted" not in verdict:
            return FeedbackReviewResult(
                accepted=False,
                verdict_reason="模型复核输出格式异常，为保证训练集质量未予采纳。",
            )

        accepted = bool(verdict.get("accepted", False))
        reason = str(verdict.get("reason", "")).strip() or (
            "经核验与目录特征一致，已采纳。" if accepted else "与目录客观特征不符，未采纳。"
        )

        if not accepted:
            return FeedbackReviewResult(
                accepted=False,
                verdict_reason=f"模型复核未通过：{reason}",
                saved_to_dataset=False,
            )

        # 审核通过：以标准 ChatML 格式追加写入 data/train_feedback.jsonl
        self._append_training_sample(item, proposed_category, proposed_risk, user_note, reason)
        return FeedbackReviewResult(
            accepted=True,
            verdict_reason=f"审核通过并已存入训练集：{reason}",
            saved_to_dataset=True,
        )

    def _append_training_sample(
        self,
        item: ScanItem,
        category: str,
        risk: RiskLevel,
        user_note: str,
        review_reason: str,
    ) -> None:
        self.feedback_file.parent.mkdir(parents=True, exist_ok=True)
        payload = _item_to_prompt_payload(0, item)
        user_prompt = (
            "请分析以下磁盘占用项目，并返回严格符合格式要求的 JSON 数组：\n"
            + json.dumps([payload], ensure_ascii=False, indent=2)
        )
        action_map = {
            RiskLevel.SAFE: "可安全移入回收站清理。",
            RiskLevel.RECOMMENDED: "建议清理或通过对应软件设置迁移至其他盘。",
            RiskLevel.CAUTION: "请谨慎确认或保留，切勿当作缓存盲目删除。",
            RiskLevel.PROTECTED: "系统保护项，禁止直接删除。",
        }
        assistant_obj = [
            {
                "index": 0,
                "category": category,
                "risk_level": risk.value,
                "reason": user_note.strip() or review_reason,
                "suggested_action": action_map[risk],
                "confidence": 0.95,
            }
        ]
        record = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "source": "verified_user_feedback",
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
                {"role": "assistant", "content": json.dumps(assistant_obj, ensure_ascii=False)},
            ],
        }
        with self.feedback_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
