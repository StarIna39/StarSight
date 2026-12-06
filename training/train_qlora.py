"""
SmartDisk AI Cleaner · Qwen2.5-1.5B-Instruct 本机 QLoRA 微调脚本（适配 RTX 5060 8G 显存）。

功能：
1. 自动加载结构化模板合成种子集 training/dataset_distilled.jsonl；
2. 自动合并通过审核的用户纠错集 data/train_feedback.jsonl（1x 等权合并，避免小样本过拟合）；
3. 采用 prompt/completion 分离格式 + completion_only_loss=True，仅对助手 JSON 回复计算 loss；
4. 自动按 90% / 10% 划分训练集与验证集（eval_strategy="epoch"）以便客观监控泛化效果；
5. 训练完成后自动合并 LoRA 权重到 training/output/merged_qwen1.5b，供下一步转 GGUF。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List

BASE_DIR = Path(__file__).resolve().parent.parent
DISTILLED_FILE = BASE_DIR / "training" / "dataset_distilled.jsonl"
FEEDBACK_FILE = BASE_DIR / "data" / "train_feedback.jsonl"
OUTPUT_DIR = BASE_DIR / "training" / "output"
LORA_DIR = OUTPUT_DIR / "lora_adapter"
MERGED_DIR = OUTPUT_DIR / "merged_qwen1.5b"

MODEL_ID = os.environ.get("SMARTDISK_BASE_MODEL", "Qwen/Qwen2.5-1.5B-Instruct")


def load_records() -> List[dict]:
    records: List[dict] = []
    if DISTILLED_FILE.exists():
        for line in DISTILLED_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))
    if FEEDBACK_FILE.exists():
        fb_lines = [
            json.loads(line)
            for line in FEEDBACK_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        # 1x 等权合并（不做多倍重复放大，防止少量反馈样本在 3 epoch 下严重过拟合）
        records.extend(fb_lines)
        print(f"[Data] 已合并 {len(fb_lines)} 条通过审核的用户纠错样本 (1x)。")
    print(f"[Data] 总样本数：{len(records)}")
    return records


def main() -> int:
    # 默认启用国内 HF 镜像加速下载基座模型（如已有代理可手动覆盖 HF_ENDPOINT）
    os.environ.setdefault("HF_ENDPOINT", "https://hf-mirror.com")

    import torch
    from datasets import Dataset
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import SFTConfig, SFTTrainer

    records = load_records()
    if not records:
        print("错误：未找到训练数据，请先运行 python training/generate_distilled_dataset.py")
        return 1

    print(f"[Model] 加载基底模型：{MODEL_ID}")
    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    def format_prompt_completion(example: dict) -> dict:
        msgs = example["messages"]
        prompt_text = tokenizer.apply_chat_template(
            msgs[:-1],
            tokenize=False,
            add_generation_prompt=True,
        )
        completion_text = msgs[-1]["content"] + tokenizer.eos_token
        return {"prompt": prompt_text, "completion": completion_text}

    full_ds = Dataset.from_list(records).map(
        format_prompt_completion, remove_columns=list(records[0].keys())
    )
    split = full_ds.train_test_split(test_size=0.1, seed=42)
    train_ds, eval_ds = split["train"], split["test"]
    print(f"[Data] 训练集: {len(train_ds)} 条 | 验证集: {len(eval_ds)} 条")

    # 8G 显存黄金配比：4-bit NF4 底座 (~1.1G) + batch_size=1 + adamw_torch（总显存 ~2.8G，绝不溢出到共享内存）
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16,
    )

    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        quantization_config=bnb_config,
        device_map="auto",
        use_kernels=False,
        trust_remote_code=True,
    )
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model)

    lora_config = LoraConfig(
        r=16,
        lora_alpha=32,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=[
            "q_proj",
            "k_proj",
            "v_proj",
            "o_proj",
            "gate_proj",
            "up_proj",
            "down_proj",
        ],
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    LORA_DIR.mkdir(parents=True, exist_ok=True)
    training_args = SFTConfig(
        output_dir=str(LORA_DIR),
        max_steps=60,
        per_device_train_batch_size=1,
        per_device_eval_batch_size=1,
        gradient_accumulation_steps=4,
        learning_rate=3e-4,
        lr_scheduler_type="cosine",
        warmup_steps=6,
        bf16=True,
        logging_steps=10,
        eval_strategy="steps",
        eval_steps=60,
        save_strategy="no",
        max_length=1536,
        completion_only_loss=True,
        gradient_checkpointing=True,
        optim="adamw_torch",
        report_to="none",
    )

    trainer = SFTTrainer(
        model=model,
        processing_class=tokenizer,
        train_dataset=train_ds,
        eval_dataset=eval_ds,
        args=training_args,
    )

    print("[Train] 开始 QLoRA 微调...")
    trainer.train()
    trainer.model.save_pretrained(str(LORA_DIR))
    tokenizer.save_pretrained(str(LORA_DIR))
    print(f"[Train] LoRA 权重已保存：{LORA_DIR}")

    # 释放 4-bit 模型，以 FP16/BF16 重新加载基座并合并 LoRA 权重（用于导出 GGUF）
    del trainer, model
    torch.cuda.empty_cache()

    print("[Merge] 正在合并 LoRA 权重到完整 1.5B 模型...")
    base_model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        dtype=torch.float16,
        device_map="cpu",
        use_kernels=False,
        trust_remote_code=True,
    )
    merged = PeftModel.from_pretrained(base_model, str(LORA_DIR)).merge_and_unload()
    MERGED_DIR.mkdir(parents=True, exist_ok=True)
    merged.save_pretrained(str(MERGED_DIR), safe_serialization=True)
    tokenizer.save_pretrained(str(MERGED_DIR))
    print(f"[Merge] 合并完成：{MERGED_DIR}")
    print("下一步：运行 python training/export_gguf.py 将模型量化为 ~1.0GB 的 Q4_K_M GGUF。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
