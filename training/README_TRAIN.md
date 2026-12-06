# StarSight 专属 1.5B 模型微调指南

本目录提供从 **教师模型蒸馏数据集 → QLoRA 微调 → 量化为 ~1.0 GB GGUF 轻量模型** 的完整流程，专为 **RTX 5060 (8G 显存)** 优化，微调完成后可直接分享给普通电脑用户使用。

## 目录文件
- `dataset_distilled.jsonl`：由 `generate_distilled_dataset.py` 基于专家模板与对比规则生成的 1,200 条结构化合成种子样本（零幻觉、边界清晰，重点覆盖“软件安装程序 vs 真正缓存”对比样本）。
- `generate_distilled_dataset.py`：可随时扩展目录原型、重新生成结构化合成训练集。
- `train_qlora.py`：`Qwen2.5-1.5B-Instruct` 4-bit QLoRA 本机微调脚本（仅对助手 JSON 回复计算 loss、自动划分 90/10 训练与验证集、1x 等权合并 `data/train_feedback.jsonl` 中通过复核的用户纠错样本）。
- `export_gguf.py`：一键将微调后的模型转换并量化为 `models/smartdisk-qwen1.5b-q4_k_m.gguf`（约 1.0 GB），并自动写入客户端配置。

## 训练步骤（建议使用 Python 3.12 独立训练环境）

> 说明：当前主程序虚拟环境为 Python 3.14，而 PyTorch + bitsandbytes 的 CUDA 预编译轮子对 **Python 3.11 / 3.12** 支持最稳定，建议单独建一个训练环境：

```powershell
# 1. 创建 Python 3.12 训练环境并安装支持 RTX 5060 (CUDA 12.8) 的 PyTorch
py -3.12 -m venv .venv_train
.\.venv_train\Scripts\activate
pip install --pre torch --index-url https://download.pytorch.org/whl/cu128
pip install -r training\requirements_train.txt

# 2. 启动 QLoRA 微调（8G 显存约 10~15 分钟完成）
python training\train_qlora.py

# 3. 导出为 ~1.0 GB 的 Q4_K_M GGUF 并自动接入客户端
git clone --depth 1 https://github.com/ggml-org/llama.cpp.git training\llama.cpp
python training\export_gguf.py
```
