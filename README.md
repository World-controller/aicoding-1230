# FOFA 自然语言转查询语句评测仓库（`pkg-08e82c8d`）

本仓库用于管理并校验 FOFA Natural-Language-to-Query 竞赛参赛包 `pkg-08e82c8d`（选手名称：`World-controller`，共 100 题）的题目、答卷产物及自动化语法审计脚本。

## 目录结构

```text
.
├── 题目.json                 # 100 道自然语言查询需求（由参赛包题目提取）
├── 答案模板.json              # 官方答卷模板（参赛包编号 pkg-08e82c8d 与 100 个题号顺序）
├── 答案.json                 # 合并生成的最终提交答卷
├── delivery/
│   └── check.py              # 官方交付结构与完整性校验脚本
├── docs/
│   └── ROUND2_EVIDENCE.md    # 二轮联合审计（含 GPT-6.3-Astra）与官方语法/外部实证记录
├── scripts/
│   └── build_and_audit.py    # 分片合并、FOFA 静态语法审计与完整性联动校验脚本
└── shards/                   # 多 Agent 并行求解分片输出目录（output_1.json ~ output_4.json）
```

## 求解与校验工作流

1. **官方文档锚定**：依据 FOFA 官方 76 项语法条目（覆盖 73 个资产/证书/独立 IP 字段、`ip_filter()` / `ip_exclude()` 同源过滤函数及 `after` / `before` 时间区间语法），明确每个字段对 `=`、`==`、`!=`（`ne`）、`*=`（`fz`）及布尔/日期取值的支持矩阵。
2. **多 Agent 并行分片**：将 100 道题按分片并行求解并输出至 `shards/output_1.json` ~ `shards/output_4.json`，对无法通过 FOFA 语法表达或咨询类题目按赛题规范给出固定回复。
3. **自动合并与静态审计**：通过 `scripts/build_and_audit.py` 按 `答案模板.json` 的精确题号顺序汇总生成 `答案.json`，并对全部查询语句执行静态语法检查：
   - 括号 `()` 与未转义双引号 `"` 平衡检查；
   - 禁止全角/智能引号（`“”‘’″`）、全角管道符（`｜`）、中文逻辑词、Markdown 代码块、换行符及尾随解释；
   - 提取所有 `<field><op>` 谓词，校验字段合法性、禁止在 `ne=False` 字段上使用 `!=`、禁止在 `fz=False` 字段上使用 `*=`、校验布尔字段使用无引号 `true`/`false`；
   - 自动调用 `delivery/check.py` 执行最终交付结构与完整性检查。

## 复现与校验

合并分片并执行全量静态审计 + 交付检查：

```bash
python3 scripts/build_and_audit.py
```

仅对现有 `答案.json` 运行静态审计（不重写文件）：

```bash
python3 scripts/build_and_audit.py --audit-only
```

单独运行官方交付校验脚本：

```bash
python3 delivery/check.py 答案模板.json 答案.json
```
