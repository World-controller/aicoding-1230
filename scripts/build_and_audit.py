#!/usr/bin/env python3
"""Merge FOFA NL2Query shard outputs into 答案.json and run static syntax & delivery audits.

Usage:
    python3 scripts/build_and_audit.py
    python3 scripts/build_and_audit.py --audit-only
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PLAYER_NAME = "World-controller"
EXPECTED_PACKAGE_ID = "pkg-08e82c8d"
SHARD_FILENAMES = (
    "output_1.json",
    "output_2.json",
    "output_3.json",
    "output_4.json",
)


@dataclass(frozen=True)
class FieldSpec:
    ne: bool  # Supports !=
    fz: bool  # Supports *= (fuzzy/wildcard)
    is_bool: bool = False
    is_date: bool = False


# Official FOFA syntax specification derived from the 76-entry official reference table
# (73 field predicates + 2 wrapper functions `ip_filter`/`ip_exclude` + `after&before` combo).
FOFA_FIELDS: dict[str, FieldSpec] = {
    "ip": FieldSpec(ne=True, fz=False),
    "port": FieldSpec(ne=True, fz=True),
    "domain": FieldSpec(ne=True, fz=True),
    "host": FieldSpec(ne=True, fz=True),
    "os": FieldSpec(ne=True, fz=True),
    "server": FieldSpec(ne=True, fz=True),
    "asn": FieldSpec(ne=True, fz=True),
    "org": FieldSpec(ne=True, fz=True),
    "is_domain": FieldSpec(ne=False, fz=False, is_bool=True),
    "is_ipv6": FieldSpec(ne=False, fz=False, is_bool=True),
    "app": FieldSpec(ne=False, fz=False),
    "fid": FieldSpec(ne=True, fz=False),
    "fidv2": FieldSpec(ne=True, fz=False),
    "product": FieldSpec(ne=True, fz=False),
    "product.version": FieldSpec(ne=True, fz=False),
    "category": FieldSpec(ne=True, fz=False),
    "type": FieldSpec(ne=False, fz=False),
    "cloud_name": FieldSpec(ne=True, fz=True),
    "is_cloud": FieldSpec(ne=False, fz=False, is_bool=True),
    "is_fraud": FieldSpec(ne=False, fz=False, is_bool=True),
    "is_honeypot": FieldSpec(ne=False, fz=False, is_bool=True),
    "protocol": FieldSpec(ne=True, fz=True),
    "banner": FieldSpec(ne=True, fz=False),
    "banner_hash": FieldSpec(ne=True, fz=False),
    "banner_fid": FieldSpec(ne=True, fz=False),
    "base_protocol": FieldSpec(ne=True, fz=False),
    "title": FieldSpec(ne=True, fz=True),
    "header": FieldSpec(ne=True, fz=False),
    "header_hash": FieldSpec(ne=True, fz=True),
    "body": FieldSpec(ne=True, fz=False),
    "body_hash": FieldSpec(ne=True, fz=False),
    "js_name": FieldSpec(ne=True, fz=True),
    "js_md5": FieldSpec(ne=True, fz=True),
    "cname": FieldSpec(ne=True, fz=True),
    "cname_domain": FieldSpec(ne=True, fz=True),
    "icon_hash": FieldSpec(ne=True, fz=False),
    "status_code": FieldSpec(ne=True, fz=False),
    "icp": FieldSpec(ne=True, fz=True),
    "sdk_hash": FieldSpec(ne=True, fz=False),
    "country": FieldSpec(ne=True, fz=False),
    "region": FieldSpec(ne=True, fz=False),
    "city": FieldSpec(ne=True, fz=False),
    "cert": FieldSpec(ne=True, fz=False),
    "cert.subject": FieldSpec(ne=True, fz=True),
    "cert.issuer": FieldSpec(ne=True, fz=True),
    "cert.subject.org": FieldSpec(ne=True, fz=True),
    "cert.subject.cn": FieldSpec(ne=True, fz=True),
    "cert.issuer.org": FieldSpec(ne=True, fz=True),
    "cert.issuer.cn": FieldSpec(ne=True, fz=True),
    "cert.domain": FieldSpec(ne=True, fz=True),
    "cert.is_equal": FieldSpec(ne=False, fz=False, is_bool=True),
    "cert.is_valid": FieldSpec(ne=False, fz=False, is_bool=True),
    "cert.is_match": FieldSpec(ne=False, fz=False, is_bool=True),
    "cert.is_expired": FieldSpec(ne=False, fz=False, is_bool=True),
    "jarm": FieldSpec(ne=True, fz=True),
    "tls.version": FieldSpec(ne=True, fz=False),
    "tls.ja3s": FieldSpec(ne=True, fz=True),
    "cert.sn": FieldSpec(ne=True, fz=False),
    "cert.not_after.after": FieldSpec(ne=False, fz=False, is_date=True),
    "cert.not_after.before": FieldSpec(ne=False, fz=False, is_date=True),
    "cert.not_before.after": FieldSpec(ne=False, fz=False, is_date=True),
    "cert.not_before.before": FieldSpec(ne=False, fz=False, is_date=True),
    "after": FieldSpec(ne=False, fz=False, is_date=True),
    "before": FieldSpec(ne=False, fz=False, is_date=True),
    "port_size": FieldSpec(ne=True, fz=False),
    "port_size_gt": FieldSpec(ne=False, fz=False),
    "port_size_lt": FieldSpec(ne=False, fz=False),
    "ip_ports": FieldSpec(ne=False, fz=False),
    "ip_country": FieldSpec(ne=False, fz=False),
    "ip_region": FieldSpec(ne=False, fz=False),
    "ip_city": FieldSpec(ne=False, fz=False),
    "ip_after": FieldSpec(ne=False, fz=False, is_date=True),
    "ip_before": FieldSpec(ne=False, fz=False, is_date=True),
}

FOFA_WRAPPER_FUNCS = frozenset({"ip_filter", "ip_exclude"})

# Prohibited typographic / full-width characters in FOFA queries
FORBIDDEN_QUOTES_RE = re.compile(r"[“”‘’″＂＇]")
FORBIDDEN_FULLWIDTH_OP_RE = re.compile(r"[｜＆（）＝]")
CHINESE_LOGIC_RE = re.compile(r"(?:并且|或者|以及|不包含|不属于|不是|排除|且|或|非)")
DATE_VALUE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2}:\d{2})?$")
MARKDOWN_FENCE_RE = re.compile(r"```|`")

# Known fixed-answer patterns for unanswerable / non-queryable / FAQ questions
FIXED_ANSWER_HINTS = (
    "无法",
    "不支持",
    "暂不支持",
    "没有",
    "无法通过",
    "无法查询",
    "无法构造",
    "不适用",
    "非查询",
    "超出",
    "仅支持",
    "没有提供",
    "未提供",
    "不存在",
    "不能",
)


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as f:
        return json.load(f)


def parse_shard_entries(data: Any, source: Path) -> list[tuple[str, str]]:
    """Extract (题号, 查询语句) pairs from a shard file in any common JSON shape."""
    rows: list[Any]
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        if isinstance(data.get("答案"), list):
            rows = data["答案"]
        elif isinstance(data.get("items"), list):
            rows = data["items"]
        elif isinstance(data.get("results"), list):
            rows = data["results"]
        else:
            # Flat mapping {题号: 查询语句}
            entries: list[tuple[str, str]] = []
            for k, v in data.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise ValueError(f"{source}: unsupported mapping entry {k!r}: {type(v).__name__}")
                entries.append((k, v))
            return entries
    else:
        raise ValueError(f"{source}: expected JSON list or object, got {type(data).__name__}")

    entries = []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"{source}[{idx}]: expected object, got {type(row).__name__}")
        qid = row.get("题号") or row.get("id")
        query = row.get("查询语句")
        if query is None and "query" in row:
            query = row["query"]
        if not isinstance(qid, str) or not qid.strip():
            raise ValueError(f"{source}[{idx}]: missing or invalid 题号")
        if not isinstance(query, str):
            raise ValueError(f"{source}[{idx}] ({qid}): missing or non-string 查询语句")
        entries.append((qid.strip(), query))
    return entries


def is_fixed_answer(query: str) -> bool:
    """Heuristically identify non-FOFA fixed/refusal answers (contain no FOFA operator)."""
    stripped = query.strip()
    if not stripped:
        return False
    # If it contains any field=value structure or wrapper function, treat as a FOFA query
    if re.search(r"[A-Za-z_][A-Za-z0-9_.]*\s*(?:==|!=|\*=|=)", stripped):
        return False
    if "ip_filter(" in stripped or "ip_exclude(" in stripped:
        return False
    # Pure Chinese / natural-language fixed response
    if any(hint in stripped for hint in FIXED_ANSWER_HINTS) or re.search(r"[\u4e00-\u9fff]", stripped):
        return True
    return False


@dataclass
class LintResult:
    qid: str
    query: str
    is_fixed: bool
    errors: list[str]
    warnings: list[str]


def lint_query(qid: str, query: str) -> LintResult:
    """Run comprehensive static FOFA syntax checks on a single answer string."""
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(query, str) or not query.strip():
        return LintResult(qid, str(query), False, ["查询语句为空"], [])

    if "\n" in query or "\r" in query:
        errors.append("包含换行符（\\n 或 \\r）")

    if query != query.strip():
        warnings.append("包含首尾空白字符")

    if MARKDOWN_FENCE_RE.search(query):
        errors.append("包含 Markdown 代码块或反引号（` / ```）")

    if is_fixed_answer(query):
        return LintResult(qid, query, True, errors, warnings)

    s = query.strip()

    # Global forbidden typographic symbols check
    bad_quotes = sorted(set(FORBIDDEN_QUOTES_RE.findall(s)))
    if bad_quotes:
        errors.append(f"包含全角或智能引号: {''.join(bad_quotes)}")

    bad_fw_ops = sorted(set(FORBIDDEN_FULLWIDTH_OP_RE.findall(s)))
    if bad_fw_ops:
        errors.append(f"包含全角运算符或括号: {''.join(bad_fw_ops)}")

    # Character-level scan for balanced quotes, parentheses, and AST-like token validation
    n = len(s)
    i = 0
    paren_depth = 0
    tokens: list[tuple[str, str, int]] = []  # (kind, text, pos)

    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
            continue

        # Double-quoted string literal
        if ch == '"':
            start = i
            i += 1
            closed = False
            buf: list[str] = []
            while i < n:
                c = s[i]
                if c == "\\":
                    if i + 1 < n:
                        buf.append(s[i : i + 2])
                        i += 2
                        continue
                    errors.append(f"位置 {i} 处存在未闭合的反斜杠转义")
                    i += 1
                    break
                if c == '"':
                    closed = True
                    i += 1
                    break
                buf.append(c)
                i += 1
            if not closed:
                errors.append(f"位置 {start} 处的双引号未闭合")
            tokens.append(("STRING", "".join(buf), start))
            continue

        # Logical operators
        if s[i : i + 2] in ("&&", "||"):
            tokens.append(("LOGIC", s[i : i + 2], i))
            i += 2
            continue

        # Comparison operators
        if s[i : i + 2] in ("==", "!=", "*="):
            tokens.append(("OP", s[i : i + 2], i))
            i += 2
            continue
        if s[i : i + 2] in ("~=", ">=", "<="):
            errors.append(f"位置 {i} 处使用了不支持的操作符 '{s[i : i + 2]}'")
            tokens.append(("OP", s[i : i + 2], i))
            i += 2
            continue
        if ch == "=":
            tokens.append(("OP", "=", i))
            i += 1
            continue
        if ch in ("&", "|"):
            errors.append(f"位置 {i} 处出现单个 '{ch}'（应使用 '{ch}{ch}'）")
            tokens.append(("BAD", ch, i))
            i += 1
            continue

        # Parentheses
        if ch == "(":
            paren_depth += 1
            tokens.append(("LPAREN", "(", i))
            i += 1
            continue
        if ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                errors.append(f"位置 {i} 处出现多余的右括号 ')'")
            tokens.append(("RPAREN", ")", i))
            i += 1
            continue

        # Identifiers / field names / bare literals
        if re.match(r"[A-Za-z_]", ch):
            start = i
            while i < n and re.match(r"[A-Za-z0-9_.]", s[i]):
                i += 1
            word = s[start:i]
            tokens.append(("IDENT", word, start))
            continue

        # Anything else outside quotes (Chinese words, comments, stray punctuation)
        start = i
        while i < n and not s[i].isspace() and s[i] not in '"()=&|':
            i += 1
        chunk = s[start:i]
        if CHINESE_LOGIC_RE.search(chunk):
            errors.append(f"引号外包含中文逻辑词 '{chunk}'")
        elif re.search(r"[\u4e00-\u9fff]", chunk):
            errors.append(f"引号外包含中文说明或非法文本 '{chunk}'")
        else:
            errors.append(f"位置 {start} 处包含非法符号或尾随解释 '{chunk}'")
        tokens.append(("BAD", chunk, start))

    if paren_depth > 0:
        errors.append(f"圆括号未闭合（缺少 {paren_depth} 个 ')'）")
    elif paren_depth < 0:
        errors.append(f"圆括号不匹配（多出 {-paren_depth} 个 ')'）")

    # Token-stream grammar & semantic validation
    idx = 0
    num_tokens = len(tokens)
    expect_expr = True
    predicate_count = 0

    while idx < num_tokens:
        kind, text, pos = tokens[idx]

        if kind == "BAD":
            idx += 1
            continue

        if kind == "LPAREN":
            if not expect_expr:
                errors.append(f"位置 {pos} 处的 '(' 前缺少逻辑运算符（&& 或 ||）")
            expect_expr = True
            idx += 1
            continue

        if kind == "RPAREN":
            if expect_expr:
                errors.append(f"位置 {pos} 处出现空括号或逻辑运算符后紧跟 ')'")
            expect_expr = False
            idx += 1
            continue

        if kind == "LOGIC":
            if expect_expr:
                errors.append(f"位置 {pos} 处的逻辑运算符 '{text}' 前缺少表达式")
            expect_expr = True
            idx += 1
            continue

        if kind == "IDENT":
            # Check wrapper functions ip_filter(...) / ip_exclude(...)
            if idx + 1 < num_tokens and tokens[idx + 1][0] == "LPAREN":
                if text not in FOFA_WRAPPER_FUNCS:
                    errors.append(f"未知函数 '{text}()'（仅支持 ip_filter() / ip_exclude()）")
                if not expect_expr:
                    errors.append(f"位置 {pos} 处的 '{text}(' 前缺少逻辑运算符（&& 或 ||）")
                expect_expr = True
                idx += 2  # consume IDENT and LPAREN
                continue

            # Check English logical keywords mistakenly used as operators
            if text.upper() in ("AND", "OR", "NOT"):
                errors.append(f"位置 {pos} 处使用了非 FOFA 逻辑词 '{text}'（应使用 && / || / !=）")
                idx += 1
                continue

            # Field predicate: IDENT OP VALUE
            if not expect_expr:
                errors.append(f"位置 {pos} 处的字段 '{text}' 前缺少逻辑运算符（&& 或 ||）")

            if idx + 1 >= num_tokens or tokens[idx + 1][0] != "OP":
                errors.append(f"位置 {pos} 处的标识符 '{text}' 后缺少操作符（疑似尾随解释或语法错误）")
                idx += 1
                expect_expr = False
                continue

            op_kind, op_text, op_pos = tokens[idx + 1]
            # Check whitespace around operator
            if op_pos > pos + len(text):
                warnings.append(f"字段 '{text}' 与操作符 '{op_text}' 之间存在空格")

            if idx + 2 >= num_tokens:
                errors.append(f"字段 '{text}{op_text}' 后缺少取值")
                idx += 2
                expect_expr = False
                continue

            val_kind, val_text, val_pos = tokens[idx + 2]
            if val_pos > op_pos + len(op_text):
                warnings.append(f"操作符 '{op_text}' 与取值之间存在空格")

            predicate_count += 1
            spec = FOFA_FIELDS.get(text)
            if spec is None:
                errors.append(f"未知 FOFA 字段 '{text}'（不在官方 76 项语法集合中）")
            else:
                if op_text == "!=" and not spec.ne:
                    errors.append(f"字段 '{text}' 不支持 '!=' 操作符（ne=False）")
                if op_text == "*=" and not spec.fz:
                    errors.append(f"字段 '{text}' 不支持 '*=' 模糊匹配操作符（fz=False）")

                if spec.is_bool:
                    if op_text != "=":
                        errors.append(f"布尔字段 '{text}' 仅支持 '=' 操作符，不可使用 '{op_text}'")
                    if val_kind == "STRING":
                        errors.append(f"布尔字段 '{text}' 的取值应为不带引号的 true/false，当前为 \"{val_text}\"")
                    elif val_kind != "IDENT" or val_text not in ("true", "false"):
                        errors.append(f"布尔字段 '{text}' 的取值必须为小写 true 或 false，当前为 '{val_text}'")
                else:
                    if val_kind != "STRING":
                        errors.append(f"非布尔字段 '{text}' 的取值必须使用双引号包裹，当前为 '{val_text}'")
                    else:
                        if spec.is_date:
                            if op_text == "==":
                                warnings.append(f"日期字段 '{text}' 建议使用 '=' 而非 '=='")
                            if not DATE_VALUE_RE.match(val_text):
                                warnings.append(f"日期字段 '{text}' 取值 '{val_text}' 不符合 YYYY-MM-DD 格式")
                        if text == "type" and val_text not in ("service", "subdomain"):
                            warnings.append(f"字段 'type' 的官方取值为 service 或 subdomain，当前为 '{val_text}'")
                        if text == "base_protocol" and val_text not in ("tcp", "udp"):
                            warnings.append(f"字段 'base_protocol' 的官方取值为 tcp 或 udp，当前为 '{val_text}'")

            idx += 3
            expect_expr = False
            continue

        if kind == "STRING":
            # Bare quoted keyword search is valid in FOFA, though unusual in structured NL2Query answers
            if not expect_expr:
                errors.append(f"位置 {pos} 处的字符串 \"{text}\" 前缺少逻辑运算符（&& 或 ||）")
            else:
                warnings.append(f"位置 {pos} 处使用了无字段限定词的裸字符串 \"{text}\"")
            expect_expr = False
            idx += 1
            continue

        if kind == "OP":
            errors.append(f"位置 {pos} 处出现孤立操作符 '{text}'")
            idx += 1
            continue

        idx += 1

    if expect_expr and tokens:
        errors.append("查询语句以逻辑运算符或左括号结尾，表达式不完整")

    if predicate_count == 0 and not errors:
        warnings.append("未检测到任何带字段限定词的 FOFA 表达式")

    return LintResult(qid, query, False, errors, warnings)


def run_delivery_check(repo_root: Path, template_path: Path, answer_path: Path) -> list[str]:
    """Invoke delivery/check.py's 检查() and 读取() functions directly."""
    check_py = repo_root / "delivery" / "check.py"
    spec = importlib.util.spec_from_file_location("delivery_check", check_py)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载校验脚本: {check_py}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.检查(module.读取(str(template_path)), module.读取(str(answer_path)))


def build_answer_file(
    shards_dir: Path,
    template_path: Path,
    output_path: Path,
) -> tuple[dict[str, Any], list[str]]:
    """Read shard outputs + template, assemble 答案.json in exact template order."""
    template = load_json(template_path)
    pkg_id = template.get("参赛包编号")
    if pkg_id != EXPECTED_PACKAGE_ID:
        raise ValueError(f"模板参赛包编号为 {pkg_id!r}，与预期 {EXPECTED_PACKAGE_ID!r} 不一致")

    template_rows = template.get("答案", [])
    expected_qids = [row["题号"] for row in template_rows]
    expected_set = set(expected_qids)

    merged: dict[str, str] = {}
    merge_issues: list[str] = []

    for fname in SHARD_FILENAMES:
        shard_path = shards_dir / fname
        if not shard_path.exists():
            raise FileNotFoundError(f"缺少分片文件: {shard_path}")
        entries = parse_shard_entries(load_json(shard_path), shard_path)
        for qid, query in entries:
            if qid not in expected_set:
                merge_issues.append(f"{fname}: 未知题号 {qid}")
                continue
            if qid in merged:
                merge_issues.append(f"{fname}: 重复题号 {qid}")
                continue
            merged[qid] = query

    missing = [qid for qid in expected_qids if qid not in merged]
    if missing:
        merge_issues.append(f"缺少 {len(missing)} 题: {', '.join(missing[:10])}")

    answer_doc = {
        "选手名称": PLAYER_NAME,
        "参赛包编号": pkg_id,
        "答案": [
            {"题号": qid, "查询语句": merged.get(qid, "")}
            for qid in expected_qids
        ],
    }

    output_path.write_text(
        json.dumps(answer_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return answer_doc, merge_issues


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent

    parser = argparse.ArgumentParser(
        description="Build 答案.json from shards/output_1..4.json and run static FOFA syntax + delivery audit."
    )
    parser.add_argument("--shards-dir", type=Path, default=repo_root / "shards")
    parser.add_argument("--template", type=Path, default=repo_root / "答案模板.json")
    parser.add_argument("--questions", type=Path, default=repo_root / "题目.json")
    parser.add_argument("--output", type=Path, default=repo_root / "答案.json")
    parser.add_argument(
        "--audit-only",
        action="store_true",
        help="Skip merging shards and audit an existing 答案.json file directly.",
    )
    args = parser.parse_args()

    question_map: dict[str, str] = {}
    if args.questions.exists():
        for row in load_json(args.questions):
            if isinstance(row, dict) and isinstance(row.get("题号"), str):
                question_map[row["题号"]] = str(row.get("自然语言输入", ""))

    merge_issues: list[str] = []
    if args.audit_only:
        if not args.output.exists():
            print(f"[ERROR] 答案文件不存在: {args.output}", file=sys.stderr)
            return 1
        answer_doc = load_json(args.output)
        print(f"[INFO] Audit-only 模式，已读取 {args.output}")
    else:
        try:
            answer_doc, merge_issues = build_answer_file(args.shards_dir, args.template, args.output)
            print(f"[OK] 已生成 {args.output}（共 {len(answer_doc['答案'])} 题，选手={PLAYER_NAME}，包号={answer_doc['参赛包编号']}）")
        except Exception as exc:
            print(f"[ERROR] 合并分片失败: {exc}", file=sys.stderr)
            return 1

    if merge_issues:
        print("\n=== 分片合并问题 ===")
        for issue in merge_issues:
            print(f"  - {issue}")

    # Static FOFA syntax audit
    results: list[LintResult] = []
    for row in answer_doc.get("答案", []):
        qid = str(row.get("题号", ""))
        query = row.get("查询语句", "")
        results.append(lint_query(qid, query))

    fixed_items = [r for r in results if r.is_fixed]
    error_items = [r for r in results if r.errors]
    warning_items = [r for r in results if r.warnings]

    print("\n=== FOFA 静态语法审计报告 ===")
    print(f"  总题数:       {len(results)}")
    print(f"  FOFA 查询题:  {len(results) - len(fixed_items)}")
    print(f"  固定回复题:   {len(fixed_items)}")
    print(f"  语法错误题:   {len(error_items)}")
    print(f"  告警提示题:   {len(warning_items)}")

    if fixed_items:
        print("\n--- 固定/非查询回复清单（请人工复核） ---")
        for r in fixed_items:
            prompt = question_map.get(r.qid, "")
            print(f"  [{r.qid}] 答案: {r.query}")
            if prompt:
                print(f"            原题: {prompt}")

    if error_items:
        print("\n--- 语法错误明细 ---")
        for r in error_items:
            print(f"  [{r.qid}] 查询: {r.query}")
            for err in r.errors:
                print(f"      ERROR: {err}")

    if warning_items:
        print("\n--- 告警提示明细 ---")
        for r in warning_items:
            print(f"  [{r.qid}] 查询: {r.query}")
            for warn in r.warnings:
                print(f"      WARN:  {warn}")

    # Delivery check
    print("\n=== delivery/check.py 完整性校验 ===")
    try:
        delivery_errors = run_delivery_check(repo_root, args.template, args.output)
    except Exception as exc:
        print(f"  [ERROR] delivery/check.py 执行失败: {exc}", file=sys.stderr)
        return 1

    if delivery_errors:
        for err in delivery_errors:
            print(f"  ERROR: {err}")
    else:
        print("  答卷结构与完整性检查通过")

    has_fatal = bool(merge_issues or error_items or delivery_errors)
    return 1 if has_fatal else 0


if __name__ == "__main__":
    sys.exit(main())
