"""用法：python3 check.py 模板.json 答卷.json"""

import json
import sys
from collections import Counter


def 读取(路径):
    with open(路径, "rb") as 文件:
        数据 = 文件.read(8 * 1024 * 1024 + 1)
    if len(数据) > 8 * 1024 * 1024:
        raise ValueError("文件超过 8 MB")
    内容 = json.loads(数据.decode("utf-8-sig"))
    if not isinstance(内容, dict) or not isinstance(内容.get("答案"), list):
        raise ValueError("顶层应为对象，答案应为数组")
    return 内容


def 有内容(值):
    return isinstance(值, str) and bool(值.strip())


def 题号列表(文档):
    return [行.get("题号") if isinstance(行, dict) else None for 行 in 文档["答案"]]


def 检查(模板, 答卷):
    预期 = 题号列表(模板)
    if not 有内容(模板.get("参赛包编号")) or not all(map(有内容, 预期)) or len(set(预期)) != len(预期):
        raise ValueError("模板的参赛包编号或题号无效")
    错误 = []
    if not 有内容(答卷.get("选手名称")):
        错误.append("选手名称缺失或为空")
    if 答卷.get("参赛包编号") != 模板["参赛包编号"]:
        错误.append("参赛包编号与模板不一致")

    实际 = 题号列表(答卷)
    次数 = Counter(编号 for 编号 in 实际 if 有内容(编号))
    无效数 = len(实际) - sum(次数.values())
    if 无效数:
        错误.append(f"无效题号或条目 {无效数} 条")
    for 标签, 编号集 in [
        ("缺题", set(预期) - 次数.keys()),
        ("未知题号", 次数.keys() - set(预期)),
        ("重复题号", {编号 for 编号, 数量 in 次数.items() if 数量 > 1}),
    ]:
        if 编号集:
            示例 = "、".join(编号[:32] for 编号 in sorted(编号集)[:4])
            错误.append(f"{标签} {len(编号集)} 个（{示例}）")
    已答 = {编号 for 编号, 行 in zip(实际, 答卷["答案"])
          if 有内容(编号) and 有内容(行.get("查询语句"))}
    未答 = len(set(预期) - 已答)
    if 未答:
        错误.append(f"未作答 {未答}/{len(预期)} 题（含缺题）")
    return 错误


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    try:
        结果 = 检查(读取(sys.argv[1]), 读取(sys.argv[2]))
    except (OSError, ValueError, RecursionError) as 异常:
        sys.exit(f"读取或校验失败：{str(异常)[:160]}")
    if 结果:
        sys.exit("\n".join(结果))
    print("答卷结构与完整性检查通过")
