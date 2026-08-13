"""输出清洗与截断工具

tshark 输出可能很大(-T json / -T text / -z 统计), 直接返回会撑爆模型上下文, 
这里统一做: 解析, 清洗, 截断, 保证返回给 LLM 的内容简洁可读
"""

from __future__ import annotations

import json
import re

# 输出长度上限(字节), 超过则截断并在末尾标注
MAX_OUTPUT_BYTES = 200_000

def truncate_text(text: str, max_bytes: int | None = None) -> str:
    """按字节数截断文本, 避免模型上下文爆炸"""
    limit = max_bytes or MAX_OUTPUT_BYTES
    if len(text.encode("utf-8", errors="replace")) <= limit:
        return text
    cut = text[: limit - 80]
    return cut + f"\n\n[已截断: 结果超过 {limit} 字节, 剩余内容省略, 请用 limit/offset 或更精确的过滤器缩小范围]"

def parse_json_lines(text: str) -> list[dict]:
    """解析 tshark -T json 输出

    tshark -T json 输出形如:

      [
        {
          "_index": "packets-...",
          "_type": "doc",
          "_score": null,
          "_source": {"layers": {...}}
        }
      ]
    也兼容 EK 模式(每行一个 JSON 对象)
    """
    text = text.strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    # EK 模式: 多行 JSON
    objs = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                objs.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return objs

def summarize_json_packets(records: list[dict], max_packets: int = 30) -> str:
    """从 -T json 记录中提取精简摘要(帧号/时间/来源/目的/协议/长度)

    适配 tshark 4.x 的点分键名输出(如 "frame.number"), 只保留常用列, 
    避免把完整解码树塞给模型
    """
    lines: list[str] = []
    for rec in records[:max_packets]:
        source = rec.get("_source", rec)
        layers = source.get("layers", {})

        def val(node: dict, key: str) -> str:
            """取点分键值; 值为 list 时取首个, dict(_tree)忽略"""
            v = node.get(key)
            if isinstance(v, list):
                v = v[0] if v else ""
            if isinstance(v, dict):
                return ""
            return str(v) if v is not None else ""

        frame = layers.get("frame", {}) or {}
        ip = layers.get("ip", {}) or {}
        tcp = layers.get("tcp", {}) or {}
        udp = layers.get("udp", {}) or {}
        eth = layers.get("eth", {}) or {}

        no = val(frame, "frame.number") or "?"
        time = val(frame, "frame.time_relative") or ""
        src_ip = val(ip, "ip.src") or val(eth, "eth.src") or ""
        dst_ip = val(ip, "ip.dst") or val(eth, "eth.dst") or ""
        proto = val(frame, "frame.protocols") or ""
        length = val(frame, "frame.len") or ""
        src_port = val(tcp, "tcp.srcport") or val(udp, "udp.srcport") or ""
        dst_port = val(tcp, "tcp.dstport") or val(udp, "udp.dstport") or ""

        if src_port or dst_port:
            src = f"{src_ip}:{src_port}" if src_ip else src_port
            dst = f"{dst_ip}:{dst_port}" if dst_ip else dst_port
        else:
            src, dst = src_ip, dst_ip
        lines.append(f"#{no}  t={time}  {src} -> {dst}  len={length}  {proto}".rstrip())
    if len(records) > max_packets:
        lines.append(f"... 共 {len(records)} 个包, 仅显示前 {max_packets} 个")
    return "\n".join(lines)

def parse_fields_output(text: str, separator: str = "\t") -> list[list[str]]:
    """解析 tshark -T fields -E separator=|t 的输出为二维表"""
    rows = []
    for line in text.splitlines():
        line = line.rstrip("\r")
        if line:
            rows.append(line.split(separator))
    return rows

def format_table(header: list[str], rows: list[list[str]], max_rows: int = 200) -> str:
    """把表头+行数据格式化为对齐的纯文本表格"""
    if not rows:
        return "(无数据)"
    visible = rows[:max_rows]
    widths = [len(h) for h in header]
    for row in visible:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(header))]
    lines.append("  ".join("-" * w for w in widths))
    for row in visible:
        line = "  ".join((row[i] if i < len(row) else "").ljust(widths[i]) for i in range(len(header)))
        lines.append(line)
    if len(rows) > max_rows:
        lines.append(f"... 共 {len(rows)} 行, 仅显示前 {max_rows} 行")
    return "\n".join(lines)

def clean_control(text: str) -> str:
    """清理控制字符与多余空行, 保留可读性"""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()
