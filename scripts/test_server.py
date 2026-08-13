"""wireshark-mcp-win 全量自测脚本(SDK v2 in-memory Client)

用法: python scripts/test_server.py [--sample path/to/sample.pcap]
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from mcp import Client

from server import build_server
from ws_mcp import tools as tool_mod

PASS = 0
FAIL = 0
FAILED: list[str] = []

def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        FAILED.append(name)
        print(f"  [FAIL] {name}  {detail[:400]}")

def text_of(r):
    return "\n".join(b.text for b in r.content if hasattr(b, "text"))

def clip(text: str, n: int = 150) -> str:
    return text.replace("\n", "\\n")[:n]

async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=Path, default=PROJECT_ROOT / "captures" / "sample_http.pcapng")
    args = parser.parse_args()
    sample = args.sample.resolve()
    if not sample.exists():
        print(f"样本不存在: {sample}")
        sys.exit(1)

    tool_mod.configure(
        working_dir=PROJECT_ROOT / "captures",
        output_dir=PROJECT_ROOT / "captures" / "exports",
        max_output_bytes=100_000,
    )
    mcp = build_server()

    async with Client(mcp) as client:
        print("== 服务器信息 ==")
        print(f"  版本协议: {client.protocol_version}")
        tools = await client.list_tools()
        print(f"  工具数: {len(tools.tools)}")
        check("工具数量>=16", len(tools.tools) >= 16, f"实际 {len(tools.tools)}")
        check("包含 open_in_wireshark", any(t.name == "open_in_wireshark" for t in tools.tools))
        check("包含 export_objects", any(t.name == "export_objects" for t in tools.tools))

        print("\n== 资源 ==")
        res = await client.list_resources()
        uris = [r.uri for r in res.resources]
        templates = await client.list_resource_templates()
        template_uris = [t.uri_template for t in templates.resource_templates]
        print(f"  资源: {uris}")
        print(f"  模板: {template_uris}")
        check("资源数量>=2", len(uris) >= 2)
        check("含 file 模板资源", "wireshark://file/{path}" in template_uris)
        r = await client.read_resource("wireshark://version")
        check("读取 version 资源", "tshark" in r.contents[0].text.lower(), clip(r.contents[0].text))
        r = await client.read_resource(f"wireshark://file/{sample}")
        check("读取 file 模板资源", "Number of packets" in r.contents[0].text, clip(r.contents[0].text))

        print("\n== Prompts ==")
        prompts = await client.list_prompts()
        print(f"  prompts: {[p.name for p in prompts.prompts]}")
        check("prompt 数量>=5", len(prompts.prompts) >= 5)
        p = await client.get_prompt("analyze_http", {"pcap": str(sample)})
        check("获取 analyze_http prompt", len(p.messages) >= 1)

        print("\n== 工具调用 ==")
        # 1. 文件信息
        r = await client.call_tool("file_info", {"pcap": str(sample)})
        check("file_info", "File type" in text_of(r), clip(text_of(r)))
        # 2. 校验过滤器
        r = await client.call_tool("validate_filter", {"display_filter": "tcp.port==80"})
        check("validate_filter 合法", not r.is_error, clip(text_of(r)))
        r = await client.call_tool("validate_filter", {"display_filter": "tcp.port=="})
        check("validate_filter 非法拒绝", not not r.is_error)
        # 3. 字段查询
        r = await client.call_tool("list_protocol_fields", {"protocol": "tcp"})
        check("list_protocol_fields(tcp)", "tcp.srcport" in text_of(r), clip(text_of(r)))
        # 4. 读包 text
        r = await client.call_tool("read_packets", {"pcap": str(sample), "limit": 5})
        check("read_packets text", not r.is_error and "GET /index.html" in text_of(r), clip(text_of(r)))
        # 5. 读包 fields + 过滤
        r = await client.call_tool("read_packets", {
            "pcap": str(sample), "output_format": "fields", "limit": 10,
            "display_filter": "http", "fields": ["frame.number", "ip.src", "http.request.method"],
        })
        check("read_packets fields", "GET" in text_of(r) and "frame.number" in text_of(r), clip(text_of(r)))
        # 6. 读包 json
        r = await client.call_tool("read_packets", {"pcap": str(sample), "output_format": "json", "limit": 3})
        check("read_packets json", "192.168.1.100" in text_of(r), clip(text_of(r)))
        # 7. hex
        r = await client.call_tool("read_packets", {"pcap": str(sample), "hex_dump": True, "limit": 1})
        check("read_packets hex", "00 11 22 33" in text_of(r) or "00112233" in text_of(r), clip(text_of(r)))
        # 8. 流列表
        r = await client.call_tool("list_streams", {"pcap": str(sample)})
        check("list_streams", "共 1 条流" in text_of(r) or "共" in text_of(r), clip(text_of(r)))
        # 9. 流重组
        r = await client.call_tool("follow_stream", {"pcap": str(sample), "stream_index": 0})
        check("follow_stream", "GET /index.html" in text_of(r), clip(text_of(r)))
        # 10. 统计
        r = await client.call_tool("get_statistics", {"pcap": str(sample), "stat_type": "phs"})
        check("get_statistics phs", "tcp" in text_of(r).lower(), clip(text_of(r)))
        r = await client.call_tool("get_statistics", {"pcap": str(sample), "stat_type": "conv", "conv_protocol": "tcp"})
        check("get_statistics conv", "93.184.216.34" in text_of(r), clip(text_of(r)))
        r = await client.call_tool("get_statistics", {"pcap": str(sample), "stat_type": "io", "interval": "1"})
        check("get_statistics io", not r.is_error, clip(text_of(r)))
        # 11. 解码
        r = await client.call_tool("decode_as", {"pcap": str(sample), "decode_rules": ["tcp.port==80,http"]})
        check("decode_as", "GET" in text_of(r), clip(text_of(r)))
        # 12. 导出 pcapng
        r = await client.call_tool("export_packets", {
            "pcap": str(sample), "output_format": "pcapng", "output_name": "test_http_only",
            "display_filter": "http",
        })
        check("export_packets pcapng", "导出完成" in text_of(r) and "test_http_only" in text_of(r), clip(text_of(r)))
        # 13. 导出 csv
        r = await client.call_tool("export_packets", {
            "pcap": str(sample), "output_format": "csv", "output_name": "test_http_csv", "display_filter": "http",
        })
        check("export_packets csv", not r.is_error and "test_http_csv" in text_of(r), clip(text_of(r)))
        # 14. 导出 json
        r = await client.call_tool("export_packets", {"pcap": str(sample), "output_format": "json", "output_name": "test_all_json"})
        check("export_packets json", not r.is_error and "test_all_json" in text_of(r), clip(text_of(r)))
        # 15. 导出对象
        r = await client.call_tool("export_objects", {"pcap": str(sample), "protocol": "http", "output_name": "test_objs"})
        check("export_objects http", "index.html" in text_of(r), clip(text_of(r)))
        # 16. 编辑 pcap(时间截取)
        r = await client.call_tool("edit_pcap", {"pcap": str(sample), "action": "time", "start_time": "1970-01-01 08:00:00", "end_time": "2099-01-01 00:00:00", "output_name": "test_edit_time"})
        check("edit_pcap time", not r.is_error and "test_edit_time" in text_of(r), clip(text_of(r)))
        # 17. 编辑 pcap(去重)
        r = await client.call_tool("edit_pcap", {"pcap": str(sample), "action": "dedup", "dedup": "frame", "output_name": "test_edit_dedup"})
        check("edit_pcap dedup", not r.is_error, clip(text_of(r)))
        # 18. 合并(用样本 + 导出文件)
        merged_input = [str(sample), str(PROJECT_ROOT / "captures" / "exports" / "test_http_only.pcapng")]
        r = await client.call_tool("merge_pcaps", {"inputs": merged_input, "output_name": "test_merged"})
        check("merge_pcaps", "合并完成" in text_of(r), clip(text_of(r)))
        # 19. 接口列表(不要求成功, 仅记录)
        try:
            r = await client.call_tool("list_interfaces", {})
            check("list_interfaces", not r.is_error, clip(text_of(r)))
        except Exception as exc:
            check("list_interfaces", False, str(exc))

    print("\n" + "=" * 50)
    print(f"通过 {PASS} 项, 失败 {FAIL} 项")
    if FAILED:
        print("失败项: " + ", ".join(FAILED))
        sys.exit(1)
    print("全部通过")

if __name__ == "__main__":
    asyncio.run(main())
