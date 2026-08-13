"""实测 Wireshark GUI 展示功能(会弹出 Wireshark 窗口)

用法: python scripts/test_gui.py [--sample path]
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from mcp import Client

from server import build_server
from ws_mcp import tools as tool_mod

async def main() -> None:
    sample = (PROJECT_ROOT / "captures" / "sample_http.pcapng").resolve()
    tool_mod.configure(
        working_dir=PROJECT_ROOT / "captures",
        output_dir=PROJECT_ROOT / "captures" / "exports",
    )
    mcp = build_server()
    async with Client(mcp) as client:
        print("== 1. 在 Wireshark GUI 中打开样本 pcap(带过滤器和跳转)==")
        r = await client.call_tool("open_in_wireshark", {
            "pcap": str(sample), "display_filter": "http", "goto_packet": 5,
        })
        print(r.content[0].text)
        print()
        print("== 2. 实时抓包展示(列出接口后选择一个)==")
        r = await client.call_tool("list_interfaces", {})
        print(r.content[0].text)
        print()
        print("== 3. 启动实时抓包展示(Npcap 已装, 若无管理员权限 Wireshark 会自行提示)==")
        r = await client.call_tool("live_display_capture", {"interface": "1"})
        print(r.content[0].text)

if __name__ == "__main__":
    asyncio.run(main())
