"""端到端 stdio 传输验证: 模拟 MCP 客户端通过 stdio 拉起 server.py

覆盖: initialize 握手 -> tools/list -> 调用 file_info/read_packets -> 退出
用法: python scripts/test_stdio.py
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PYTHON = PROJECT_ROOT / ".venv" / "Scripts" / "python.exe"
SERVER = PROJECT_ROOT / "server.py"
SAMPLE = PROJECT_ROOT / "captures" / "sample_http.pcapng"

async def main() -> None:
    proc = await asyncio.create_subprocess_exec(
        str(PYTHON), str(SERVER),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdout and proc.stdin

    async def request(method: str, params: dict | None = None) -> dict:
        msg = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        proc.stdin.write((json.dumps(msg) + "\n").encode())
        await proc.stdin.drain()
        line = await asyncio.wait_for(proc.stdout.readline(), 30)
        return json.loads(line)

    # 握手(SDK v2 自动兼容 2025 旧客户端)
    init = await request("initialize", {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "e2e-test", "version": "1.0"},
    })
    print("[PASS] initialize:", init["result"]["serverInfo"]["name"], init["result"]["protocolVersion"])

    tools = await request("tools/list")
    names = [t["name"] for t in tools["result"]["tools"]]
    print(f"[PASS] tools/list: {len(names)} 个工具")
    assert "read_packets" in names and "open_in_wireshark" in names

    call = await request("tools/call", {"name": "file_info", "arguments": {"pcap": str(SAMPLE)}})
    text = call["result"]["content"][0]["text"]
    assert "File type" in text, text[:200]
    print("[PASS] tools/call file_info 成功")

    call = await request("tools/call", {"name": "read_packets", "arguments": {"pcap": str(SAMPLE), "display_filter": "http", "limit": 5}})
    text = call["result"]["content"][0]["text"]
    assert "GET /index.html" in text, text[:200]
    print("[PASS] tools/call read_packets 成功")

    # 错误路径: 非法过滤器应返回 isError 而非崩溃
    call = await request("tools/call", {"name": "validate_filter", "arguments": {"display_filter": "tcp.port=="}})
    assert call["result"].get("isError"), call
    print("[PASS] 错误路径 validate_filter 返回 isError")

    proc.terminate()
    await proc.wait()
    print("\n端到端 stdio 验证全部通过")

if __name__ == "__main__":
    asyncio.run(main())
