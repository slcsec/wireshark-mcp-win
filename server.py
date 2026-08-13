"""wireshark-mcp-win 主入口

一个支持 Wireshark 主要功能的 MCP 服务器(Windows 平台)

用法示例:

    python server.py                          # stdio 传输(默认, 供 MCP 客户端拉起)
    python server.py --transport streamable-http --host 127.0.0.1 --port 8000
    python server.py --transport sse --port 8000
    python server.py --tshark-path "C:\\Program Files\\Wireshark" --working-dir ./captures
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcp.server import MCPServer
from mcp.server.mcpserver import ResourceSecurity

from ws_mcp import prompts as prompt_mod
from ws_mcp import resources as resource_mod
from ws_mcp import tools as tool_mod

SERVER_NAME = "wireshark-mcp-win"
SERVER_VERSION = "1.0.0"

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description="Wireshark MCP 服务器: 抓包, 离线分析, 统计, 流重组, 导出与 GUI 展示",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP 传输方式: stdio(本地进程通信)/ streamable-http(HTTP)/ sse(旧版 HTTP)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP 传输的监听地址")
    parser.add_argument("--port", type=int, default=8000, help="HTTP 传输的监听端口")
    parser.add_argument(
        "--tshark-path",
        default=None,
        help="Wireshark 安装目录(如 C:\\Program Files\\Wireshark); 缺省自动发现",
    )
    parser.add_argument(
        "--working-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "captures",
        help="抓包与文件输出目录",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="导出文件目录(默认 working-dir/exports)",
    )
    parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=tool_mod.config.max_output_bytes,
        help="返回给模型的单次结果上限(字节), 防止上下文爆炸",
    )
    parser.add_argument("--verbose", action="store_true", help="输出调试日志")
    return parser

def build_server() -> MCPServer:
    """装配 MCP 服务器: 注册全部工具, 资源与提示模板

    注意: 不设置 instructions, 避免 <mcp_instructions> 注入所有会话的系统提示词, 
    使用引导由 wireshark agent 的 prompt 承载, 实现按 agent 完全解耦
    """
    mcp = MCPServer(
        SERVER_NAME,
        title="Wireshark MCP Server (Windows)",
        description="基于 tshark/dumpcap/capinfos/editcap/mergecap 的 Wireshark 功能 MCP 服务",
        version=SERVER_VERSION,
    )

    # 注册 16 个工具
    for name, func in tool_mod.ALL_TOOLS.items():
        mcp.tool(name=name)(func)

    # 注册资源(file 资源允许绝对路径, 其余用默认安全策略)
    mcp.resource("wireshark://version")(resource_mod.resource_version)
    mcp.resource("wireshark://interfaces")(resource_mod.resource_interfaces)
    mcp.resource(
        "wireshark://file/{path}",
        security=ResourceSecurity(
            reject_path_traversal=True,
            reject_absolute_paths=False,
            reject_null_bytes=True,
        ),
    )(resource_mod.resource_file)

    # 注册提示模板
    for name, func, title, desc in prompt_mod.PROMPTS:
        mcp.prompt(name=name, title=title, description=desc)(func)

    return mcp

def main() -> None:
    args = build_parser().parse_args()
    output_dir = args.output_dir or args.working_dir / "exports"
    tool_mod.configure(
        tshark_path=args.tshark_path,
        working_dir=args.working_dir,
        output_dir=output_dir,
        max_output_bytes=args.max_output_bytes,
    )
    if args.verbose:
        import logging

        logging.basicConfig(level=logging.DEBUG)

    mcp = build_server()
    if args.transport == "stdio":
        mcp.run()
    elif args.transport == "streamable-http":
        mcp.run(transport="streamable-http", host=args.host, port=args.port, json_response=False)
    else:  # sse
        mcp.run(transport="sse", host=args.host, port=args.port)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"[{SERVER_NAME}] 启动失败: {exc}", file=sys.stderr)
        sys.exit(1)
