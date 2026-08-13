"""MCP 资源层: 以 URI 方式暴露只读数据"""

from __future__ import annotations

from pathlib import Path

from .formatter import truncate_text
from .tools import config, shark

def resource_version() -> str:
    """wireshark://version: Wireshark 工具版本与安装信息"""
    return shark().version_info()

def resource_interfaces() -> str:
    """wireshark://interfaces: 本机抓包接口快照"""
    try:
        result = shark().run("tshark", ["-D"])
        return result.stdout.strip() or "(未发现可抓包接口)"
    except Exception as exc:  # 资源读取失败时返回可读信息
        return f"(读取失败: {exc})"

def resource_file(path: str) -> str:
    """wireshark://file/{path}: pcap 文件摘要(文件信息 + 前 20 个包)

    注意: 模板中的 {path} 为文件在磁盘上的路径(绝对路径或相对工作目录)
    """
    p = Path(path)
    if not p.is_absolute():
        p = config.working_dir / p
    if not p.exists():
        raise FileNotFoundError(f"pcap 文件不存在: {path}")
    info = shark().run("capinfos", ["-m", str(p)]).stdout.strip()
    from .tools import tool_read_packets

    try:
        packets = tool_read_packets(str(p), limit=20, output_format="text")
    except Exception as exc:
        packets = f"(包摘要读取失败: {exc})"
    return f"{info}\n\n===== 前 20 个包 =====\n{packets}"

# URI 模板资源(RFC 6570), 供 server.py 注册
RESOURCES = [
    ("wireshark://version", resource_version),
    ("wireshark://interfaces", resource_interfaces),
    ("wireshark://file/{path}", resource_file),
]
