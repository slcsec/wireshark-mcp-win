"""Wireshark CLI 封装层(Windows 专用)

负责:

1. 自动发现 Wireshark 工具安装目录(--tshark-path -> 环境变量 -> PATH -> 注册表 -> 常见路径)
2. 以参数列表方式调用 tshark/dumpcap/capinfos/editcap/mergecap, 避免 shell 拼接注入
3. 统一 UTF-8 编码, 超时控制, 错误解析
4. 分离启动 Wireshark GUI 进程(不阻塞 MCP server)
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

# Windows 常见 Wireshark 安装路径
_COMMON_DIRS = [
    Path(r"C:\Program Files\Wireshark"),
    Path(r"C:\Program Files (x86)\Wireshark"),
]

# 注册表可能的位置(按优先级尝试)
_REGISTRY_KEYS = [
    (r"SOFTWARE\Wireshark", "InstallDir"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe", ""),
]

# 需要发现的工具名
TOOL_NAMES = {
    "tshark": "tshark.exe",
    "dumpcap": "dumpcap.exe",
    "capinfos": "capinfos.exe",
    "editcap": "editcap.exe",
    "mergecap": "mergecap.exe",
    "wireshark_gui": "Wireshark.exe",
}

class TsharkError(RuntimeError):
    """tshark 命令执行失败(退出码非 0 或找不到文件)"""

class TsharkTimeout(TimeoutError):
    """tshark 命令执行超时"""

def _query_registry() -> str | None:
    """从 Windows 注册表读取 Wireshark 安装目录"""
    try:
        import winreg
    except ImportError:
        return None
    for key_path, value_name in _REGISTRY_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                value, _ = winreg.QueryValueEx(key, value_name)
            if value:
                return str(value)
        except OSError:
            continue
    return None

def find_tools_dir(tshark_path: str | None = None) -> Path:
    """定位 Wireshark 安装目录, 找不到则抛 TsharkError"""
    candidates: list[Path] = []
    if tshark_path:
        p = Path(tshark_path)
        if p.is_dir():
            candidates.append(p)
        elif p.name.lower() in TOOL_NAMES.values():
            candidates.append(p.parent)
        elif p.exists():
            candidates.append(p.parent)
    env = os.environ.get("WIRESHARK_PATH")
    if env:
        candidates.append(Path(env))
    found = shutil.which("tshark")
    if found:
        candidates.append(Path(found).parent)
    reg = _query_registry()
    if reg:
        candidates.append(Path(reg))
    candidates.extend(_COMMON_DIRS)
    for cand in candidates:
        if (cand / "tshark.exe").exists():
            return cand
    raise TsharkError(
        "未找到 Wireshark 安装目录, 请通过 --tshark-path 参数指定, "
        "或设置环境变量 WIRESHARK_PATH, 或确认已安装 Wireshark 到默认位置"
    )

@dataclass
class CommandResult:
    """子进程执行结果"""

    returncode: int
    stdout: str
    stderr: str

    @property
    def combined(self) -> str:
        """合并 stdout/stderr, 优先返回非空部分"""
        if self.stderr.strip():
            return self.stderr.strip()
        return self.stdout.strip()

class SharkTools:
    """Wireshark 命令工具集合, 封装全部子进程调用"""

    def __init__(self, tshark_path: str | None = None):
        self.dir = find_tools_dir(tshark_path)
        self._exes: dict[str, Path] = {}
        for key, exe_name in TOOL_NAMES.items():
            self._exes[key] = self.dir / exe_name

    def exe(self, key: str) -> Path:
        exe = self._exes[key]
        if not exe.exists():
            raise TsharkError(f"未找到工具 {exe.name}, 请检查 Wireshark 安装是否完整")
        return exe

    def run(self, key: str, args: list[str], timeout: float = 60.0) -> CommandResult:
        """以列表参数调用命令行工具; 非零退出码抛 TsharkError"""
        cmd = [str(self.exe(key))] + args
        logger.debug("exec: %s", " ".join(cmd))
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise TsharkTimeout(
                f"命令执行超时(>{timeout:.0f}s): {' '.join(cmd)}"
            ) from exc
        result = CommandResult(proc.returncode, proc.stdout or "", proc.stderr or "")
        if result.returncode != 0:
            raise TsharkError(f"命令执行失败(exit={result.returncode}): {result.combined}")
        return result

    def launch_gui(self, args: list[str]) -> int:
        """分离启动 Wireshark GUI 进程, 返回 PID; 不等待, 不阻塞

        Windows 下使用 CREATE_NEW_PROCESS_GROUP 使 GUI 进程独立于 MCP server 存活
        """
        cmd = [str(self.exe("wireshark_gui"))] + args
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "DETACHED_PROCESS", 0)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
            close_fds=True,
        )
        logger.info("已启动 Wireshark GUI (pid=%s): %s", proc.pid, " ".join(args))
        return proc.pid

    def version_info(self) -> str:
        """tshark 版本信息(用于资源 wireshark://version)"""
        result = self.run("tshark", ["--version"])
        return result.stdout.strip()

    def ensure_validation_pcap(self) -> Path:
        """生成/获取一个 24 字节空 pcap, 用于显示过滤器语法校验"""
        path = Path(os.environ.get("TEMP", tempfile.gettempdir())) / "_mcp_validate.pcap"
        if not path.exists():
            # 标准 pcap 全局头(little-endian, linktype 1 = Ethernet), 0 包
            header = bytes.fromhex("d4c3b2a1 02000400 00000000 00000000 ffff0000 01000000")
            path.write_bytes(header)
        return path

    def validate_display_filter(self, display_filter: str) -> str | None:
        """校验显示过滤器语法; 合法返回 None, 非法返回错误信息"""
        if not display_filter.strip():
            return None
        try:
            self.run(
                "tshark",
                ["-Y", display_filter, "-r", str(self.ensure_validation_pcap())],
                timeout=30.0,
            )
            return None
        except TsharkError as exc:
            return str(exc)
