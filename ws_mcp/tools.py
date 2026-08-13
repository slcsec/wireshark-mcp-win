"""MCP 工具层: 16 个 Wireshark 功能工具

所有工具均为同步函数(SDK v2 自动将其调度到线程池, 不阻塞事件循环),

返回值一律为简洁文本; 异常直接抛出, SDK 包装为 is_error 结果呈现给模型
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from pathlib import Path

from .formatter import (
    MAX_OUTPUT_BYTES,
    clean_control,
    format_table,
    parse_fields_output,
    parse_json_lines,
    summarize_json_packets,
    truncate_text,
)
from .tshark import SharkTools, TsharkError, TsharkTimeout

# ---------------------------------------------------------------------------
# 全局配置(由 server.py 在启动前调用 configure() 注入)
# ---------------------------------------------------------------------------

@dataclass
class Config:
    """MCP 服务运行配置"""

    tshark_path: str | None = None          # Wireshark 安装目录(可空, 自动发现)
    working_dir: Path = field(default_factory=lambda: Path("captures"))   # 抓包/文件输出目录
    output_dir: Path = field(default_factory=lambda: Path("captures/exports"))  # 导出目录
    max_output_bytes: int = MAX_OUTPUT_BYTES  # 返回给模型的最大字节数

config = Config()

def configure(
    tshark_path: str | None = None,
    working_dir: str | Path | None = None,
    output_dir: str | Path | None = None,
    max_output_bytes: int | None = None,
) -> None:
    """装配全局配置; 所有工具共享同一个 SharkTools 实例"""
    config.tshark_path = tshark_path
    if working_dir:
        config.working_dir = Path(working_dir)
    if output_dir:
        config.output_dir = Path(output_dir)
    if max_output_bytes:
        config.max_output_bytes = max_output_bytes
    config.working_dir.mkdir(parents=True, exist_ok=True)
    config.output_dir.mkdir(parents=True, exist_ok=True)

_tools: SharkTools | None = None

def shark() -> SharkTools:
    """懒加载 SharkTools 单例"""
    global _tools
    if _tools is None:
        _tools = SharkTools(config.tshark_path)
    return _tools

# ---------------------------------------------------------------------------
# 内部辅助
# ---------------------------------------------------------------------------

def _resolve_input_pcap(pcap: str) -> Path:
    """校验输入 pcap 文件存在"""
    path = Path(pcap)
    if not path.is_absolute():
        path = config.working_dir / path
    if not path.exists():
        raise ValueError(f"pcap 文件不存在: {pcap}")
    return path

def _resolve_output_path(name: str, suffix: str, directory: Path | None = None) -> Path:
    """在输出白名单目录内生成输出文件路径(防任意路径写入)"""
    directory = directory or config.working_dir
    directory.mkdir(parents=True, exist_ok=True)
    safe = Path(name).name or f"output_{_dt.datetime.now():%Y%m%d_%H%M%S}"
    if not safe.endswith(suffix):
        safe = f"{safe}{suffix}"
    return directory / safe

def _auto_name(prefix: str, suffix: str) -> str:
    """按时间戳生成默认文件名"""
    return f"{prefix}_{_dt.datetime.now():%Y%m%d_%H%M%S}{suffix}"

_FILTER_CACHE: dict[str, str | None] = {}

def _check_filter(display_filter: str) -> None:
    """显示过滤器语法预检, 非法直接抛错(结果按表达式缓存, 避免重复起子进程)"""
    if display_filter.strip():
        if display_filter not in _FILTER_CACHE:
            if len(_FILTER_CACHE) > 500:
                _FILTER_CACHE.clear()
            _FILTER_CACHE[display_filter] = shark().validate_display_filter(display_filter)
        err = _FILTER_CACHE[display_filter]
        if err:
            raise ValueError(f"显示过滤器语法错误: {err}")

def _packet_count(pcap: Path) -> int:
    """用 capinfos -c 统计包数(从 "Number of packets" 行取值)"""
    result = shark().run("capinfos", ["-c", str(pcap)])
    for line in result.stdout.splitlines():
        if "number of packets" in line.lower():
            val = line.split(":")[-1].strip()
            if val.isdigit():
                return int(val)
    return 0

def _human_size(num: float) -> str:
    """字节数转可读文本"""
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024 or unit == "GB":
            return f"{num:.1f} {unit}" if unit != "B" else f"{int(num)} B"
        num /= 1024
    return f"{num:.1f} GB"

# ---------------------------------------------------------------------------
# 工具 1-5: 接口 / 抓包 / 读包 / 字段 / 过滤校验
# ---------------------------------------------------------------------------

def tool_list_interfaces() -> str:
    """列出本机可用的抓包接口(网卡)

    返回接口编号, 名称与支持抓包的状态; 编号用于 capture_packets / live_display_capture 的 interface 参数
    """
    result = shark().run("tshark", ["-D"])
    return result.stdout.strip() or "(未发现可抓包接口)"

def tool_capture_packets(
    interface: str,
    duration: int = 30,
    packet_limit: int = 0,
    file_size_kb: int = 0,
    capture_filter: str = "",
    output_name: str = "",
) -> str:
    """实时抓包并保存为 pcapng 文件

    Args:
        interface: 接口编号或名称(来自 list_interfaces)
        duration: 抓包时长(秒), 默认 30; 与 packet_limit/file_size_kb 可组合, 先满足者停止
        packet_limit: 最多抓取的包数, 0 表示不限
        file_size_kb: 单个文件大小上限(KB), 0 表示不限
        capture_filter: 抓包过滤器(BPF 语法, 如 "tcp port 443"), 空表示全量
        output_name: 输出文件名(不含扩展名); 空则自动按时间戳命名, 保存到工作目录

    Returns:
        保存的文件路径, 包数与大小(抓包需管理员权限, Npcap 驱动)
    """
    if duration < 1 or duration > 600:
        raise ValueError("duration 必须在 1~600 秒之间")
    name = output_name or _auto_name("capture", ".pcapng")
    out = _resolve_output_path(name, ".pcapng")
    args = ["-i", interface, "-w", str(out)]
    args += ["-a", f"duration:{duration}"]
    if packet_limit > 0:
        args += ["-c", str(packet_limit)]
    if file_size_kb > 0:
        args += ["-a", f"filesize:{file_size_kb}"]
    if capture_filter.strip():
        args += ["-f", capture_filter]
    try:
        result = shark().run("dumpcap", args, timeout=duration + 120)
    except TsharkError as exc:
        msg = str(exc)
        if "permission" in msg.lower() or "拒绝访问" in msg or "0x" in msg:
            raise ValueError(
                f"抓包失败(可能需要管理员权限): {msg}\n"
                "提示: 请以管理员身份运行本 MCP 服务, 或检查 Npcap 驱动是否安装"
            ) from exc
        raise
    note = result.combined or "抓包完成"
    return (
        f"抓包完成: {out}\n"
        f"大小: {_human_size(out.stat().st_size)}\n"
        f"说明: {note}"
    )

def tool_read_packets(
    pcap: str,
    display_filter: str = "",
    fields: list[str] | None = None,
    output_format: str = "text",
    limit: int = 50,
    offset: int = 0,
    hex_dump: bool = False,
    decode_rules: list[str] | None = None,
    keylog_file: str = "",
) -> str:
    """读取 pcap/pcapng 文件中的包(核心分析工具)

    Args:
        pcap: pcap/pcapng 文件路径(绝对路径或工作目录下相对路径)
        display_filter: Wireshark 显示过滤器, 如 'tcp.port==443', 'http && ip.src==1.2.3.4'
        fields: 字段提取列表(配合 output_format="fields"), 字段名用 list_protocol_fields 查询,

                如 ["frame.number", "ip.src", "ip.dst", "tcp.srcport"]
        output_format: 输出格式: text(协议摘要), fields(字段表格), json(完整解码 JSON)
        limit: 最多返回的包数, 默认 50
        offset: 跳过前 N 个包(各格式均支持)
        hex_dump: 是否附带十六进制字节视图(仅 text 格式有效)
        decode_rules: 强制解码规则列表, 如 ["tcp.port==8888,http"]
        keylog_file: TLS 密钥日志文件路径(SSLKEYLOGFILE), 用于解密 TLS 流量
    Returns:
        包列表文本(自动截断防止上下文爆炸)
    """
    path = _resolve_input_pcap(pcap)
    _check_filter(display_filter)
    limit = max(1, min(limit, 1000))
    offset = max(0, offset)

    def extra_args() -> list[str]:
        """过滤器/解码规则/密钥日志的公共参数"""
        args: list[str] = []
        for rule in decode_rules or []:
            args += ["-d", rule]
        if keylog_file.strip():
            kp = Path(keylog_file)
            if not kp.exists():
                raise ValueError(f"密钥日志文件不存在: {keylog_file}")
            args += ["-o", f"tls.keylog_file:{kp}"]
        return args

    # 单趟快速路径(无过滤器/解码/密钥/hex): -c 只读前 offset+limit 个包, Python 切片, 省去全文件扫帧号
    single_pass = not display_filter.strip() and not decode_rules and not keylog_file.strip() and not hex_dump
    if single_pass:
        read_count = offset + limit
        args = ["-r", str(path), "-c", str(read_count)] + extra_args()
        if output_format == "fields":
            if not fields:
                fields = ["frame.number", "frame.time_relative", "ip.src", "ip.dst",
                          "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
                          "frame.len", "frame.protocols"]
            args += ["-T", "fields"]
            for f in fields:
                args += ["-e", f]
            args += ["-E", "header=y", "-E", "separator=|t"]
            result = shark().run("tshark", args, timeout=120)
            rows = parse_fields_output(result.stdout)
            if len(rows) <= 1:
                return format_table(fields, [])
            data = rows[1:][offset:offset + limit]
            text = format_table(rows[0], data)
            if len(data) == limit:
                text += "\n\n(已读取前 {} 个包, 可能还有更多, 请增大 offset 翻页)".format(offset + limit)
            return text
        if output_format == "json":
            args += ["-T", "json"]
            result = shark().run("tshark", args, timeout=120)
            records = parse_json_lines(result.stdout)
            recs = records[offset:offset + limit]
            text = summarize_json_packets(recs)
            if len(recs) == limit:
                text += "\n\n(已读取前 {} 个包, 可能还有更多, 请增大 offset 翻页)".format(offset + limit)
            return text
        # text(单趟路径下无 hex_dump, 每包恰一行)
        args += ["-T", "text"]
        result = shark().run("tshark", args, timeout=120)
        lines = clean_control(result.stdout).splitlines()
        data = lines[offset:offset + limit]
        text = "\n".join(data)
        if len(data) == limit:
            text += "\n\n(已读取前 {} 个包, 可能还有更多, 请增大 offset 翻页)".format(offset + limit)
        return truncate_text(text, config.max_output_bytes)

    # 两阶段路径: 先轻量拿全部匹配帧号, 再按帧号区间精确取目标段(-c 过滤前截断, 不能限结果数)
    nums_result = shark().run(
        "tshark",
        ["-r", str(path)] + extra_args()
        + (["-Y", display_filter] if display_filter.strip() else [])
        + ["-T", "fields", "-e", "frame.number"],
        timeout=180,
    )
    nums = [line.strip() for line in nums_result.stdout.splitlines() if line.strip().isdigit()]
    if not nums:
        return "(无匹配的包)"
    target = nums[offset:offset + limit]
    if not target:
        return f"(offset={offset} 超出范围: 共 {len(nums)} 个匹配包)"
    # 范围式过滤: 比逐个 OR 更快, 且不受命令行长度限制
    frame_filter = f"frame.number >= {target[0]} && frame.number <= {target[-1]}"
    if display_filter.strip():
        frame_filter = f"({frame_filter}) && ({display_filter})"

    args = ["-r", str(path), "-Y", frame_filter] + extra_args()

    if output_format == "fields":
        if not fields:
            fields = ["frame.number", "frame.time_relative", "ip.src", "ip.dst",
                      "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
                      "frame.len", "frame.protocols"]
        args += ["-T", "fields"]
        for f in fields:
            args += ["-e", f]
        args += ["-E", "header=y", "-E", "separator=|t"]
        result = shark().run("tshark", args, timeout=120)
        rows = parse_fields_output(result.stdout)
        if not rows:
            return format_table(fields, [])
        return format_table(rows[0], rows[1:])
    if output_format == "json":
        args += ["-T", "json"]
        result = shark().run("tshark", args, timeout=120)
        records = parse_json_lines(result.stdout)
        text = summarize_json_packets(records)
    else:  # text
        args += ["-T", "text"]
        if hex_dump:
            args.append("-x")
        result = shark().run("tshark", args, timeout=120)
        text = clean_control(result.stdout)
    if len(nums) > len(target):
        text += f"\n\n(共 {len(nums)} 个匹配包, 当前显示第 {offset + 1}~{offset + len(target)} 个)"
    return truncate_text(text, config.max_output_bytes)

_FIELDS_CACHE: list[tuple[str, str, str, str]] | None = None

def _load_fields() -> list[tuple[str, str, str, str]]:
    """加载 tshark -G fields 全表(进程内缓存, 约数万行, 只跑一次)"""
    global _FIELDS_CACHE
    if _FIELDS_CACHE is None:
        result = shark().run("tshark", ["-G", "fields"], timeout=120)
        rows: list[tuple[str, str, str, str]] = []
        for line in result.stdout.splitlines():
            parts = line.rstrip("\r").split("\t")
            if len(parts) < 5 or parts[0] != "F":
                continue
            rows.append((parts[1], parts[2], parts[3], parts[4]))
        _FIELDS_CACHE = rows
    return _FIELDS_CACHE

def tool_list_protocol_fields(protocol: str = "", search: str = "", max_results: int = 200) -> str:
    """查询 Wireshark 协议字段表, 用于构造显示过滤器和字段提取

    Args:
        protocol: 协议名(如 tcp/http/dns), 返回该协议全部字段; 留空返回全部
        search: 关键字搜索(匹配字段名或描述, 如 "request.uri", "sequence"), 与 protocol 可叠加
        max_results: 最多返回的行数, 默认 200

    Returns:
        字段表(字段名 / 类型 / 描述)
    """
    header = ["描述", "字段名", "类型", "所属协议"]
    needle = search.lower() if search else ""
    rows: list[list[str]] = []
    for blurb, name, ftype, fproto in _load_fields():
        if protocol and not name.startswith(protocol + "."):
            continue
        if needle and needle not in name.lower() and needle not in blurb.lower():
            continue
        rows.append([blurb, name, ftype, fproto])
        if len(rows) >= max_results:
            rows.append(["...", f"已到达 max_results={max_results}, 请用 protocol/search 缩小范围", "", ""])
            break
    if not rows:
        return "(未找到匹配字段, 检查协议名拼写, 如 tcp/http/dns/tls/dns)"
    return format_table(header, rows)

def tool_validate_filter(display_filter: str) -> str:
    """校验 Wireshark 显示过滤器语法是否合法

    Args:
        display_filter: 待校验的过滤器表达式

    Returns:
        校验结果(合法/错误信息)
    """
    if not display_filter.strip():
        raise ValueError("display_filter 不能为空")
    _check_filter(display_filter)
    return f"过滤器语法合法: {display_filter}"

# ---------------------------------------------------------------------------
# 工具 6-8: 流重组 / 流列表 / 统计
# ---------------------------------------------------------------------------

def tool_list_streams(
    pcap: str,
    protocol: str = "tcp",
    display_filter: str = "",
    max_results: int = 100,
) -> str:
    """列出 pcap 中的 TCP/UDP 流, 含端点, 包数与字节数摘要

    Args:
        pcap: pcap 文件路径
        protocol: 流协议: tcp 或 udp
        display_filter: 先按过滤器缩小范围再统计流
        max_results: 最多返回的流数

    Returns:
        流摘要表(流编号 / 端点 src:port→dst:port / 包数 / 字节数), 流编号用于 follow_stream
    """
    path = _resolve_input_pcap(pcap)
    if protocol not in ("tcp", "udp"):
        raise ValueError("protocol 仅支持 tcp 或 udp")
    _check_filter(display_filter)
    args = ["-r", str(path)]
    if display_filter.strip():
        args += ["-Y", display_filter]
    args += [
        "-T", "fields",
        "-e", f"{protocol}.stream",
        "-e", "ip.src", "-e", f"{protocol}.srcport",
        "-e", "ip.dst", "-e", f"{protocol}.dstport",
        "-e", "frame.len",
    ]
    result = shark().run("tshark", args, timeout=180)
    stats: dict[int, dict] = {}
    for line in result.stdout.splitlines():
        parts = [p.strip() for p in line.rstrip("\r").split("\t")]
        if len(parts) < 6 or not parts[0].isdigit():
            continue
        sid, src_ip, src_port, dst_ip, dst_port, pkt_len = parts[:6]
        sid = int(sid)
        item = stats.setdefault(sid, {
            "src": (src_ip, src_port), "dst": (dst_ip, dst_port),
            "packets": 0, "bytes": 0,
        })
        item["src"] = (src_ip, src_port)
        item["dst"] = (dst_ip, dst_port)
        item["packets"] += 1
        item["bytes"] += int(pkt_len) if pkt_len.isdigit() else 0
    if not stats:
        return "(未发现任何 TCP/UDP 流)"
    header = ["流号", "源端点", "目的端点", "包数", "字节"]
    rows: list[list[str]] = []
    for sid, item in sorted(stats.items())[:max_results]:
        src = ":".join(item["src"]) if item["src"][1] else item["src"][0]
        dst = ":".join(item["dst"]) if item["dst"][1] else item["dst"][0]
        rows.append([str(sid), src, dst, str(item["packets"]), _human_size(item["bytes"])])
    text = f"共 {len(stats)} 条流:\n" + format_table(header, rows)
    if len(stats) > max_results:
        text += f"\n(仅显示前 {max_results} 条, 可用 display_filter 缩小范围)"
    return text

def tool_follow_stream(
    pcap: str,
    stream_index: int = 0,
    protocol: str = "tcp",
    output_format: str = "ascii",
    display_filter: str = "",
) -> str:
    """重组并提取指定 TCP/UDP 流的完整数据(类似 Wireshark 的 Follow Stream)

    Args:
        pcap: pcap 文件路径
        stream_index: 流编号(用 list_streams 查询)
        protocol: tcp 或 udp
        output_format: ascii(可读文本)或 hex(十六进制)
        display_filter: 只重组流中匹配该过滤器的包(tshark 的 -z follow 不支持显示过滤器, 
            本工具先导出子集 pcap 再重组; 被过滤掉的段会以缺口呈现)

    Returns:
        该流的双向数据内容(客户端->服务端 与 服务端->客户端, 超长自动截断)
    """
    path = _resolve_input_pcap(pcap)
    if protocol not in ("tcp", "udp"):
        raise ValueError("protocol 仅支持 tcp 或 udp")
    if output_format not in ("ascii", "hex"):
        raise ValueError("output_format 仅支持 ascii 或 hex")
    _check_filter(display_filter)

    follow_src = path
    follow_index = stream_index
    tmp: Path | None = None
    if display_filter.strip():
        # tshark -z follow 不响应 -Y(实测无效), 先导出该流中匹配过滤器的包子集
        tmp = config.working_dir / f"_follow_tmp_{_dt.datetime.now():%Y%m%d_%H%M%S}.pcapng"
        subset_filter = f"({protocol}.stream=={stream_index}) && ({display_filter})"
        shark().run("tshark", ["-r", str(path), "-Y", subset_filter, "-w", str(tmp)], timeout=300)
        if _packet_count(tmp) == 0:
            tmp.unlink(missing_ok=True)
            return f"(流 {stream_index} 在过滤器条件下无匹配包)"
        follow_src, follow_index = tmp, 0

    try:
        args = ["-q", "-r", str(follow_src), "-z", f"follow,{protocol},{output_format},{follow_index}"]
        result = shark().run("tshark", args, timeout=180)
        text = clean_control(result.stdout)
        # 去掉 tshark 的横幅(===)与标题行(Follow:/Filter:), 保留 Node 端点和数据
        out_lines: list[str] = []
        for line in text.splitlines():
            s = line.strip()
            if not s or set(s) <= {"="}:
                continue
            if s.startswith("Follow:") or s.startswith("Filter:"):
                continue
            out_lines.append(line)
        return truncate_text("\n".join(out_lines), config.max_output_bytes)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)

def tool_get_statistics(
    pcap: str,
    stat_type: str,
    interval: str = "1",
    conv_protocol: str = "tcp",
    display_filter: str = "",
) -> str:
    """获取 pcap 的流量统计(类似 Wireshark 的 Statistics 菜单)

    Args:
        pcap: pcap 文件路径
        stat_type: 统计类型:

            - io: IO 图表, 按 interval 秒分段的包/字节速率
            - conv: 会话统计(conv_protocol 指定 tcp/udp/ip/eth)
            - endpoints: 端点统计(conv_protocol 指定 tcp/udp/ip/eth)
            - phs: 协议分层统计(每层协议包数/字节/占比)
            - http: HTTP 请求树(方法/URL/状态码/耗时)
            - http_req: HTTP 请求明细(主机 + URI 路径)
            - expert: 专家信息(错误/警告/注意/聊天, 快速发现异常)
            - hosts: 主机名解析统计(IP 与域名映射)
            - ip_hosts: IPv4 地址统计(源/目的聚合)
            - dns: DNS 包统计(查询类型/类分布)
            - sip: SIP 呼叫统计
        interval: io 类型的统计间隔(秒), 如 "1", "10"
        conv_protocol: conv/endpoints 类型的协议维度
        display_filter: 限定统计范围的显示过滤器

    Returns:
        统计文本(自动截断)
    """
    path = _resolve_input_pcap(pcap)
    _check_filter(display_filter)
    if stat_type == "io":
        stat_arg = f"io,stat,{interval}"
    elif stat_type == "conv":
        stat_arg = f"conv,{conv_protocol}"
    elif stat_type == "endpoints":
        stat_arg = f"endpoints,{conv_protocol}"
    elif stat_type == "phs":
        stat_arg = "io,phs"
    elif stat_type == "http":
        stat_arg = "http,tree"
    elif stat_type == "http_req":
        stat_arg = "http_req,tree"
    elif stat_type == "expert":
        stat_arg = "expert"
    elif stat_type == "hosts":
        stat_arg = "hosts"
    elif stat_type == "ip_hosts":
        stat_arg = "ip_hosts,tree"
    elif stat_type == "dns":
        stat_arg = "dns,tree"
    elif stat_type == "sip":
        stat_arg = "sip,stat"
    else:
        raise ValueError("stat_type 仅支持: io / conv / endpoints / phs / http / http_req / expert / hosts / ip_hosts / dns / sip")
    args = ["-q", "-r", str(path), "-z", stat_arg]
    if display_filter.strip():
        args += ["-Y", display_filter]
    result = shark().run("tshark", args, timeout=180)
    return truncate_text(clean_control(result.stdout), config.max_output_bytes)

# ---------------------------------------------------------------------------
# 工具 9-12: 文件信息 / 合并 / 编辑 / 强制解码
# ---------------------------------------------------------------------------

def tool_file_info(pcap: str) -> str:
    """查看 pcap 文件的元信息(格式/时长/包数/文件大小/捕获引擎等, 等同 capinfos)"""
    path = _resolve_input_pcap(pcap)
    result = shark().run("capinfos", ["-m", str(path)])
    return clean_control(result.stdout)

def tool_merge_pcaps(inputs: list[str], output_name: str = "") -> str:
    """合并多个 pcap/pcapng 文件为一个文件(等同 Wireshark 的 Merge)

    Args:
        inputs: 待合并的文件路径列表(至少 2 个, 按顺序合并)
        output_name: 输出文件名(不含扩展名); 空则自动命名

    Returns:
        合并后的文件路径与包数
    """
    if len(inputs) < 2:
        raise ValueError("至少需要 2 个输入文件")
    paths = [_resolve_input_pcap(p) for p in inputs]
    name = output_name or _auto_name("merged", ".pcapng")
    out = _resolve_output_path(name, ".pcapng")
    args = ["-w", str(out)] + [str(p) for p in paths]
    shark().run("mergecap", args, timeout=300)
    return f"合并完成: {out}\n包数: {_packet_count(out)}\n大小: {_human_size(out.stat().st_size)}"

def tool_edit_pcap(
    pcap: str,
    output_name: str = "",
    action: str = "time",
    start_time: str = "",
    end_time: str = "",
    split_count: int = 0,
    snaplen: int = 0,
    dedup: str = "frame",
) -> str:
    """编辑/加工 pcap 文件(等同 Wireshark 文件处理)

    Args:
        pcap: 输入 pcap 路径
        output_name: 输出文件名(不含扩展名); 空则自动命名
        action: 操作类型:

            - time: 按时间范围截取(需 start_time/end_time, 格式 "yyyy-MM-dd hh:mm:ss", 可只给一个)
            - split: 按 split_count 包数分块成多个文件
            - truncate: 按 snaplen 字节截断每个包(缩减文件体积)
            - dedup: 去除重复包(dedup=frame 按帧去重 / dedup=content 按内容去重)
        start_time: 起始时间(action=time 时有效)
        end_time: 结束时间(action=time 时有效)
        split_count: 每块包数(action=split 时有效, >0)
        snaplen: 截断字节数(action=truncate 时有效, >0)
        dedup: 去重方式(action=dedup 时有效): frame 或 content

    Returns:
        输出文件路径列表与处理结果
    """
    path = _resolve_input_pcap(pcap)
    if action not in ("time", "split", "truncate", "dedup"):
        raise ValueError("action 仅支持: time / split / truncate / dedup")
    base = output_name or _auto_name("edited", ".pcapng")
    out = _resolve_output_path(base, ".pcapng")

    if action == "time":
        if not start_time and not end_time:
            raise ValueError("action=time 时需要提供 start_time 或 end_time(格式 'yyyy-MM-dd hh:mm:ss')")
        args = ["-A", start_time] if start_time else []
        if end_time:
            args += ["-B", end_time]
        args += [str(path), str(out)]
        shark().run("editcap", args, timeout=300)
        return f"时间截取完成: {out}\n包数: {_packet_count(out)}\n大小: {_human_size(out.stat().st_size)}"
    if action == "split":
        if split_count <= 0:
            raise ValueError("split_count 必须大于 0")
        outdir = out.parent / (base + "_split")
        outdir.mkdir(parents=True, exist_ok=True)
        args = ["-c", str(split_count), str(path), str(outdir / f"{base}_part")]
        shark().run("editcap", args, timeout=600)
        parts = sorted(outdir.glob(f"{base}_part*"))
        detail = "\n".join(f"  {p.name}({_human_size(p.stat().st_size)})" for p in parts)
        return f"分块完成, 共 {len(parts)} 块, 输出目录: {outdir}\n{detail}"
    if action == "truncate":
        if snaplen <= 0:
            raise ValueError("snaplen 必须大于 0")
        shark().run("editcap", ["-s", str(snaplen), str(path), str(out)], timeout=300)
        return f"截断完成: {out}\n包数: {_packet_count(out)}\n大小: {_human_size(out.stat().st_size)}"
    # dedup: -D 需要去重窗口(微秒), -d 按内容去重无需参数
    if dedup == "frame":
        shark().run("editcap", ["-D", "1000", str(path), str(out)], timeout=300)
    else:
        shark().run("editcap", ["-d", str(path), str(out)], timeout=300)
    return f"去重完成: {out}\n包数: {_packet_count(out)}\n大小: {_human_size(out.stat().st_size)}"

def tool_decode_as(
    pcap: str,
    decode_rules: list[str],
    display_filter: str = "",
    limit: int = 20,
) -> str:
    """按自定义规则强制协议解码(等同 Wireshark 的 Decode As)

    Args:
        pcap: pcap 文件路径
        decode_rules: 解码规则列表, 格式 "<判定>,<协议>"(tshark -d 语法), 如 ["tcp.port==8888,http", "udp.port==53,dns"]
        display_filter: 附加显示过滤器
        limit: 最多展示的包数, 默认 20

    Returns:
        解码后的包摘要(如需持久化解码结果, 请结合 export_packets 导出)
    """
    path = _resolve_input_pcap(pcap)
    if not decode_rules:
        raise ValueError("decode_rules 不能为空, 例如 ['tcp.port==8888,http']")
    _check_filter(display_filter)
    limit = max(1, min(limit, 200))

    def dec_args() -> list[str]:
        args = ["-r", str(path)]
        for rule in decode_rules:
            args += ["-d", rule]
        if display_filter.strip():
            args += ["-Y", display_filter]
        return args

    # 与 read_packets 相同的两阶段取包: 避免 -c 在过滤前截断
    nums_result = shark().run(
        "tshark", dec_args() + ["-T", "fields", "-e", "frame.number"], timeout=180
    )
    nums = [line.strip() for line in nums_result.stdout.splitlines() if line.strip().isdigit()]
    if not nums:
        return "(无匹配的包)"
    target = nums[:limit]
    args = ["-r", str(path), "-Y", "frame.number==" + " || frame.number==".join(target)]
    for rule in decode_rules:
        args += ["-d", rule]
    args += ["-T", "text"]
    result = shark().run("tshark", args, timeout=120)
    text = clean_control(result.stdout)
    if len(nums) > len(target):
        text += f"\n\n(共 {len(nums)} 个匹配包, 当前显示前 {len(target)} 个)"
    return truncate_text(text, config.max_output_bytes)

# ---------------------------------------------------------------------------
# 工具 13-14: Wireshark GUI 展示
# ---------------------------------------------------------------------------

def tool_open_in_wireshark(pcap: str, display_filter: str = "", goto_packet: int = 0) -> str:
    """在 Wireshark GUI 中打开 pcap 文件进行可视化展示

    Args:
        pcap: pcap 文件路径
        display_filter: 打开时预置的显示过滤器
        goto_packet: 跳转到指定包号(0 表示不跳转)

    Returns:
        GUI 进程 PID 与提示
    """
    path = _resolve_input_pcap(pcap)
    _check_filter(display_filter)
    args = ["-r", str(path)]
    if display_filter.strip():
        args += ["-Y", display_filter]
    if goto_packet > 0:
        args += ["-g", str(goto_packet)]
    pid = shark().launch_gui(args)
    return f"已在 Wireshark GUI 中打开: {path}\n进程 PID: {pid}\n预置过滤器: {display_filter or '(无)'}\n提示: 如需按此过滤器导出包, 请用 export_packets"

def tool_live_display_capture(interface: str, display_filter: str = "") -> str:
    """启动 Wireshark GUI 并立即在指定网卡上实时抓包展示

    Args:
        interface: 接口编号或名称(来自 list_interfaces)
        display_filter: 实时抓包时预置的显示过滤器

    Returns:
        GUI 进程 PID 与提示(实时抓包界面由 Wireshark 独立运行, 不受本服务影响)
    """
    _check_filter(display_filter)
    args = ["-i", interface]
    if display_filter.strip():
        args += ["-Y", display_filter]
    pid = shark().launch_gui(args)
    return f"已在 Wireshark GUI 中启动实时抓包(接口: {interface})\n进程 PID: {pid}\n提示: 需要管理员权限才能抓包, 若界面无数据请以管理员身份运行"

# ---------------------------------------------------------------------------
# 工具 15-16: 导出
# ---------------------------------------------------------------------------

_DEFAULT_EXPORT_FIELDS = [
    "frame.number", "frame.time_relative", "ip.src", "ip.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "frame.len", "frame.protocols",
]

def tool_export_packets(
    pcap: str,
    output_format: str = "pcapng",
    output_name: str = "",
    display_filter: str = "",
    fields: list[str] | None = None,
    include_header: bool = True,
) -> str:
    """导出包或包解析结果到文件(等同 Wireshark 的 File -> Export)

    Args:
        pcap: 输入 pcap 文件路径
        output_format: 导出格式:

            - pcapng / pcap: 导出过滤后的包为抓包文件(可在 Wireshark 打开)
            - csv: 字段表格(配合 fields 参数指定列)
            - json: 完整解码 JSON
            - pdml: XML 解码格式(可用于程序化解析)
            - psml: 摘要 XML
            - ek: Elasticsearch 批量导入格式
            - text: 纯文本摘要(可加 hex 视图)
        output_name: 输出文件名(不含扩展名); 空则自动命名
        display_filter: 只导出匹配过滤器的包
        fields: csv 格式的列字段列表; 默认常用列
        include_header: csv 是否输出表头

    Returns:
        导出文件路径, 包数与大小
    """
    path = _resolve_input_pcap(pcap)
    _check_filter(display_filter)
    fmt = output_format.lower()
    if fmt not in ("pcapng", "pcap", "csv", "json", "pdml", "psml", "ek", "text"):
        raise ValueError("output_format 仅支持: pcapng / pcap / csv / json / pdml / psml / ek / text")

    if fmt in ("pcapng", "pcap"):
        suffix = f".{fmt}"
        out = _resolve_output_path(output_name or _auto_name("export", suffix), suffix, config.output_dir)
        args = ["-r", str(path)]
        if display_filter.strip():
            args += ["-Y", display_filter]
        args += ["-w", str(out)]
        shark().run("tshark", args, timeout=600)
        detail = f"包数: {_packet_count(out)}\n大小: {_human_size(out.stat().st_size)}"
        return f"导出完成: {out}\n{detail}\n提示: 可用 open_in_wireshark 打开查看"

    # 文本类导出(重定向到文件, 避免占用模型上下文)
    ext = {"csv": ".csv", "json": ".json", "pdml": ".pdml", "psml": ".psml", "ek": ".ek.json", "text": ".txt"}[fmt]
    out = _resolve_output_path(output_name or _auto_name("export", ext), ext, config.output_dir)
    args = ["-r", str(path)]
    if display_filter.strip():
        args += ["-Y", display_filter]
    if fmt == "csv":
        cols = fields or _DEFAULT_EXPORT_FIELDS
        args += ["-T", "fields"]
        for f in cols:
            args += ["-e", f]
        args += ["-E", "separator=,"]
        args += ["-E", "header=y" if include_header else "header=n"]
        args += ["-E", "quote=d"]
    else:
        args += ["-T", fmt]
        if fmt == "text":
            args.append("-x")
    result = shark().run("tshark", args, timeout=600)
    out.write_bytes(result.stdout.encode("utf-8"))
    rows = result.stdout.count("\n") + 1
    return (
        f"导出完成: {out}\n"
        f"大小: {_human_size(out.stat().st_size)}, 约 {rows} 行\n"
        f"提示: 此文件已落盘, 模型上下文中不展示全部内容, 如需摘要请用 read_packets 分析"
    )

def tool_export_objects(
    pcap: str,
    protocol: str = "http",
    output_name: str = "",
    display_filter: str = "",
) -> str:
    """导出协议对象(嵌入式文件), 等同 Wireshark 的 File -> Export Objects

    Args:
        pcap: pcap 文件路径
        protocol: 对象协议: http(网页资源), smb(SMB 文件), tftp(TFTP 文件),

                  icmp(ICMP 数据), imf(邮件附件)
        output_name: 输出子目录名; 空则自动命名
        display_filter: 限定提取范围的显示过滤器

    Returns:
        提取的对象清单(名称/大小/保存路径)
    """
    path = _resolve_input_pcap(pcap)
    if protocol not in ("http", "smb", "tftp", "icmp", "imf"):
        raise ValueError("protocol 仅支持: http / smb / tftp / icmp / imf")
    _check_filter(display_filter)
    outdir = config.output_dir / (output_name or f"objects_{protocol}_{_dt.datetime.now():%Y%m%d_%H%M%S}")
    outdir.mkdir(parents=True, exist_ok=True)
    args = ["-r", str(path), "--export-objects", f"{protocol},{outdir}"]
    if display_filter.strip():
        args += ["-Y", display_filter]
    try:
        result = shark().run("tshark", args, timeout=600)
    except TsharkError as exc:
        if "not found" in str(exc).lower() or "unknown protocol" in str(exc).lower():
            raise ValueError(f"协议 {protocol} 不支持对象提取(或捕获中无该协议流量): {exc}") from exc
        raise
    files = sorted(outdir.iterdir())
    if not files:
        return f"未提取到任何对象(输出目录: {outdir})\n提示: 请确认捕获中包含 {protocol} 流量, 或调整 display_filter"
    lines = [f"共提取 {len(files)} 个对象, 保存目录: {outdir}"]
    total = 0
    for f in files[:100]:
        size = f.stat().st_size
        total += size
        lines.append(f"  {f.name}({_human_size(size)})")
    if len(files) > 100:
        lines.append(f"  ... 其余 {len(files) - 100} 个略过")
    lines.append(f"合计: {_human_size(total)}")
    return "\n".join(lines)

# ---------------------------------------------------------------------------
# 工具注册表: 按名称映射函数, 便于测试与文档
# ---------------------------------------------------------------------------

ALL_TOOLS: dict[str, object] = {
    "list_interfaces": tool_list_interfaces,
    "capture_packets": tool_capture_packets,
    "read_packets": tool_read_packets,
    "list_protocol_fields": tool_list_protocol_fields,
    "validate_filter": tool_validate_filter,
    "list_streams": tool_list_streams,
    "follow_stream": tool_follow_stream,
    "get_statistics": tool_get_statistics,
    "file_info": tool_file_info,
    "merge_pcaps": tool_merge_pcaps,
    "edit_pcap": tool_edit_pcap,
    "decode_as": tool_decode_as,
    "open_in_wireshark": tool_open_in_wireshark,
    "live_display_capture": tool_live_display_capture,
    "export_packets": tool_export_packets,
    "export_objects": tool_export_objects,
}
