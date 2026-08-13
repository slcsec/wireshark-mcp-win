"""MCP 提示模板层: 常用流量分析引导, 指导模型按正确流程组合工具"""

from __future__ import annotations

from typing import Any

def _msg(text: str) -> dict[str, Any]:
    return {"role": "user", "content": text}

def prompt_analyze_general(pcap: str, focus: str = "") -> str:
    """通用流量分析流程引导

    Args:
        pcap: 待分析的 pcap 文件路径
        focus: 关注点(如 "找出异常流量", "分析某个 IP 的行为"), 可空

    Returns:
        分析任务指令
    """
    return _msg(
        f"请分析抓包文件 {pcap}\n"
        f"关注点: {focus or '整体流量概况'}\n"
        "建议流程:\n"
        "1. 用 file_info 查看文件元信息(包数, 时长, 链路类型);\n"
        "2. 用 get_statistics(stat_type='phs') 看协议分层, 了解流量构成;\n"
        "3. 用 get_statistics(stat_type='conv') / 'endpoints' 找出主要通信方;\n"
        "4. 用 read_packets 抽查关键包(必要时加 display_filter 缩小范围);\n"
        "5. 对重点会话用 list_streams + follow_stream 提取内容;\n"
        "6. 需要的话用 export_packets 导出子集, open_in_wireshark 可视化展示;\n"
        "7. 最后给出结论: 流量特征, 可疑行为, 建议"
    )

def prompt_analyze_http(pcap: str, host: str = "") -> str:
    """HTTP 流量分析引导

    Args:
        pcap: pcap 文件路径
        host: 只关注指定主机(可空)

    Returns:
        分析任务指令
    """
    flt = f" && ip.addr=={host}" if host else ""
    return _msg(
        f"请分析 {pcap} 中的 HTTP 流量{(', 只关注主机 ' + host) if host else ''}\n"
        "建议流程:\n"
        f"1. get_statistics(stat_type='http', display_filter='http{flt}') 查看请求树(方法/URL/状态码/耗时);\n"
        f"2. read_packets(display_filter='http{flt}', fields=['frame.number','ip.src','ip.dst','http.request.method','http.host','http.request.uri','http.response.code'], output_format='fields') 看请求明细;\n"
        "3. 对可疑交互 follow_stream 提取载荷;\n"
        "4. export_objects(protocol='http') 提取传输的网页资源文件;\n"
        "5. 指出异常: 错误码, 敏感信息泄露, 非预期域名, 慢速响应等"
    )

def prompt_analyze_tls(pcap: str, keylog_file: str = "") -> str:
    """TLS 流量分析引导(支持密钥日志解密)

    Args:
        pcap: pcap 文件路径
        keylog_file: SSLKEYLOGFILE 密钥日志路径(可选, 用于解密)

    Returns:
        分析任务指令
    """
    key_hint = (
        f"\n密钥日志: {keylog_file}, 可用 read_packets(keylog_file='{keylog_file}') 解密应用层内容"
        if keylog_file
        else "\n若需解密 TLS 内容, 可先用 read_packets 导出 SSLKEYLOGFILE 或在浏览器设置中开启 TLS key logging 后重新抓包"
    )
    return _msg(
        f"请分析 {pcap} 中的 TLS/HTTPS 流量{key_hint}\n"
        "建议流程:\n"
        "1. get_statistics(stat_type='conv', conv_protocol='tcp') 找出 TLS 会话;\n"
        "2. read_packets(display_filter='tls.handshake.type==1', fields=['frame.number','ip.src','ip.dst','tcp.srcport','tcp.dstport','tls.handshake.extensions_server_name','tls.handshake.ciphersuite']) 查看握手(SNI/密码套件);\n"
        "3. 检查证书链: read_packets(display_filter='tls.handshake.type==11', ...);\n"
        "4. 提取会话密钥/重协商行为, 评估 TLS 版本与弱密码套件风险;\n"
        "5. 有 keylog 时 follow_stream 查看明文内容"
    )

def prompt_analyze_dns(pcap: str, domain: str = "") -> str:
    """DNS 流量分析引导

    Args:
        pcap: pcap 文件路径
        domain: 只关注指定域名(可空)

    Returns:
        分析任务指令
    """
    flt = f' && dns.qry.name contains "{domain}"' if domain else ""
    return _msg(
        f"请分析 {pcap} 中的 DNS 流量{(', 只关注域名 ' + domain) if domain else ''}\n"
        "建议流程:\n"
        f"1. read_packets(display_filter='dns{flt}', fields=['frame.number','ip.src','ip.dst','dns.qry.name','dns.flags.response','dns.a','dns.ptr.domain_name','dns.rsp.type'], output_format='fields');\n"
        "2. 统计查询量最高的域名(可用 get_statistics 或 read_packets 汇总);\n"
        "3. 关注: 解析失败率高, 异常子域(DGA 特征), 内网 IP 解析, 大流量响应;\n"
        "4. 结合 open_in_wireshark(display_filter='dns') 可视化检查"
    )

def prompt_analyze_tcp(pcap: str, host: str = "") -> str:
    """TCP 会话/异常分析引导

    Args:
        pcap: pcap 文件路径
        host: 只关注指定主机(可空)

    Returns:
        分析任务指令
    """
    flt = f" && ip.addr=={host}" if host else ""
    return _msg(
        f"请分析 {pcap} 中的 TCP 行为{(', 只关注主机 ' + host) if host else ''}\n"
        "建议流程:\n"
        "1. get_statistics(stat_type='conv', conv_protocol='tcp') 看会话统计;\n"
        f"2. 检查异常标志: read_packets(display_filter='tcp.flags.syn==1 && tcp.flags.ack==0{flt}', ...) 统计 SYN 扫描;\n"
        "3. 检查重传/乱序: read_packets(display_filter='tcp.analysis.retransmission || tcp.analysis.duplicate_ack');\n"
        "4. 检查连接重置: read_packets(display_filter='tcp.flags.reset==1');\n"
        "5. 对长连接 list_streams + follow_stream 提取数据;\n"
        "6. 指出问题: 扫描行为, 重传风暴, 异常断开, 大数据传输等"
    )

# 提示模板注册表(名称 -> (函数, 标题, 描述))
PROMPTS = [
    ("analyze_general", prompt_analyze_general, "通用流量分析", "按流程分析任意 pcap 文件的整体流量特征"),
    ("analyze_http", prompt_analyze_http, "HTTP 流量分析", "分析 HTTP 请求树, 请求明细并提取网页资源对象"),
    ("analyze_tls", prompt_analyze_tls, "TLS 流量分析", "分析 TLS 握手, 证书与加密流量(支持密钥日志解密)"),
    ("analyze_dns", prompt_analyze_dns, "DNS 流量分析", "分析 DNS 查询, 响应与异常域名"),
    ("analyze_tcp", prompt_analyze_tcp, "TCP 会话分析", "分析 TCP 会话, 重传, 扫描与异常行为"),
]
