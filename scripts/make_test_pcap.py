"""生成用于自测的合成 pcap 样本(无需抓包权限)

构造内容:

- ARP 请求
- 客户端 192.168.1.100 -> 服务器 93.184.216.34:80 的完整 TCP 流:

  SYN / SYN-ACK / ACK / HTTP GET / HTTP 200 响应 / ACK / FIN
- DNS 查询与响应(UDP 53)

用法: python scripts/make_test_pcap.py [-o output.pcap]
"""

from __future__ import annotations

import argparse
import struct
import time
from pathlib import Path

def chk16(data: bytes) -> int:
    """计算 16 位累加校验和(用于 IP/TCP/UDP 头)"""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF

def eth(src: str, dst: str, ethertype: int, payload: bytes) -> bytes:
    return bytes.fromhex(src.replace(":", "")) + bytes.fromhex(dst.replace(":", "")) + struct.pack("!H", ethertype) + payload

def ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    src_b = bytes(map(int, src.split(".")))
    dst_b = bytes(map(int, dst.split(".")))
    total_len = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1234, 0, 64, proto, 0, src_b, dst_b)
    csum = chk16(hdr)
    hdr = hdr[:10] + struct.pack("!H", csum) + hdr[12:]
    return hdr + payload

def tcp(src_port: int, dst_port: int, seq: int, ack: int, flags: int, window: int, payload: bytes, src_ip: str, dst_ip: str) -> bytes:
    offset_flags = struct.pack("!BB", 5 << 4, flags)
    hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, window, 0, 0)
    pseudo = bytes(map(int, src_ip.split("."))) + bytes(map(int, dst_ip.split("."))) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    csum = chk16(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", csum) + hdr[18:] + payload

def udp(src_port: int, dst_port: int, payload: bytes, src_ip: str, dst_ip: str) -> bytes:
    length = 8 + len(payload)
    hdr = struct.pack("!HHHH", src_port, dst_port, length, 0)
    pseudo = bytes(map(int, src_ip.split("."))) + bytes(map(int, dst_ip.split("."))) + struct.pack("!BBH", 0, 17, length)
    csum = chk16(pseudo + hdr + payload)
    return hdr[:6] + struct.pack("!H", csum) + payload

def build_packets() -> list[tuple[float, bytes]]:
    """返回 [(相对秒, 以太网帧), ...]"""
    pkts: list[tuple[float, bytes]] = []
    CLIENT_MAC = "00:11:22:33:44:55"
    SERVER_MAC = "aa:bb:cc:dd:ee:ff"
    C_IP, S_IP = "192.168.1.100", "93.184.216.34"
    t = 0.0

    def add(dt: float, frame: bytes) -> None:
        nonlocal t
        t += dt
        pkts.append((t, frame))

    # ARP 请求
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bytes.fromhex(CLIENT_MAC.replace(":", "")) + bytes(map(int, C_IP.split("."))) + b"\x00" * 6 + bytes(map(int, "192.168.1.1".split(".")))
    add(0.001, eth(CLIENT_MAC, "ff:ff:ff:ff:ff:ff", 0x0806, arp))

    # TCP 三次握手(seq 基线 1000, 5000)
    f_syn = 0x02
    f_ack = 0x10
    f_psh = 0x18
    f_fin_ack = 0x11
    f_rst = 0x04
    add(0.002, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54321, 80, 1000, 0, f_syn, 65535, b"", C_IP, S_IP))))
    add(0.010, eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(S_IP, C_IP, 6, tcp(80, 54321, 5000, 1001, f_syn | f_ack, 65535, b"", S_IP, C_IP))))
    add(0.010, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54321, 80, 1001, 5001, f_ack, 65535, b"", C_IP, S_IP))))

    # HTTP GET /index.html
    http_get = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"
    add(0.020, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54321, 80, 1001, 5001, f_psh | f_ack, 65535, http_get, C_IP, S_IP))))
    add(0.010, eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(S_IP, C_IP, 6, tcp(80, 54321, 5001, 1001 + len(http_get), f_ack, 65535, b"", S_IP, C_IP))))

    # HTTP 200 响应
    body = b"<html><head><title>Hello</title></head><body><h1>Test Page</h1><img src='/logo.png'></body></html>"
    http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: keep-alive\r\n\r\n" + body
    add(0.030, eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(S_IP, C_IP, 6, tcp(80, 54321, 5001, 1001 + len(http_get), f_psh | f_ack, 65535, http_resp, S_IP, C_IP))))
    add(0.010, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54321, 80, 1001 + len(http_get), 5001 + len(http_resp), f_ack, 65535, b"", C_IP, S_IP))))

    # 第二条连接(RST 异常连接)
    add(0.040, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54322, 22, 2000, 0, f_syn, 65535, b"", C_IP, S_IP))))
    add(0.050, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54322, 22, 2000, 0, f_rst | f_ack, 65535, b"", C_IP, S_IP))))

    # DNS 查询与响应(UDP 53)
    dns_query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    dns_resp = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
    add(0.060, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, "8.8.8.8", 17, udp(5353, 53, dns_query, C_IP, "8.8.8.8"))))
    add(0.100, eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4("8.8.8.8", C_IP, 17, udp(53, 5353, dns_resp, "8.8.8.8", C_IP))))

    # 正常 TCP 关闭(FIN)
    add(0.120, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54321, 80, 1001 + len(http_get), 5001 + len(http_resp), f_fin_ack, 65535, b"", C_IP, S_IP))))
    add(0.130, eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(S_IP, C_IP, 6, tcp(80, 54321, 5001 + len(http_resp), 1002 + len(http_get), f_ack, 65535, b"", S_IP, C_IP))))
    add(0.140, eth(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(S_IP, C_IP, 6, tcp(80, 54321, 5001 + len(http_resp), 1002 + len(http_get), f_fin_ack, 65535, b"", S_IP, C_IP))))
    add(0.150, eth(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(C_IP, S_IP, 6, tcp(54321, 80, 1002 + len(http_get), 5002 + len(http_resp), f_ack, 65535, b"", C_IP, S_IP))))

    return pkts

def write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        base = time.time()
        for rel_t, frame in packets:
            f.write(struct.pack("<IIII", int(base + rel_t), int((rel_t % 1) * 1_000_000), len(frame), len(frame)))
            f.write(frame)

def main() -> None:
    parser = argparse.ArgumentParser(description="生成合成 pcap 测试样本")
    parser.add_argument("-o", "--output", type=Path, default=Path("captures/sample_http.pcapng"), help="输出 pcap 路径")
    args = parser.parse_args()
    write_pcap(args.output, build_packets())
    print(f"已生成测试样本: {args.output}({len(build_packets())} 个包)")

if __name__ == "__main__":
    main()
