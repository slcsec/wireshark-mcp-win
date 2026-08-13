# wireshark-mcp-win

A [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for Wireshark on Windows, built on the official Python SDK v2. It exposes the core Wireshark workflow to AI agents: live capture, offline pcap analysis, display filters, statistics, TCP/UDP stream reassembly, packet export, and Wireshark GUI visualization.

[中文文档](README.md)

## Features

16 MCP tools wrapping tshark / dumpcap / capinfos / editcap / mergecap:

| Tool                     | Description                                                                                                            |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `list_interfaces`      | List capture interfaces (NICs)                                                                                         |
| `capture_packets`      | Live capture with duration / packet limit / BPF filter, saved as pcapng                                                |
| `read_packets`         | Read pcap: display filter, field extraction, text/fields/json/hex output, pagination, decode-as, TLS keylog decryption |
| `list_protocol_fields` | Query Wireshark protocol/field registry (cached in-process)                                                            |
| `validate_filter`      | Validate display filter syntax                                                                                         |
| `list_streams`         | List TCP/UDP streams with endpoints, packet and byte counts                                                            |
| `follow_stream`        | Reassemble a TCP/UDP stream (ascii/hex, optional display filter)                                                       |
| `get_statistics`       | Statistics: io / conv / endpoints / phs / http / http_req / expert / hosts / ip_hosts / dns / sip                      |
| `file_info`            | pcap metadata via capinfos                                                                                             |
| `merge_pcaps`          | Merge multiple capture files (mergecap)                                                                                |
| `edit_pcap`            | Edit captures: time slice / split / truncate / dedup (editcap)                                                         |
| `decode_as`            | Force protocol decoding (tshark -d)                                                                                    |
| `open_in_wireshark`    | Open a pcap in the Wireshark GUI (pre-set filter / jump to packet)                                                     |
| `live_display_capture` | Start a live capture in the Wireshark GUI                                                                              |
| `export_packets`       | Export as pcapng/pcap/csv/json/pdml/psml/ek/text                                                                       |
| `export_objects`       | Extract embedded objects (http/smb/tftp/icmp/imf)                                                                      |

Resources: `wireshark://version`, `wireshark://interfaces`, `wireshark://file/{path}`

Prompt templates: `analyze_general` / `analyze_http` / `analyze_tls` / `analyze_dns` / `analyze_tcp`

Design highlights:

- **Context-safe output**: results are truncated (default 200 KB), large exports are written to disk and only summaries/paths are returned to the model.
- **Path whitelist**: write operations (capture/export/merge/edit) are restricted to the working/output directories; reads accept any path.
- **Performance**: single-pass fast path for unfiltered reads, range-based frame filtering for paginated reads, memoized filter validation, cached `-G fields` table.

## Requirements

- Windows 10/11 (verified on Windows 11)
- [Wireshark](https://www.wireshark.org/) installed (tshark/dumpcap/capinfos/editcap/mergecap + Npcap)
- Python 3.10+ (developed on 3.13)

## Installation

```bash
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

## Running

```bash
# stdio (default, for MCP clients such as opencode)
.venv\Scripts\python server.py

# Streamable HTTP server
.venv\Scripts\python server.py --transport streamable-http --host 127.0.0.1 --port 8000
# clients connect to http://127.0.0.1:8000/mcp

# SSE (legacy HTTP transport)
.venv\Scripts\python server.py --transport sse --port 8000
```

Common options (`--help` for the full list):

| Option                 | Description                                                                 | Default                |
| ---------------------- | --------------------------------------------------------------------------- | ---------------------- |
| `--tshark-path`      | Wireshark install directory (auto-detected: registry / PATH / common paths) | auto                   |
| `--working-dir`      | Capture output directory                                                    | `./captures`         |
| `--output-dir`       | Export directory                                                            | `./captures/exports` |
| `--max-output-bytes` | Max bytes returned to the model per call                                    | 200000                 |
| `--verbose`          | Debug logging                                                               | off                    |

## MCP Client Configuration

### opencode (`opencode.json`)

```json
{
  "mcp": {
    "wireshark-mcp-win": {
      "type": "local",
      "command": [
        "D:\\path\\to\\wireshark-mcp-win\\.venv\\Scripts\\python.exe",
        "D:\\path\\to\\wireshark-mcp-win\\server.py"
      ],
      "enabled": true
    }
  }
}
```

## Usage Notes

- **Capture privileges**: live capture (`capture_packets` / `live_display_capture`) requires the Npcap driver. Whether a non-elevated process may capture depends on the Npcap install ACL ("Restrict Npcap driver's access to Administrators only"). If capture fails with a permission error, run the MCP server as administrator.
- **TLS decryption**: pass an SSLKEYLOGFILE via `read_packets(keylog_file="...")` to decrypt HTTPS traffic.
- **Large captures**: use `edit_pcap` (dedup/split/time slice) to pre-process big files, or page through results with `read_packets(limit=..., offset=...)`.

## Development & Testing

```bash
# regenerate the synthetic sample (full TCP/HTTP flow + DNS + ARP)
.venv\Scripts\python scripts\make_test_pcap.py -o captures\sample_http.pcapng

# full functional self-test (SDK in-memory client, 31 assertions)
.venv\Scripts\python scripts\test_server.py

# GUI smoke test (pops up Wireshark windows)
.venv\Scripts\python scripts\test_gui.py
```

## Project Structure

```
wireshark-mcp-win/
├── server.py            # entry point: MCPServer assembly + argparse + transports
├── requirements.txt
├── ws_mcp/
│   ├── tshark.py        # CLI wrapper: path discovery / subprocess / encoding / timeout / GUI launch
│   ├── tools.py         # 16 MCP tools
│   ├── resources.py     # resources
│   ├── prompts.py       # prompt templates
│   └── formatter.py     # output cleaning & truncation
├── scripts/             # test & sample generation scripts
└── captures/            # default output directory for captures & exports
```

---

*This project was built entirely by [opencode](https://opencode.ai) + DeepSeek-v4-Pro-0813.
