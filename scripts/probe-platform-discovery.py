#!/usr/bin/env python3
"""使用已安装的 Nmap 对真实 Agent 部署端口执行正式规则识别验收。"""

import argparse
import hashlib
import json
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def scan(args, name, ports, extra):
    """保存扫描参数及原始 XML，不接受按端口查表得到的服务名称。"""
    prefix = args.output / name
    command = [
        args.nmap,
        "--datadir",
        args.nmap_data,
        "-n",
        "-Pn",
        "--max-retries",
        "1",
        *extra,
        "-p",
        ports,
        "-oX",
        str(prefix) + ".xml",
        args.target,
    ]
    prefix.with_suffix(".command.json").write_text(json.dumps(command, indent=2))
    result = subprocess.run(command, capture_output=True, text=True, timeout=330)
    prefix.with_suffix(".log").write_text(result.stdout + result.stderr)
    assert result.returncode == 0, f"Nmap failed: {name}"
    return ET.parse(str(prefix) + ".xml").getroot()


def accepted(protocol, service):
    """只接受主动协议探测结果及明确的协议别名。"""
    aliases = {
        "dns": {"domain"},
        "rdp": {"ms-wbt-server"},
        "postgresql": {"postgresql"},
        "http": {"http", "http-proxy"},
        "snmp": {"snmp"},
    }
    return service.get("method") == "probed" and service.get("name") in aliases.get(
        protocol, {protocol}
    )


def main(args):
    """读取实际部署端点，在必要时独立补充完整探针及官方 NSE。"""
    args.output.mkdir(parents=True, exist_ok=True)
    state = json.loads(args.state.read_text())
    rows = []
    for protocol, instance in state["instances"].items():
        if args.protocol and protocol not in args.protocol:
            continue
        for endpoint in instance["endpoints"]:
            if endpoint["endpointId"] == "tls":
                continue
            rows.append(
                dict(
                    protocol=protocol,
                    transport=endpoint["transport"],
                    port=endpoint["hostPort"],
                )
            )
    tcp = [row["port"] for row in rows if row["transport"] == "tcp"]
    udp = [row["port"] for row in rows if row["transport"] == "udp"]
    port_spec = ",".join(
        prefix + ",".join(map(str, ports))
        for prefix, ports in [("T:", tcp), ("U:", udp)]
        if ports
    )
    scan_types = (["-sT"] if tcp else []) + (["-sU"] if udp else [])
    root = scan(
        args,
        "all-light",
        port_spec,
        [*scan_types, "-sV", "--version-light", "--host-timeout", "120s"],
    )
    found = {
        (port.get("protocol"), int(port.get("portid"))): port
        for port in root.findall(".//port")
    }

    def check(row):
        protocol = row["protocol"]
        port = row["port"]
        transport = row["transport"]
        if protocol == "smb":
            tree = scan(
                args,
                "smb",
                str(port),
                [
                    "-sT",
                    "--script",
                    "smb-protocols",
                    "--script-args",
                    f"smbport={port}",
                ],
            )
            script = tree.find(".//script[@id='smb-protocols']")
            dialects = (
                []
                if script is None
                else [value.text for value in script.findall(".//elem")]
            )
            return dict(
                **row,
                passed="2:0:2" in dialects and "2:1:0" in dialects,
                service=dict(method="NSE smb-protocols", dialects=dialects),
            )
        if protocol == "ldap":
            tree = scan(args, "ldap", str(port), ["-sT", "--script", "+ldap-rootdse"])
            script = tree.find(".//script[@id='ldap-rootdse']")
            text = "" if script is None else script.get("output", "")
            return dict(
                **row,
                passed=all(
                    name in text
                    for name in [
                        "namingContexts",
                        "vendorVersion",
                        "supportedLDAPVersion",
                    ]
                ),
                service=dict(method="NSE ldap-rootdse", output=text),
            )
        entry = found.get((transport, port))
        service = entry.find("service") if entry is not None else None
        details = {} if service is None else dict(service.attrib)
        passed = (
            entry is not None
            and entry.find("state").get("state") == "open"
            and accepted(protocol, details)
        )
        if not passed:
            tree = scan(
                args,
                f"{protocol}-{transport}-full",
                str(port),
                [
                    "-sU" if transport == "udp" else "-sT",
                    "-sV",
                    "--version-all",
                    "--host-timeout",
                    "300s",
                ],
            )
            entry = tree.find(".//port")
            service = None if entry is None else entry.find("service")
            details = {} if service is None else dict(service.attrib)
            passed = (
                entry is not None
                and entry.find("state").get("state") == "open"
                and accepted(protocol, details)
            )
        return dict(**row, passed=passed, service=details)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(check, rows))
    summary = dict(
        passed=all(row["passed"] for row in results),
        target=args.target,
        protocols=len({row["protocol"] for row in rows}),
        checks=len(results),
        nmapVersion=subprocess.check_output(
            [args.nmap, "--version"], text=True
        ).splitlines()[0],
        probesSha256=hashlib.sha256(
            (Path(args.nmap_data) / "nmap-service-probes").read_bytes()
        ).hexdigest(),
        results=results,
    )
    (args.output / "results.json").write_text(json.dumps(summary, indent=2))
    for row in results:
        print(
            f"{row['protocol']}/{row['transport']}: {'PASS' if row['passed'] else 'FAIL'}",
            flush=True,
        )
    assert summary["passed"], "Nmap did not identify all formal rule endpoints"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--protocol", action="append")
    parser.add_argument(
        "--output", type=Path, default=Path("target/platform-discovery")
    )
    parser.add_argument("--nmap", default="nmap")
    parser.add_argument("--nmap-data", default="/usr/share/nmap")
    main(parser.parse_args())
