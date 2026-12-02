#!/usr/bin/env python3
"""通过真实 Master、Agent 和套件代理验证正式规则包生命周期。"""

import argparse
import http.cookiejar
import io
import json
import runpy
import socket
import ssl
import struct
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

SUITE_ID = "veydeck.protocol-simulation"


class Client:
    """保留登录会话，不将 Cookie 写入验收报告。"""

    def __init__(self, base, output, insecure):
        self.base = base.rstrip("/")
        self.output = output
        context = ssl.create_default_context()
        if insecure:
            assert urllib.parse.urlparse(base).hostname in {
                "127.0.0.1",
                "localhost",
                "::1",
            }, "insecure TLS is restricted to loopback acceptance"
            context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def request(self, path, data=None, method=None, upload=None, expected_error=None):
        """使用正式 API；错误内容仅保存在受限验收目录。"""
        headers = {}
        body = None
        if upload:
            boundary = uuid.uuid4().hex
            p = Path(upload)
            body = (
                f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{p.name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
                + p.read_bytes()
                + f"\r\n--{boundary}--\r\n".encode()
            )
            headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
        elif data is not None:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base + path, data=body, headers=headers, method=method
        )
        try:
            with self.opener.open(request, timeout=60) as response:
                value = json.load(response)
        except urllib.error.HTTPError as error:
            if error.code == expected_error:
                return json.loads(error.read())
            p = self.output / "last-error.json"
            p.write_bytes(error.read())
            p.chmod(0o600)
            raise RuntimeError(f"API request failed: {error.code} {path}") from None
        assert expected_error is None, "API accepted a request expected to fail"
        assert value.get("success"), f"API rejected request: {path}"
        return value.get("data")

    def download(self, path, destination):
        """下载经 Master 代理返回的 PCAP，不输出会话头。"""
        request = urllib.request.Request(
            self.base + path, data=b"{}", headers={"Content-Type": "application/json"}
        )
        with self.opener.open(request, timeout=60) as response:
            destination.write_bytes(response.read())


def save(output, name, value):
    """保存脱离认证 Cookie 的可审阅业务结果。"""
    (output / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def install(client, args, state):
    """从正式 .vsp 导入安装，再经代理导入签名 .vprp。"""
    nodes = client.request("/api/v1/nodes/list")
    assert any(
        node["nodeId"] == "local" and node["status"] == "online" for node in nodes
    ), "local Agent is not online"
    catalog = client.request("/api/v1/suites/list")
    existing = next(
        (
            item
            for item in catalog["instances"]
            if item["suiteId"] == SUITE_ID and item["nodeId"] == "local"
        ),
        None,
    )
    if existing:
        instance = existing["id"] if "id" in existing else existing["instanceId"]
        assert instance == state.get("suiteInstanceId") and state.get(
            "suitePackageId"
        ), "refusing to adopt a suite not installed by this acceptance run"
    else:
        package = client.request("/api/v1/suites/import", upload=args.suite_archive)
        save(args.output, "suite-import.json", package)
        progress = client.request(
            f"/api/v1/suites/{SUITE_ID}/install",
            dict(nodeId="local", packageId=package["packageId"]),
        )
        state["suitePackageId"] = package["packageId"]
        state["suiteTaskId"] = progress["taskId"]
        state["suiteInstanceId"] = progress["instanceId"]
        save(args.output, "state.json", state)
        deadline = time.monotonic() + 180
        while not progress["isFinished"] and time.monotonic() < deadline:
            time.sleep(1)
            progress = client.request(
                f"/api/v1/suite-install-tasks/{progress['taskId']}/progress"
            )
            save(args.output, "suite-progress.json", progress)
        assert progress["isFinished"] and progress["status"] == "success", (
            f"suite install did not complete: {progress.get('status')}"
        )
        instance = progress["instanceId"]
    state["suiteInstanceId"] = instance
    state["proxy"] = f"/api/v1/suite-instances/{instance}/proxy/main"
    save(args.output, "state.json", state)
    if not existing or existing.get("status") != "enabled":
        client.request(f"/api/v1/suite-instances/{instance}/enable", {})
    imported = client.request(
        state["proxy"] + "/api/rule-package/import", upload=args.rule_package
    )
    assert imported["ruleCount"] == 51, imported
    rules = client.request(state["proxy"] + "/api/rules")
    basics = [rule for rule in rules if rule["name"].endswith(" 蜜罐服务")]
    assert len(rules) == 51 and len(basics) == 19
    assert len({rule["protocol"] for rule in basics}) == 19
    save(args.output, "rule-package-import.json", imported)
    save(args.output, "rules.json", rules)
    state["ruleCount"] = len(rules)
    state["honeypotCount"] = len(basics)
    save(args.output, "state.json", state)
    print(
        "PASS: Master/Agent suite install and signed rules import (51 rules, 19 honeypot services)",
        flush=True,
    )


def deploy(client, args, state):
    """把十九条正式基础规则逐条部署到 Agent 管理的映射端口。"""
    proxy = state["proxy"]
    capabilities = {
        entry["protocol"]: entry
        for entry in client.request(proxy + "/api/capabilities")["protocols"]
    }
    rules = [
        rule
        for rule in client.request(proxy + "/api/rules")
        if rule["name"].endswith(" 蜜罐服务")
    ]
    assert len(rules) == 19
    owned = state.setdefault("instances", {})
    live = {entry["id"]: entry for entry in client.request(proxy + "/api/instances")}
    for index, rule in enumerate(sorted(rules, key=lambda rule: rule["protocol"])):
        protocol = rule["protocol"]
        if (
            (args.refresh_all or protocol in args.refresh_protocol)
            and protocol in owned
            and owned[protocol]["id"] in live
        ):
            client.request(
                proxy + f"/api/instances/{owned[protocol]['id']}/undeploy", {}
            )
            del owned[protocol]
            save(args.output, "state.json", state)
        if protocol in owned and owned[protocol]["id"] in live:
            assert live[owned[protocol]["id"]]["status"] == "running"
            continue
        bindings = []
        for endpoint in capabilities[protocol]["endpoints"]:
            if not endpoint["required"] and not (
                args.with_tls and endpoint["id"] == "tls"
            ):
                continue
            port = args.port_base + index + (100 if endpoint["id"] == "tls" else 0)
            if args.probe_host in {"127.0.0.1", "localhost", "::1"}:
                with socket.socket(
                    type=(
                        socket.SOCK_DGRAM
                        if endpoint["transport"] == "udp"
                        else socket.SOCK_STREAM
                    )
                ) as check:
                    check.bind(("0.0.0.0", port))
            bindings.append(dict(endpointId=endpoint["id"], hostPort=port))
        instance = client.request(
            proxy + "/api/instances/deploy",
            dict(ruleId=rule["id"], endpointBindings=bindings),
        )
        owned[protocol] = instance
        save(args.output, "state.json", state)
        assert instance["status"] == "running", f"workload did not start: {protocol}"
        print("PASS: Agent deployment " + protocol, flush=True)
    live = client.request(proxy + "/api/instances")
    assert len(live) == 19 and all(entry["status"] == "running" for entry in live)
    save(args.output, "instances-running.json", live)


def exercise(client, args, state):
    """执行真实协议认证，并经 Master 代理读取完整审计字段。"""
    proxy = state["proxy"]
    rules = {rule["id"]: rule for rule in client.request(proxy + "/api/rules")}
    probe = runpy.run_path(
        str(Path(__file__).with_name("platform-protocol-probes.py"))
    )["native_probe"]
    results = []
    for protocol, instance in sorted(state["instances"].items()):
        config = json.loads(rules[instance["ruleId"]]["configJson"])["behavior"]
        result = probe(
            protocol, config, instance["endpoints"], args.output, host=args.probe_host
        )
        results.append(result)
        save(args.output, "native-clients.json", results)
        print("PASS: formal rule native client " + protocol, flush=True)
    required = {
        "http",
        "smtp",
        "pop3",
        "imap",
        "ftp",
        "postgresql",
        "mysql",
        "mongodb",
        "smb",
        "ssh",
        "telnet",
        "mqtt",
        "vnc",
        "ldap",
    }
    deadline = time.monotonic() + 15
    while True:
        audits = {}
        for protocol, instance in state["instances"].items():
            page = client.request(
                proxy
                + f"/api/instances/{instance['id']}/audit-logs?page=1&pageSize=200"
            )
            audits[protocol] = page
        complete = all(
            {
                entry["metadata"]["authentication"]["outcome"]
                for entry in audits[protocol]["records"]
                if "authentication" in entry["metadata"]
            }
            >= {"accepted", "rejected"}
            for protocol in required
        )
        if complete or time.monotonic() > deadline:
            break
        time.sleep(0.2)
    save(args.output, "audit-events.json", audits)
    assert complete, (
        "structured accepted/rejected authentication audit was not delivered"
    )
    assert all(page["total"] > 0 for page in audits.values()), (
        "protocol events were not delivered"
    )
    for protocol in required:
        for entry in audits[protocol]["records"]:
            auth = entry["metadata"].get("authentication")
            if auth:
                assert auth["sessionId"] and auth["attemptId"] and auth["mechanism"]
        complete_material_outcomes = {
            entry["metadata"]["authentication"]["outcome"]
            for entry in audits[protocol]["records"]
            if entry["metadata"].get("authentication", {}).get("material") is not None
        }
        assert complete_material_outcomes >= {
            "accepted",
            "rejected",
        }, f"complete credential material missing: {protocol}"
    state["nativeProtocolsVerified"] = len(results)
    state["authenticationProtocolsVerified"] = sorted(required)
    save(args.output, "state.json", state)
    print(
        "PASS: 19 formal rule clients and complete authentication audits for 14 protocols",
        flush=True,
    )


def update(client, args, state):
    """拒绝被篡改的包，再导入正式新版本并检查运行实例保持完整。"""
    assert args.updated_rule_package, "updated rule package is required"
    proxy = state["proxy"]
    before = client.request(proxy + "/api/rule-package/current")
    before_instances = client.request(proxy + "/api/instances")
    corrupted = args.output / "tampered-rules.vprp"
    with (
        tarfile.open(args.updated_rule_package, "r:gz") as source,
        tarfile.open(corrupted, "w:gz") as destination,
    ):
        for entry in source.getmembers():
            if not entry.isfile():
                continue
            data = source.extractfile(entry).read()
            if entry.name == "rules.bin":
                data = data[:-1] + bytes([data[-1] ^ 1])
            entry.size = len(data)
            destination.addfile(entry, io.BytesIO(data))
    rejected = client.request(
        proxy + "/api/rule-package/import", upload=corrupted, expected_error=400
    )
    assert "signature" in rejected.get("message", "").lower(), rejected
    assert (
        client.request(proxy + "/api/rule-package/current")["version"]
        == before["version"]
    )
    save(args.output, "tampered-package-rejected.json", rejected)
    imported = client.request(
        proxy + "/api/rule-package/import", upload=args.updated_rule_package
    )
    assert imported["version"] != before["version"] and imported["ruleCount"] == 51
    after = client.request(proxy + "/api/instances")
    snapshot = lambda values: {
        entry["id"]: (entry["workloadId"], entry["endpoints"], entry["status"])
        for entry in values
    }
    assert snapshot(after) == snapshot(before_instances)
    assert len(client.request(proxy + "/api/rules")) == 51
    save(args.output, "rule-package-update.json", imported)
    state["updatedRulePackageVersion"] = imported["version"]
    state["tamperedPackageRejected"] = True
    save(args.output, "state.json", state)
    print(
        "PASS: tampered signature rejected and signed rule package updated with 19 running instances preserved",
        flush=True,
    )


def capture(client, args, state):
    """验证多端点整实例抓包，经代理下载并检查真实网络帧。"""
    proxy = state["proxy"]
    instance = state["instances"]["http"]
    path = proxy + f"/api/instances/{instance['id']}/pcap"
    started = client.request(path + "/start", {})
    assert started["pcapStatus"] == "capturing"
    rules = {entry["id"]: entry for entry in client.request(proxy + "/api/rules")}
    behavior = json.loads(rules[instance["ruleId"]]["configJson"])["behavior"]
    probe = runpy.run_path(
        str(Path(__file__).with_name("platform-protocol-probes.py"))
    )["native_probe"]
    probe("http", behavior, instance["endpoints"], args.output, host=args.probe_host)
    stopped = client.request(path + "/stop", {})
    assert stopped["pcapStatus"] == "ready", stopped["pcapStatus"]
    destination = args.output / "http-workload.pcap"
    client.download(path + "/download", destination)
    data = destination.read_bytes()
    assert len(data) > 24
    assert data[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"}
    endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    link_type = struct.unpack_from(endian + "I", data, 20)[0]
    assert link_type in {1, 101}, f"unsupported PCAP link type: {link_type}"
    offset = 24
    packets = 0
    ports = set()
    while offset < len(data):
        assert offset + 16 <= len(data)
        size = struct.unpack_from(endian + "I", data, offset + 8)[0]
        offset += 16
        frame = data[offset : offset + size]
        assert len(frame) == size
        offset += size
        packets += 1
        ip = 0 if link_type == 101 else 14
        if len(frame) >= ip + 20 and frame[ip] >> 4 == 4 and frame[ip + 9] == 6:
            tcp = ip + (frame[ip] & 15) * 4
            if tcp + 4 <= len(frame):
                ports.update(struct.unpack_from(">HH", frame, tcp))
    assert packets > 0
    expected = {endpoint["hostPort"] for endpoint in instance["endpoints"]}
    assert ports >= expected, (ports, expected)
    save(
        args.output,
        "capture.json",
        dict(passed=True, packets=packets, endpointPorts=sorted(expected)),
    )
    state["captureVerified"] = True
    save(args.output, "state.json", state)
    print(
        "PASS: whole-workload HTTP/HTTPS PCAP captured and downloaded through Master",
        flush=True,
    )


def operations(client, args, state):
    """验证套件业务操作经 Agent 回传，并保留可信用户和节点归属。"""
    page = client.request(
        "/api/v1/operation-logs/query",
        dict(
            page=1,
            pageSize=100,
            eventCodes=["suite_veydeck_protocol_simulation_instance_deployed"],
        ),
    )
    owned = {entry["id"] for entry in state["instances"].values()}
    deployed = [
        entry
        for entry in page["items"]
        if entry["eventCode"].endswith("instance_deployed")
        and (entry.get("target") or {}).get("id") in owned
        and entry["outcome"] == "success"
    ]
    save(args.output, "operation-logs.json", page)
    assert {entry["target"]["id"] for entry in deployed} == owned, (
        "deployment operation logs were not delivered to Master"
    )
    assert all(
        entry["actor"]["kind"] == "user"
        and entry["actor"]["displayName"] == "admin"
        and entry["origin"]["nodeId"] == "local"
        and entry["traceId"]
        for entry in deployed
    )
    state["operationLogsVerified"] = True
    save(args.output, "state.json", state)
    print(
        "PASS: Master operation logs retain trusted admin and local node provenance",
        flush=True,
    )


def cleanup(client, args, state):
    """只清理由本次验收创建的实例、套件和数据。"""
    proxy = state["proxy"]
    live = {entry["id"]: entry for entry in client.request(proxy + "/api/instances")}
    for protocol, instance in state["instances"].items():
        if instance["id"] in live:
            client.request(proxy + f"/api/instances/{instance['id']}/undeploy", {})
            client.request(
                proxy + f"/api/instances/{instance['id']}/audit-logs",
                expected_error=404,
            )
        print("PASS: workload and audit cleanup " + protocol, flush=True)
    assert client.request(proxy + "/api/instances") == [], (
        "unowned instances remain; refusing to uninstall suite"
    )
    catalog = client.request("/api/v1/suites/list")
    current = next(
        entry
        for entry in catalog["instances"]
        if entry["instanceId"] == state["suiteInstanceId"]
    )
    assert current["packageId"] == state["suitePackageId"], (
        "suite package changed outside acceptance run"
    )
    client.request(
        f"/api/v1/suite-instances/{state['suiteInstanceId']}/uninstall",
        dict(removeData=True),
    )
    assert all(
        entry["instanceId"] != state["suiteInstanceId"]
        for entry in client.request("/api/v1/suites/list")["instances"]
    )
    client.request(f"/api/v1/suite-packages/{state['suitePackageId']}", method="DELETE")
    state["cleanupVerified"] = True
    save(args.output, "state.json", state)
    save(
        args.output,
        "cleanup.json",
        dict(
            passed=True,
            workloadsRemoved=len(state["instances"]),
            suiteRemoved=True,
            removeData=True,
        ),
    )
    print(
        "PASS: all owned workloads, audits, captures and suite data cleaned through Master/Agent",
        flush=True,
    )


def main():
    """验收参数显式指定产物及本地 HTTPS 测试入口。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--phase",
        choices=[
            "install",
            "deploy",
            "exercise",
            "update",
            "capture",
            "operations",
            "cleanup",
            "all",
        ],
        default="all",
    )
    parser.add_argument("--refresh-protocol", action="append", default=[])
    parser.add_argument("--refresh-all", action="store_true")
    parser.add_argument("--with-tls", action="store_true")
    parser.add_argument("--port-base", type=int, default=24000)
    parser.add_argument("--keep-running", action="store_true")
    parser.add_argument("--probe-host", default="127.0.0.1")
    parser.add_argument("--base-url", default="https://127.0.0.1:17310")
    parser.add_argument("--insecure-local-tls", action="store_true")
    parser.add_argument("--suite-archive", type=Path, required=True)
    parser.add_argument("--rule-package", type=Path, required=True)
    parser.add_argument("--updated-rule-package", type=Path)
    parser.add_argument(
        "--output", type=Path, default=Path("target/platform-acceptance")
    )
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    state_file = args.output / "state.json"
    state = json.loads(state_file.read_text()) if state_file.exists() else {}
    client = Client(args.base_url, args.output, args.insecure_local_tls)
    client.request("/api/v1/auth/login", dict(username="admin", password="admin"))
    if args.phase in {"install", "all"}:
        install(client, args, state)
    if args.phase in {"deploy", "all"}:
        deploy(client, args, state)
    if args.phase in {"exercise", "all"}:
        exercise(client, args, state)
    if args.phase in {"update", "all"}:
        update(client, args, state)
    if args.phase in {"capture", "all"}:
        capture(client, args, state)
    if args.phase in {"operations", "all"}:
        operations(client, args, state)
    if args.phase == "cleanup" or (args.phase == "all" and not args.keep_running):
        cleanup(client, args, state)


if __name__ == "__main__":
    main()
