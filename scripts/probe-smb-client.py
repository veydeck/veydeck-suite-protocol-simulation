#!/usr/bin/env python3
"""使用 smbprotocol 实际客户端验证只读共享；仅使用合成账户。"""

import argparse
import hashlib
import http.server
import json
import logging
import runpy
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from smbprotocol.connection import Connection, Dialects
from smbprotocol.exceptions import SMBAuthenticationError, SMBResponseException
from smbprotocol.file_info import FileAllInformation, FileInformationClass
from smbprotocol.open import Open, SMB2QueryInfoRequest, SMB2QueryInfoResponse
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

base = runpy.run_path(str(Path(__file__).with_name("probe-smb-authentication.py")))
helpers = base["helpers"]
events = base["events"]
output = Path("target/smb-client-acceptance")
output.mkdir(parents=True, exist_ok=True)


def open_file(tree, name="", access=0x120089, options=0, disposition=1):
    """使用真实客户端发送 CREATE，而非手工构造报文。"""
    handle = Open(tree, name)
    handle.create(2, access, 0x80, 7, disposition, options)
    return handle


def denied(operation, expected=0xC0000022):
    """检查服务端返回的精确错误状态。"""
    try:
        operation()
    except SMBResponseException as error:
        assert error.status == expected, (hex(error.status), hex(expected))
    else:
        raise AssertionError("SMB operation unexpectedly succeeded")


def metadata(connection, session, tree, handle):
    """让客户端解码完整文件属性，验证不同节点的稳定编号。"""
    query = SMB2QueryInfoRequest()
    query["info_type"] = 1
    query["file_info_class"] = FileInformationClass.FILE_ALL_INFORMATION
    query["output_buffer_length"] = 65536
    query["file_id"] = handle.file_id
    response = connection.receive(
        connection.send(query, sid=session.session_id, tid=tree.tree_connect_id)
    )
    info_response = SMB2QueryInfoResponse()
    info_response.unpack(response["data"].get_value())
    info = FileAllInformation()
    info.unpack(info_response["buffer"].get_value())
    return info


def run(args):
    """执行签名会话中的共享访问与失败路径，并收集真实回调。"""
    logging.basicConfig(filename=output / "client.log", level=logging.DEBUG)
    callback = http.server.ThreadingHTTPServer(("127.0.0.1", 0), base["Callback"])
    threading.Thread(target=callback.serve_forever, daemon=True).start()
    binary = "target/debug/protocol-simulation-engine"
    config = dict(
        schemaVersion=1,
        protocol="smb",
        ruleId="smb-client-test",
        ruleName="SMB client test",
        instanceId="smb-client-test",
        callbackUrl=f"http://127.0.0.1:{callback.server_port}/events",
        callbackToken="synthetic-test-token",
        endpoints=[helpers["endpoint"]("main", 445)],
        behavior=dict(
            server_name="FILESRV01",
            domain="LAB",
            credentials=[dict(username="admin", password="pass")],
        ),
    )
    try:
        with helpers["engine"](binary, output, config):
            for dialect in [Dialects.SMB_2_0_2, Dialects.SMB_2_1_0]:
                connection = Connection(
                    uuid.uuid4(), "127.0.0.1", port=445, require_signing=True
                )
                try:
                    connection.connect(dialect=dialect, timeout=5)
                    session = Session(
                        connection,
                        username="LAB\\admin",
                        password="pass",
                        require_encryption=False,
                    )
                    session.connect()
                    assert session.signing_required
                    denied(
                        lambda: TreeConnect(session, r"\\127.0.0.1\Missing").connect(),
                        0xC00000CC,
                    )
                    tree = TreeConnect(session, r"\\127.0.0.1\Public")
                    tree.connect()
                    root = open_file(tree, options=1)
                    denied(
                        lambda: root.query_directory(
                            "*",
                            FileInformationClass.FILE_ID_BOTH_DIRECTORY_INFORMATION,
                            max_output=1,
                        ),
                        0xC0000023,
                    )
                    denied(lambda: root.read(0, 10), 0xC00000BA)
                    rows = root.query_directory(
                        "*", FileInformationClass.FILE_ID_BOTH_DIRECTORY_INFORMATION
                    )
                    assert [
                        row["file_name"].get_value().decode("utf-16-le") for row in rows
                    ] == ["README.txt"]
                    denied(
                        lambda: root.query_directory(
                            "*", FileInformationClass.FILE_ID_BOTH_DIRECTORY_INFORMATION
                        ),
                        0x80000006,
                    )
                    root_id = (
                        metadata(connection, session, tree, root)[
                            "internal_information"
                        ]
                        .get_value()["index_number"]
                        .get_value()
                    )
                    root.close()
                    handle = open_file(tree, "README.txt", options=0x40)
                    data = handle.read(0, 65536)
                    assert (
                        data
                        == b"Internal file service\r\nService status: healthy\r\nContact: IT Operations\r\n"
                    )
                    assert handle.read(9, 12) == data[9:21]
                    info = metadata(connection, session, tree, handle)
                    assert (
                        info["internal_information"]
                        .get_value()["index_number"]
                        .get_value()
                        != root_id
                    )
                    assert info["standard_information"].get_value()[
                        "end_of_file"
                    ].get_value() == len(data)
                    assert (
                        info["basic_information"]
                        .get_value()["file_attributes"]
                        .get_value()
                        & 1
                    )
                    denied(lambda: handle.read(0, 65536, min_length=65536), 0xC0000011)
                    denied(lambda: handle.read(len(data), 1), 0xC0000011)
                    denied(lambda: handle.write(b"overwrite", 0))
                    handle.close()
                    denied(lambda: open_file(tree, "README.txt", access=0x40000000))
                    denied(lambda: open_file(tree, "new.txt", disposition=2))
                    denied(lambda: open_file(tree, "..\\README.txt"), 0xC0000034)
                    handle = open_file(tree, "README.txt")
                    assert handle.read(0, 65536) == data
                    handle.close()
                    tree.disconnect()
                    session.disconnect()
                finally:
                    connection.disconnect()
            connection = Connection(
                uuid.uuid4(), "127.0.0.1", port=445, require_signing=True
            )
            try:
                connection.connect(dialect=Dialects.SMB_2_1_0, timeout=5)
                try:
                    Session(
                        connection,
                        username="LAB\\admin",
                        password="wrong",
                        require_encryption=False,
                    ).connect()
                except (SMBAuthenticationError, SMBResponseException):
                    pass
                else:
                    raise AssertionError("SMB accepted incorrect password")
            finally:
                connection.disconnect()
            deadline = time.monotonic() + 5
            while (
                time.monotonic() < deadline
                and sum(e["eventType"] == "auth_attempt" for e in events) < 3
            ):
                time.sleep(0.02)
            audits = [e for e in events if e["eventType"] == "auth_attempt"]
            assert len(audits) == 3
            assert (
                sum(
                    e["metadata"]["authentication"]["outcome"] == "accepted"
                    for e in audits
                )
                == 2
            )
            nmap_metadata = {}
            if not args.skip_nmap:
                command = [
                    args.nmap,
                    "--datadir",
                    args.nmap_data,
                    "-n",
                    "-Pn",
                    "-sT",
                    "-p",
                    "445",
                    "--script",
                    "smb-protocols",
                    "-oX",
                    str(output / "nmap.xml"),
                    "127.0.0.1",
                ]
                (output / "nmap.command.json").write_text(json.dumps(command, indent=2))
                result = subprocess.run(
                    command, capture_output=True, text=True, timeout=60
                )
                (output / "nmap.log").write_text(result.stdout + result.stderr)
                assert result.returncode == 0
                root = ET.parse(output / "nmap.xml").getroot()
                script = root.find(".//script[@id='smb-protocols']")
                assert script is not None
                dialects = [value.text for value in script.findall(".//elem")]
                assert "2:0:2" in dialects and "2:1:0" in dialects, dialects
                nmap_metadata = dict(
                    nmapVersion=subprocess.check_output(
                        [args.nmap, "--version"], text=True
                    ).splitlines()[0],
                    probesSha256=hashlib.sha256(
                        (Path(args.nmap_data) / "nmap-service-probes").read_bytes()
                    ).hexdigest(),
                )
        (output / "events.json").write_text(json.dumps(events, indent=2))
        (output / "results.json").write_text(
            json.dumps(
                dict(
                    passed=True,
                    client="smbprotocol 1.15.0",
                    **nmap_metadata,
                    dialects=["2.0.2", "2.1"],
                    authenticationEvents=3,
                    engineSha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                ),
                indent=2,
            )
        )
        print(
            "PASS: smbprotocol signed login, directory listing, reads, write denial and logout for SMB 2.0.2/2.1"
        )
    finally:
        (output / "events.json").write_text(json.dumps(events, indent=2))
        callback.shutdown()
        callback.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-nmap", action="store_true")
    parser.add_argument("--nmap", default="nmap")
    parser.add_argument("--nmap-data", default="/usr/share/nmap")
    run(parser.parse_args())
