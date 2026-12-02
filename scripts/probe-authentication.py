#!/usr/bin/env python3
"""使用真实引擎、Python TLS 与 OpenSSL 验证认证；只使用合成凭据。"""

import argparse
import base64
import contextlib
import ftplib
import hashlib
import http.server
import imaplib
import json
import os
import poplib
import smtplib
import socket
import ssl
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path


def exact(stream, size):
    """读取完整消息，截断立即失败。"""
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise AssertionError("connection closed before complete response")
        data.extend(chunk)
    return bytes(data)


@contextlib.contextmanager
def engine(binary, output, config):
    """预检监听端口，启动测试进程并确保最终回收。"""
    for endpoint in config["endpoints"]:
        with socket.socket() as check:
            check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            check.bind(("0.0.0.0", endpoint["containerPort"]))
    with (output / f"{config['protocol']}.engine.log").open("wb") as log:
        process = subprocess.Popen(
            [binary],
            env={**os.environ, "VEYDECK_WORKLOAD_CONFIG_JSON": json.dumps(config)},
            stdout=log,
            stderr=log,
        )
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("engine failed to start; inspect engine.log")
                try:
                    with socket.create_connection(
                        ("127.0.0.1", config["endpoints"][0]["containerPort"]),
                        timeout=0.1,
                    ):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("engine did not become ready")
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def endpoint(name, port):
    """生成固定容器端口描述。"""
    return dict(endpointId=name, transport="tcp", hostPort=port, containerPort=port)


def mqtt(stream, password, expected):
    """完成 MQTT 认证与心跳，验证精确返回码。"""
    payload = (
        b"\0\x04MQTT\x04\xc2\0\x1e\0\x04test\0\x04user\0"
        + bytes([len(password)])
        + password
    )
    stream.sendall(bytes([0x10, len(payload)]) + payload)
    assert exact(stream, 4) == bytes([0x20, 2, 0, expected])
    if expected == 0:
        stream.sendall(b"\xc0\0")
        assert exact(stream, 2) == b"\xd0\0"
        stream.sendall(b"\xe0\0")


def vnc_response(password, challenge):
    """用独立 OpenSSL DES 实现生成挑战响应，包含 RFC 勘误位序。"""
    key = bytes(int(f"{value:08b}"[::-1], 2) for value in password.ljust(8, b"\0")[:8])
    return subprocess.run(
        [
            "openssl",
            "enc",
            "-des-ecb",
            "-provider",
            "legacy",
            "-K",
            key.hex(),
            "-nopad",
        ],
        input=challenge,
        capture_output=True,
        check=True,
    ).stdout


def vnc(password, expected, replay=None):
    """验证 VNC Auth、重放拒绝及单像素虚拟画面更新。"""
    with socket.create_connection(("127.0.0.1", 5900), timeout=4) as stream:
        assert exact(stream, 12) == b"RFB 003.008\n"
        stream.sendall(b"RFB 003.008\n")
        assert exact(stream, 2) == b"\x01\x02"
        stream.sendall(b"\x02")
        challenge = exact(stream, 16)
        response = replay if replay is not None else vnc_response(password, challenge)
        stream.sendall(response)
        assert int.from_bytes(exact(stream, 4), "big") == expected
        if expected == 0:
            stream.sendall(b"\x01")
            initialization = exact(stream, 24)
            assert initialization[:4] == b"\x01\x40\0\xc8"
            exact(stream, int.from_bytes(initialization[20:24], "big"))
            stream.sendall(b"\x03\0\0\0\0\0\0\x01\0\x01")
            update = exact(stream, 20)
            assert update[:4] == b"\0\0\0\x01"
        else:
            assert (
                exact(stream, int.from_bytes(exact(stream, 4), "big"))
                == b"Authentication failed"
            )
        return challenge, response


def mail_regressions(protocol, port, context):
    """以同一连接覆盖登录、TLS 状态重置、无效重认证和完整认证交换。"""
    stream = socket.create_connection(("127.0.0.1", port), timeout=4)
    reader = stream.makefile("rb")

    def command(value):
        stream.sendall(value + b"\r\n")
        response = reader.readline()
        assert response, "mail response was truncated"
        if protocol == "smtp":
            while response[3:4] == b"-":
                response = reader.readline()
                assert response
        return response

    def login(password=b"pass"):
        if protocol == "smtp":
            return command(b"AUTH PLAIN " + base64.b64encode(b"\0user\0" + password))
        if protocol == "pop3":
            assert command(b"USER user").startswith(b"+OK")
            return command(b"PASS " + password)
        return command(b"a LOGIN user " + password)

    def accepted(response):
        return response.startswith(
            b"235" if protocol == "smtp" else b"+OK" if protocol == "pop3" else b"a OK"
        )

    def protected_denied():
        if protocol == "smtp":
            assert command(b"MAIL FROM:<user@example.test>").startswith(b"530")
        elif protocol == "pop3":
            assert command(b"STAT").startswith(b"-ERR")
        else:
            assert command(b"a SELECT INBOX").startswith(b"a NO")

    try:
        assert reader.readline()
        if protocol == "smtp":
            assert command(b"EHLO test").startswith(b"250")
        assert accepted(login())
        upgrade = {"smtp": b"STARTTLS", "pop3": b"STLS", "imap": b"a STARTTLS"}[
            protocol
        ]
        response = command(upgrade)
        assert response.startswith(
            b"220" if protocol == "smtp" else b"+OK" if protocol == "pop3" else b"a OK"
        )
        reader.close()
        stream = context.wrap_socket(stream, server_hostname="localhost")
        reader = stream.makefile("rb")
        protected_denied()
        assert accepted(login())
        prefix = b"a AUTHENTICATE " if protocol == "imap" else b"AUTH "
        if protocol == "imap":
            assert command(prefix + b"PLAIN").startswith(b"+")
            assert not accepted(command(b"not-base64!"))
        else:
            assert not accepted(command(prefix + b"PLAIN not-base64!"))
        protected_denied()
        assert not accepted(login(b"nope"))
        protected_denied()
        foreign = base64.b64encode(b"admin\0user\0pass")
        if protocol == "imap":
            assert command(prefix + b"PLAIN").startswith(b"+")
            assert not accepted(command(foreign))
        else:
            assert not accepted(command(prefix + b"PLAIN " + foreign))
        protected_denied()
        if protocol == "imap":
            assert command(prefix + b"PLAIN").startswith(b"+")
            assert accepted(command(base64.b64encode(b"\0user\0pass")))
        else:
            assert accepted(login())
        if protocol == "smtp":
            assert command(b"AUTH LOGIN").startswith(b"334")
            assert command(base64.b64encode(b"user")).startswith(b"334")
            assert accepted(command(base64.b64encode(b"pass")))
        command(b"a LOGOUT" if protocol == "imap" else b"QUIT")
    finally:
        reader.close()
        stream.close()


def password_protocol_regressions(binary, output, common, identity, context, events):
    """验证 Redis 明文/TLS 的认证状态与 Telnet 密码原样匹配。"""

    def wait_for_audits(mechanism, count):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            received = sum(
                event.get("metadata", {}).get("authentication", {}).get("mechanism")
                == mechanism
                for event in events
            )
            if received >= count:
                return
            time.sleep(0.02)
        raise AssertionError(
            f"audit delivery timed out for {mechanism}: {received}/{count}"
        )

    config = dict(
        **common,
        protocol="redis",
        endpoints=[endpoint("main", 6379), endpoint("tls", 6380)],
        behavior=dict(
            require_auth=True,
            password=" pass ",
            command_responses=[dict(command="AUTH", response="OK")],
        ),
        tlsIdentity=identity,
    )
    with engine(binary, output, config):
        for port in [6379, 6380]:
            with socket.create_connection(("127.0.0.1", port), timeout=4) as raw:
                with contextlib.ExitStack() as stack:
                    stream = (
                        stack.enter_context(
                            context.wrap_socket(raw, server_hostname="localhost")
                        )
                        if port == 6380
                        else raw
                    )
                    reader = stack.enter_context(stream.makefile("rb"))

                    def redis(*args):
                        values = [value.encode() for value in args]
                        stream.sendall(
                            b"*"
                            + str(len(values)).encode()
                            + b"\r\n"
                            + b"".join(
                                b"$"
                                + str(len(value)).encode()
                                + b"\r\n"
                                + value
                                + b"\r\n"
                                for value in values
                            )
                        )
                        return reader.readline()

                    assert redis("PING").startswith(b"-NOAUTH")
                    assert redis("AUTH", " pass ") == b"+OK\r\n"
                    assert redis("PING") == b"+PONG\r\n"
                    assert redis("AUTH", "other", " pass ").startswith(b"-WRONGPASS")
                    assert redis("PING").startswith(b"-NOAUTH")
                    assert redis("AUTH", "default", " pass ") == b"+OK\r\n"
                    assert redis("AUTH", "pass").startswith(b"-WRONGPASS")
                    assert redis("PING").startswith(b"-NOAUTH")
                    assert redis("AUTH").startswith(b"-ERR")
                    assert redis("PING").startswith(b"-NOAUTH")
        wait_for_audits("redis_password", 10)
    config = dict(
        **common,
        protocol="telnet",
        endpoints=[endpoint("main", 23)],
        behavior=dict(
            credentials=[
                dict(username="user", password="pass"),
                dict(username="space", password=" pass "),
            ]
        ),
    )
    with engine(binary, output, config):
        for username, password, accepted in [
            ("user", "pass", True),
            ("user", "pass ", False),
            ("space", " pass ", True),
        ]:
            with socket.create_connection(("127.0.0.1", 23), timeout=4) as stream:

                def until(marker):
                    result = b""
                    while not result.endswith(marker):
                        value = stream.recv(1)
                        assert value, "Telnet response was truncated"
                        result += value
                        assert len(result) <= 8192
                    return result

                until(b"login: ")
                stream.sendall(username.encode() + b"\r\n")
                until(b"Password: ")
                stream.sendall(password.encode() + b"\r\n")
                if accepted:
                    until(b"$ ")
                    stream.sendall(b"exit\r\n")
                    until(b"logout\r\n")
                else:
                    until(b"Login incorrect\r\n")
        wait_for_audits("telnet_password", 3)


def run(args):
    """顺序启动独立测试实例，输出可追溯报告。"""
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    events = []

    class Callback(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            if self.headers.get("Authorization") != "Bearer synthetic-test-token":
                self.send_error(401)
                return
            events.append(
                json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            )
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    callback = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Callback)
    thread = threading.Thread(target=callback.serve_forever, daemon=True)
    thread.start()
    common = dict(
        schemaVersion=1,
        ruleId="authentication-acceptance",
        ruleName="Authentication acceptance",
        instanceId="authentication-acceptance",
        callbackUrl=f"http://127.0.0.1:{callback.server_port}/events",
        callbackToken="synthetic-test-token",
    )
    try:
        certificate, key = output / "certificate.pem", output / "private-key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout",
                str(key),
                "-out",
                str(certificate),
            ],
            check=True,
            capture_output=True,
        )
        key.chmod(0o600)
        config = dict(
            **common,
            protocol="mqtt",
            endpoints=[endpoint("main", 1883), endpoint("tls", 8883)],
            behavior=dict(
                allow_anonymous=True,
                credentials=[dict(username="user", password="pass")],
            ),
            tlsIdentity=dict(
                certificatePem=certificate.read_text(), privateKeyPem=key.read_text()
            ),
        )
        with engine(args.engine, output, config):
            context = ssl.create_default_context(cafile=str(certificate))
            for password, expected in [(b"nope", 5), (b"pass", 0)]:
                with socket.create_connection(("127.0.0.1", 8883), timeout=4) as raw:
                    with context.wrap_socket(
                        raw, server_hostname="localhost"
                    ) as stream:
                        mqtt(stream, password, expected)
            if not args.skip_nmap:
                command = [
                    args.nmap,
                    "-sT",
                    "-sV",
                    "--version-light",
                    "-Pn",
                    "-p",
                    "1883,8883",
                    "127.0.0.1",
                    "-oX",
                    str(output / "nmap.xml"),
                ]
                (output / "nmap-command.json").write_text(json.dumps(command))
                subprocess.run(command, check=True, capture_output=True, timeout=60)
                ports = ET.parse(output / "nmap.xml").findall(".//port")
                assert len(ports) == 2
                for port in ports:
                    service = port.find("service")
                    assert service is not None and service.get("method") == "probed"
                    assert service.get("name") in {"mqtt", "secure-mqtt"}
                    if port.get("portid") == "8883":
                        assert service.get("tunnel") == "ssl"
            time.sleep(0.3)
        config = dict(
            **common,
            protocol="vnc",
            endpoints=[endpoint("main", 5900)],
            behavior=dict(
                protocol_version="3.8", security_types=["vnc_auth"], password="vncpass"
            ),
        )
        with engine(args.engine, output, config):
            vnc(b"wrong", 1)
            challenge, response = vnc(b"vncpass", 0)
            replay_challenge, _ = vnc(b"vncpass", 1, replay=response)
            assert challenge != replay_challenge
            time.sleep(0.3)
        # 使用标准库客户端验证四种行协议及 LDAP 的升级入口。
        for protocol, port in (
            []
            if args.skip_upgrades
            else [
                ("smtp", 25),
                ("pop3", 110),
                ("imap", 143),
                ("ftp", 21),
                ("ldap", 389),
            ]
        ):
            credentials = [dict(username="user", password="pass")]
            behavior = dict(credentials=credentials)
            if protocol in {"smtp", "pop3", "imap"}:
                behavior["require_auth"] = True
                behavior["custom_responses"] = [
                    dict(command=command, response=response)
                    for command, response in {
                        "smtp": [("AUTH", "235 Authentication successful")],
                        "pop3": [("USER", "+OK"), ("PASS", "+OK"), ("AUTH", "+OK")],
                        "imap": [("LOGIN", "{tag} OK"), ("AUTHENTICATE", "{tag} OK")],
                    }[protocol]
                ]
            if protocol == "ldap":
                behavior["base_dn"] = "dc=test"
                credentials[0]["username"] = "cn=admin,dc=test"
            config = dict(
                **common,
                protocol=protocol,
                endpoints=[endpoint("main", port)],
                behavior=behavior,
                tlsIdentity=dict(
                    certificatePem=certificate.read_text(),
                    privateKeyPem=key.read_text(),
                ),
            )
            with engine(args.engine, output, config):
                if protocol in {"smtp", "pop3", "imap"}:
                    mail_regressions(protocol, port, context)
                if protocol == "smtp":
                    with smtplib.SMTP("127.0.0.1", port, timeout=4) as client:
                        client.starttls(context=context)
                        client.ehlo()
                        assert not client.has_extn("starttls")
                        assert client.login("user", "pass")[0] == 235
                elif protocol == "pop3":
                    client = poplib.POP3("127.0.0.1", port, timeout=4)
                    client.stls(context=context)
                    assert "STLS" not in client.capa()
                    client.user("user")
                    assert client.pass_("pass").startswith(b"+OK")
                    client.quit()
                elif protocol == "imap":
                    client = imaplib.IMAP4("127.0.0.1", port, timeout=4)
                    client.starttls(ssl_context=context)
                    assert b"STARTTLS" not in client.capabilities
                    assert client.login("user", "pass")[0] == "OK"
                    client.logout()
                elif protocol == "ftp":
                    client = ftplib.FTP_TLS(context=context, timeout=4)
                    client.connect("127.0.0.1", port)
                    client.auth()
                    assert client.login("user", "pass").startswith("230")
                    assert client.pwd().startswith("/")
                    for operation in [
                        lambda: client.sendcmd("PASS pass"),
                        lambda: client.login("user", "nope"),
                    ]:
                        try:
                            operation()
                            raise AssertionError(
                                "FTP accepted invalid reauthentication"
                            )
                        except ftplib.error_perm:
                            pass
                        try:
                            client.pwd()
                            raise AssertionError(
                                "FTP retained authorization after failed authentication"
                            )
                        except ftplib.error_perm:
                            pass
                        assert client.login("user", "pass").startswith("230")
                    client.quit()
                else:

                    def tlv(tag, body):
                        return bytes([tag, len(body)]) + body

                    def ldap(operation):
                        return tlv(0x30, tlv(2, b"\x01") + operation)

                    def reply(stream):
                        header = exact(stream, 2)
                        assert header[0] == 0x30 and header[1] < 128
                        return exact(stream, header[1])

                    with socket.create_connection(
                        ("127.0.0.1", port), timeout=4
                    ) as raw:
                        raw.sendall(
                            ldap(tlv(0x77, tlv(0x80, b"1.3.6.1.4.1.1466.20037")))
                        )
                        assert b"\x0a\x01\x00" in reply(raw)
                        with context.wrap_socket(
                            raw, server_hostname="localhost"
                        ) as secure:
                            bind = (
                                tlv(2, b"\x03")
                                + tlv(4, b"cn=admin,dc=test")
                                + tlv(0x80, b"pass")
                            )
                            secure.sendall(ldap(tlv(0x60, bind)))
                            assert b"\x0a\x01\x00" in reply(secure)
                            secure.sendall(ldap(tlv(0x42, b"")))
        if not args.skip_upgrades:
            password_protocol_regressions(
                args.engine,
                output,
                common,
                dict(
                    certificatePem=certificate.read_text(),
                    privateKeyPem=key.read_text(),
                ),
                context,
                events,
            )
        auth = [
            event
            for event in events
            if event["eventType"] == "auth_attempt"
            and "authentication" in event["metadata"]
        ]
        mqtt_auth = [
            event
            for event in auth
            if event["metadata"]["authentication"]["mechanism"] == "mqtt_password"
        ]
        assert {
            event["metadata"]["authentication"]["material"]["password_hex"]: event[
                "metadata"
            ]["authentication"]["outcome"]
            for event in mqtt_auth
        } == {"6e6f7065": "rejected", "70617373": "accepted"}
        assert all(
            event["endpointId"] == "tls" and event["clientIp"] == "127.0.0.1"
            for event in mqtt_auth
        )
        vnc_auth = [
            event["metadata"]["authentication"]
            for event in auth
            if event["metadata"]["authentication"]["mechanism"] == "vnc_auth"
        ]
        assert len(vnc_auth) == 3
        assert sorted(event["outcome"] for event in vnc_auth) == [
            "accepted",
            "rejected",
            "rejected",
        ]
        assert all(len(event["material"]["challenge_hex"]) == 32 for event in vnc_auth)
        if not args.skip_upgrades:
            for protocol, expected in [("smtp", 8), ("pop3", 7), ("imap", 7)]:
                matching = [
                    event
                    for event in auth
                    if event["metadata"]["authentication"]["mechanism"].startswith(
                        protocol + "_"
                    )
                ]
                assert len(matching) == expected, (protocol, len(matching))
                audits = [event["metadata"]["authentication"] for event in matching]
                assert sum(audit["outcome"] == "rejected" for audit in audits) == 3
                assert len({audit["attemptId"] for audit in audits}) == expected
                sessions = {audit["sessionId"] for audit in audits}
                assert len(sessions) == 2
                assert sorted(
                    sum(audit["sessionId"] == session for audit in audits)
                    for session in sessions
                ) == [1, expected - 1]
                for event in matching:
                    audit = event["metadata"]["authentication"]
                    assert event["payloadHex"] is None
                    assert (
                        event["summary"]
                        == f"{audit['mechanism']} authentication {audit['outcome']}"
                    )
                    if audit["material"]:
                        assert audit["material"]["password_hex"] in {
                            "70617373",
                            "6e6f7065",
                        }
        if not args.skip_upgrades:
            for mechanism, count, rejected in [
                ("ftp_password", 5, 2),
                ("redis_password", 10, 6),
                ("telnet_password", 3, 1),
            ]:
                matching = [
                    event
                    for event in auth
                    if event["metadata"]["authentication"]["mechanism"] == mechanism
                ]
                assert len(matching) == count, (mechanism, len(matching))
                assert (
                    sum(
                        event["metadata"]["authentication"]["outcome"] == "rejected"
                        for event in matching
                    )
                    == rejected
                )
                assert all(event["payloadHex"] is None for event in matching)
                assert all(
                    event["summary"]
                    == f"{mechanism} authentication {event['metadata']['authentication']['outcome']}"
                    for event in matching
                )
            redis_events = [
                event
                for event in auth
                if event["metadata"]["authentication"]["mechanism"] == "redis_password"
            ]
            assert {event["endpointId"] for event in redis_events} == {"main", "tls"}
            assert all(
                event["metadata"]["authentication"]["material"]["password_hex"]
                in {"207061737320", "70617373"}
                for event in redis_events
                if event["metadata"]["authentication"]["material"]
            )
        (output / "events.json").write_text(json.dumps(events, indent=2))
        metadata = dict(
            engineSha256=hashlib.sha256(Path(args.engine).read_bytes()).hexdigest()
        )
        if not args.skip_nmap:
            metadata["nmapVersion"] = subprocess.check_output(
                [args.nmap, "--version"], text=True
            ).splitlines()[0]
            metadata["probesSha256"] = hashlib.sha256(
                Path(args.nmap_data, "nmap-service-probes").read_bytes()
            ).hexdigest()
        (output / "environment.json").write_text(json.dumps(metadata, indent=2))
        (output / "results.json").write_text(
            json.dumps(
                dict(
                    **metadata,
                    passed=True,
                    authenticationEvents=len(auth),
                    mechanisms=dict(
                        Counter(
                            event["metadata"]["authentication"]["mechanism"]
                            for event in auth
                        )
                    ),
                    nmapChecked=not args.skip_nmap,
                    upgradesChecked=not args.skip_upgrades,
                ),
                indent=2,
            )
        )
        print(
            "PASS: MQTT over TLS, VNC Auth/replay/framebuffer"
            + (
                ""
                if args.skip_upgrades
                else ", SMTP/POP3/IMAP/FTP/LDAP TLS upgrades, mail/FTP/Redis/Telnet authentication state and audits"
            )
        )
    finally:
        callback.shutdown()
        callback.server_close()
        thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", default="target/debug/protocol-simulation-engine")
    parser.add_argument("--output", default="target/authentication-acceptance")
    parser.add_argument("--skip-nmap", action="store_true")
    parser.add_argument("--skip-upgrades", action="store_true")
    parser.add_argument("--nmap", default="nmap")
    parser.add_argument("--nmap-data", default="/usr/share/nmap")
    run(parser.parse_args())
