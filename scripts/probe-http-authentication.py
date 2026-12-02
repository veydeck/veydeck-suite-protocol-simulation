#!/usr/bin/env python3
"""使用真实 HTTP/HTTPS 客户端验证登录、会话、审计和漏洞路径优先级。"""

import argparse
import base64
import hashlib
import http.client
import http.server
import json
import runpy
import ssl
import subprocess
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from contextlib import closing
from pathlib import Path


def run(args):
    """在独立测试实例上执行合成认证，不访问真实管理服务。"""
    helpers = runpy.run_path(str(Path(__file__).with_name("probe-authentication.py")))
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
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
        capture_output=True,
        check=True,
    )
    key.chmod(0o600)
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
    password = "p@ss:+"
    config = dict(
        schemaVersion=1,
        protocol="http",
        ruleId="http-acceptance",
        ruleName="HTTP acceptance",
        instanceId="http-acceptance",
        callbackUrl=f"http://127.0.0.1:{callback.server_port}/events",
        callbackToken="synthetic-test-token",
        endpoints=[helpers["endpoint"]("main", 80), helpers["endpoint"]("tls", 443)],
        behavior=dict(
            server_header="nginx/1.24.0",
            credentials=[dict(username="admin", password=password)],
            exploit_paths=[
                dict(
                    path="/admin/cve",
                    trigger_method="POST",
                    response_status=418,
                    response_body="Synthetic CVE response",
                )
            ],
        ),
        tlsIdentity=dict(
            certificatePem=certificate.read_text(), privateKeyPem=key.read_text()
        ),
    )
    try:
        with helpers["engine"](args.engine, output, config):
            context = ssl.create_default_context(cafile=str(certificate))
            shared_ports = []
            for encrypted in [False, True]:

                def client():
                    if encrypted:
                        return http.client.HTTPSConnection(
                            "127.0.0.1", 443, context=context, timeout=5
                        )
                    return http.client.HTTPConnection("127.0.0.1", 80, timeout=5)

                def request(method, path, body=None, headers=None):
                    with closing(client()) as connection:
                        connection.request(method, path, body, headers or {})
                        response = connection.getresponse()
                        data = response.read()
                        assert response.getheader("Server") == "nginx/1.24.0"
                        return response.status, dict(response.getheaders()), data

                def login(username, secret):
                    return request(
                        "POST",
                        "/login",
                        urllib.parse.urlencode(
                            dict(username=username, password=secret)
                        ),
                        {
                            "Content-Type": "application/x-www-form-urlencoded",
                            "X-Forwarded-Proto": "https",
                        },
                    )

                status, headers, body = request("GET", "/")
                assert (
                    status == 200
                    and b'action="/login"' in body
                    and b'name="password"' in body
                )
                assert b"preventDefault" not in body
                assert request("GET", "/admin")[0] == 401

                # 同一个真实 TCP 连接上的两次认证必须共享连接关联标识。
                with closing(client()) as connection:
                    for secret, expected in [("wrong", 401), (password, 200)]:
                        authorization = base64.b64encode(
                            f"admin:{secret}".encode()
                        ).decode()
                        connection.request(
                            "GET",
                            "/admin",
                            headers={"Authorization": f"Basic {authorization}"},
                        )
                        response = connection.getresponse()
                        body = response.read()
                        assert response.status == expected
                        if expected == 200:
                            assert b"Service status: healthy" in body
                        else:
                            assert response.getheader("WWW-Authenticate").startswith(
                                "Basic "
                            )
                    shared_ports.append(connection.sock.getsockname()[1])
                assert request("GET", "/admin")[0] == 401

                status, headers, body = login("admin", "wrong")
                assert (
                    status == 200
                    and b"Authentication failed" in body
                    and "Set-Cookie" not in headers
                )
                status, headers, body = login("<script>bad</script>", password)
                assert (
                    status == 200
                    and b"<script>bad</script>" not in body
                    and "Set-Cookie" not in headers
                )
                status, headers, _ = login("admin", password)
                assert status == 303 and headers["Location"] == "/admin"
                value = headers["Set-Cookie"]
                assert (
                    "HttpOnly" in value
                    and "SameSite=Strict" in value
                    and "Max-Age=300" in value
                )
                assert ("; Secure" in value) == encrypted
                cookie = value.split(";", 1)[0]
                assert request("GET", "/admin", headers={"Cookie": cookie})[0] == 200
                bad = base64.b64encode(b"admin:wrong").decode()
                assert (
                    request(
                        "GET",
                        "/admin",
                        headers={"Cookie": cookie, "Authorization": f"Basic {bad}"},
                    )[0]
                    == 401
                )
                assert (
                    request("GET", "/admin", headers={"Cookie": f"{cookie}; {cookie}"})[
                        0
                    ]
                    == 401
                )
                assert request("GET", "/logout", headers={"Cookie": cookie})[0] == 405
                assert request("GET", "/admin", headers={"Cookie": cookie})[0] == 200
                status, headers, _ = request(
                    "POST", "/logout", headers={"Cookie": cookie}
                )
                assert status == 303 and "Max-Age=0" in headers["Set-Cookie"]
                assert request("GET", "/admin", headers={"Cookie": cookie})[0] == 401

                assert request("POST", "/admin/cve")[0] == 418
                assert (
                    request("GET", "/admin", headers={"Authorization": "Basic ???"})[0]
                    == 400
                )
                assert (
                    request(
                        "POST", "/login", "{}", {"Content-Type": "application/json"}
                    )[0]
                    == 415
                )
                assert (
                    request(
                        "POST",
                        "/login",
                        "username=admin&username=other&password=x",
                        {"Content-Type": "application/x-www-form-urlencoded"},
                    )[0]
                    == 400
                )
                assert (
                    request(
                        "POST",
                        "/login",
                        "x" * 20000,
                        {"Content-Type": "application/x-www-form-urlencoded"},
                    )[0]
                    == 413
                )

            if not args.skip_nmap:
                command = [
                    args.nmap,
                    "--datadir",
                    args.nmap_data,
                    "-sT",
                    "-sV",
                    "--version-light",
                    "-Pn",
                    "-p",
                    "80,443",
                    "127.0.0.1",
                    "-oX",
                    str(output / "nmap.xml"),
                ]
                (output / "nmap-command.json").write_text(json.dumps(command))
                subprocess.run(command, capture_output=True, check=True, timeout=60)
                ports = ET.parse(output / "nmap.xml").findall(".//port")
                assert len(ports) == 2
                for port in ports:
                    service = port.find("service")
                    assert service is not None and service.get("method") == "probed"
                    assert service.get("name") == "http"
                    if port.get("portid") == "443":
                        assert service.get("tunnel") == "ssl"
            for _ in range(100):
                auth = [
                    event for event in events if event["eventType"] == "auth_attempt"
                ]
                if len(auth) == 12:
                    break
                time.sleep(0.02)
            assert len(auth) == 12
            for endpoint in ["main", "tls"]:
                group = [event for event in auth if event["endpointId"] == endpoint]
                assert len(group) == 6
                assert (
                    sorted(
                        event["metadata"]["authentication"]["outcome"]
                        for event in group
                    )
                    == ["accepted"] * 2 + ["rejected"] * 4
                )
                assert {
                    event["metadata"]["authentication"]["mechanism"] for event in group
                } == {"http_basic", "http_form"}
                for event in group:
                    audit = event["metadata"]["authentication"]
                    assert audit["material"]["kind"] == "password"
                    assert audit["material"]["password_hex"] in {
                        password.encode().hex(),
                        b"wrong".hex(),
                    }
                    assert (
                        password not in event["summary"]
                        and "wrong" not in event["summary"]
                    )
            for port in shared_ports:
                group = [event for event in auth if event["clientPort"] == port]
                assert len(group) == 2
                assert (
                    len(
                        {
                            event["metadata"]["authentication"]["sessionId"]
                            for event in group
                        }
                    )
                    == 1
                )
                assert (
                    len(
                        {
                            event["metadata"]["authentication"]["attemptId"]
                            for event in group
                        }
                    )
                    == 2
                )
        (output / "events.json").write_text(json.dumps(events, indent=2))
        metadata = dict(
            engineSha256=hashlib.sha256(Path(args.engine).read_bytes()).hexdigest(),
            authenticationEvents=12,
            encryptedAndPlain=True,
            passed=True,
        )
        if not args.skip_nmap:
            metadata["nmapVersion"] = subprocess.check_output(
                [args.nmap, "--version"], text=True
            ).splitlines()[0]
            metadata["probesSha256"] = hashlib.sha256(
                Path(args.nmap_data, "nmap-service-probes").read_bytes()
            ).hexdigest()
        (output / "results.json").write_text(json.dumps(metadata, indent=2))
        print(
            "PASS: HTTP/HTTPS Basic, forms, sessions, logout, input limits, audit and CVE precedence"
        )
    finally:
        callback.shutdown()
        callback.server_close()
        thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", default="target/debug/protocol-simulation-engine")
    parser.add_argument("--output", default="target/http-authentication-acceptance")
    parser.add_argument("--skip-nmap", action="store_true")
    parser.add_argument("--nmap", default="nmap")
    parser.add_argument("--nmap-data", default="/usr/share/nmap")
    run(parser.parse_args())
