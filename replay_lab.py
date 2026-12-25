"""Send synthetic audit records to a local HTTPS collector for packet analysis."""

import argparse
import json
import ssl
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"


def ssl_contexts(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Cloud SOC Lab")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address(HOST))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_path, key_path)
    client_context = ssl.create_default_context(cafile=str(cert_path))
    return server_context, client_context


def replay(port, source, received_path, manifest_path, tls_keys):
    records = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines()]
    received = []
    manifest = []

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/audit":
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 8192:
                self.send_error(413)
                return
            try:
                record = json.loads(self.rfile.read(size))
                event_id = int(self.headers["X-Lab-Event-Id"])
            except (ValueError, TypeError):
                self.send_error(400)
                return
            received.append(record)
            manifest.append({
                "event_id": event_id,
                "received_utc": datetime.now(timezone.utc).isoformat(),
                "transport_source_port": self.client_address[1],
                "tls": self.connection.version(),
                "eventTime": record["eventTime"],
                "eventName": record["eventName"],
                "sourceIPAddress": record["sourceIPAddress"],
            })
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory(prefix="cloudsoc-tls-") as temporary:
        server_context, client_context = ssl_contexts(Path(temporary))
        if tls_keys:
            tls_keys.parent.mkdir(parents=True, exist_ok=True)
            client_context.keylog_filename = str(tls_keys)
        with ThreadingHTTPServer((HOST, port), Collector) as server:
            server.socket = server_context.wrap_socket(server.socket, server_side=True)
            worker = Thread(target=server.serve_forever)
            worker.start()
            try:
                for event_id, record in enumerate(records, start=1):
                    connection = HTTPSConnection(HOST, server.server_port, context=client_context, timeout=5)
                    try:
                        connection.request("POST", "/audit", json.dumps(record), {
                            "Content-Type": "application/json",
                            "X-Lab-Event-Id": str(event_id),
                        })
                        response = connection.getresponse()
                        response.read()
                        if response.status != 204:
                            raise RuntimeError(f"Collector rejected event {event_id}: HTTP {response.status}")
                    finally:
                        connection.close()
            finally:
                server.shutdown()
                worker.join()

    if received != records:
        raise RuntimeError("Received records differ from the input events")
    for path, items in ((received_path, received), (manifest_path, manifest)):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(item) + "\n" for item in items), encoding="utf-8")
    print(f"Verified {len(received)} HTTPS audit messages over {dict(Counter(r['tls'] for r in manifest))}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--tls-keys", type=Path, help="Optional key log for decoding this test capture")
    args = parser.parse_args()
    replay(
        args.port,
        ROOT / "output/cloud_audit_logs.json",
        ROOT / "evidence/received_audit_logs.json",
        ROOT / "evidence/replay_manifest.jsonl",
        args.tls_keys,
    )
