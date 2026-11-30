import io
import socket
import struct
import threading
import zipfile

import pytest
from botocore.stub import Stubber
from sqlalchemy import select

from app import crypto, deps, main
from app import models as m
from app.compliance import evidence as ev
from app.compliance.questionnaire import load_pack
from tests.conftest import ADMIN, hdr, make_tenant, tenant_id_of
from tests.fake_evidence import FakeScanner, MemoryStore

PACK = load_pack()
PDF = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 20


def zip_of(*names, size=10):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n in names:
            z.writestr(n, b"x" * size)
    return b.getvalue()


DOCX = zip_of("[Content_Types].xml", "word/document.xml")
XLSX = zip_of("[Content_Types].xml", "xl/workbook.xml")


# ---- type detection
@pytest.mark.parametrize("data,kind", [(PDF, "pdf"), (PNG, "png"), (JPG, "jpeg"), (DOCX, "docx"), (XLSX, "xlsx"),
                                        ("Policy v1 - ünïcode ok\n".encode(), "text")])
def test_detects_supported_types_from_content(data, kind):
    assert ev.detect_type(data) == kind


@pytest.mark.parametrize("data,kind", [
    (b"", "empty"), (b"MZ\x90\x00" + b"\x01" * 50, "unsupported_type"),             # an executable, whatever its name says
    (b"\x7fELF\x02\x01\x01", "unsupported_type"), (b"text\x00with nul", "unsupported_type"),
    (b"\xff\xfe\xfa invalid utf8 \xc3\x28", "unsupported_type"), (zip_of("a.txt"), "unsupported_type"),
    (b"PK\x03\x04 not really a zip", "unsupported_type"), (b"<html><script>alert(1)</script></html>\x00", "unsupported_type"),
])
def test_rejects_everything_else(data, kind):
    with pytest.raises(ev.EvidenceError) as e:
        ev.detect_type(data)
    assert e.value.kind == kind


def test_size_limit_is_configurable(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_MAX_UPLOAD_MB", "0.01")
    with pytest.raises(ev.EvidenceError) as e:
        ev.detect_type(PDF + b"x" * 20_000)
    assert e.value.kind == "too_large"
    monkeypatch.setenv("COMPLIANCE_MAX_UPLOAD_MB", "junk")
    assert ev.max_bytes() == ev.MAX_BYTES_DEFAULT


def test_zip_bombs_are_rejected():
    many = zip_of(*[f"word/f{i}.xml" for i in range(2001)], "[Content_Types].xml", size=1)
    with pytest.raises(ev.EvidenceError) as e:
        ev.detect_type(many)
    assert e.value.kind == "unsafe"
    big = zip_of("[Content_Types].xml", "word/document.xml", size=101 * 1024 * 1024)
    assert len(big) < ev.max_bytes()                                                     # small on the wire, huge when unpacked
    with pytest.raises(ev.EvidenceError) as e:
        ev.detect_type(big)
    assert e.value.kind == "unsafe"


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd", "passwd.pdf"), ("C:\\Users\\a\\policy.docx", "policy.pdf"), ("my policy (v2).pdf", "my policy (v2).pdf"),
    ("evil\r\nname.pdf", "evil__name.pdf"), ("<script>.pdf", "_script_.pdf".replace("_script_", "script")), ("", "evidence.pdf"),
    ("....", "evidence.pdf"), ("résumé.pdf", "r_sum.pdf"), ("a" * 300 + ".pdf", "a" * 80 + ".pdf"), ("x.exe", "x.pdf"),
])
def test_display_names_are_safe_labels_with_the_detected_extension(raw, expected):
    assert ev.display_name(raw, "pdf") == expected


def test_object_keys_are_random_and_tenant_scoped():
    a, b = ev.new_key(7), ev.new_key(7)
    assert a != b and a.startswith("evidence/7/") and len(a) > 40


# ---- clamd client against a stand-in server (NOT a real clamd)
def serve(reply: bytes, received: list):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        buf = b""
        while True:
            part = c.recv(65536)
            if not part:
                break
            buf += part
            if buf.endswith(b"\x00\x00\x00\x00") and buf.startswith(b"zINSTREAM\0"):
                break
        received.append(buf)
        c.sendall(reply)
        c.close()
        srv.close()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def test_clamd_client_speaks_instream_and_reads_the_verdict():
    got = []
    port = serve(b"stream: OK\0", got)
    assert ev.ClamdScanner("127.0.0.1", port).scan(b"hello") is True
    raw = got[0]
    assert raw.startswith(b"zINSTREAM\0") and raw[10:14] == struct.pack("!I", 5) and raw[14:19] == b"hello" and raw.endswith(b"\0\0\0\0")


def test_clamd_chunks_large_input_and_reports_infected():
    got = []
    port = serve(b"stream: Eicar-Test-Signature FOUND\0", got)
    assert ev.ClamdScanner("127.0.0.1", port).scan(b"x" * 150_000) is False
    assert got[0].count(struct.pack("!I", 65536)) >= 2


@pytest.mark.parametrize("reply", [b"INSTREAM size limit exceeded. ERROR\0", b"", b"garbage\0"])
def test_clamd_errors_are_unavailable_never_clean(reply):
    port = serve(reply, [])
    with pytest.raises(ev.ScanUnavailable):
        ev.ClamdScanner("127.0.0.1", port).scan(b"data")


def test_clamd_not_running_is_unavailable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(ev.ScanUnavailable):
        ev.ClamdScanner("127.0.0.1", port, timeout=1).scan(b"data")


# ---- stores
def test_file_store_encrypts_at_rest_and_refuses_path_tricks(tmp_path, monkeypatch):
    monkeypatch.setenv("ENCRYPTION_KEY", "pmk4rLjVoT8ZvZ7mP1m3vJq3m3sY1o8N2yq4xA1B2c0=")
    s = ev.FileStore(str(tmp_path))
    s.put("evidence/1/abc", b"top secret policy text")
    on_disk = (tmp_path / "evidence/1/abc").read_bytes()
    assert b"top secret" not in on_disk and s.get("evidence/1/abc") == b"top secret policy text"
    s.delete("evidence/1/abc")
    s.delete("evidence/1/abc")                                       # idempotent
    with pytest.raises(ev.StoreError) as e:
        s.get("evidence/1/abc")
    assert e.value.reason == "not_found"
    for bad in ("../outside", "evidence/../../outside", "/etc/passwd"):
        with pytest.raises(ev.StoreError):
            s.put(bad, b"x")
    assert not (tmp_path.parent / "outside").exists()
    assert crypto.CryptoError


def test_s3_store_uses_kms_and_hides_aws_text():
    import boto3
    c = boto3.client("s3", region_name="us-east-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    with Stubber(c) as st:
        st.add_response("put_object", {}, {"Bucket": "b", "Key": "k", "Body": b"d", "ServerSideEncryption": "aws:kms", "SSEKMSKeyId": "alias/ev"})
        ev.S3Store("b", "alias/ev", client=c).put("k", b"d")
        st.add_client_error("put_object", "AccessDenied", "User arn:aws:iam::123456789012:user/x denied on bucket-secret-name")
        with pytest.raises(ev.StoreError) as e:
            ev.S3Store("b", "alias/ev", client=c).put("k", b"d")
        assert e.value.reason == "unavailable" and "bucket-secret-name" not in repr(e.value)
        st.add_client_error("get_object", "NoSuchKey", "x")
        with pytest.raises(ev.StoreError) as e:
            ev.S3Store("b", client=c).get("k")
        assert e.value.reason == "not_found"
        st.add_client_error("delete_object", "InternalError", "x")
        with pytest.raises(ev.StoreError):
            ev.S3Store("b", client=c).delete("k")


# ---- the API
class Env:
    def __init__(self, client, Session, store, scanner, name="A", enable=True):
        self.client, self.Session, self.store, self.scanner = client, Session, store, scanner
        self.key = make_tenant(client, name)
        self.tid = tenant_id_of(Session, name)
        if enable:
            client.put(f"/admin/tenants/{self.tid}/compliance", json={"enabled": True}, headers=ADMIN)
        self.admin, self.emp = hdr(self.key, f"admin@{name}.com"), hdr(self.key, "emp@x.com")
        self.aid = None
        if enable:
            self.aid = client.post("/compliance/assessments", json={"frameworks": ["baseline", "india"]}, headers=self.admin).json()["id"]

    def up(self, data, control="gov-owner", name="policy.pdf", headers=None, aid=None):
        return self.client.post(f"/compliance/assessments/{aid or self.aid}/evidence/{control}", params={"filename": name},
                                content=data, headers=headers or self.admin)


@pytest.fixture()
def rig(client, Session):
    store, scanner = MemoryStore(), FakeScanner()
    main.app.dependency_overrides[deps.get_evidence_store] = lambda: store
    main.app.dependency_overrides[deps.get_virus_scanner] = lambda: scanner
    r = type("R", (), {})()
    r.client, r.Session, r.store, r.scanner = client, Session, store, scanner
    r.env = lambda name="A", enable=True: Env(client, Session, store, scanner, name, enable)
    return r


def rows(Session, model):
    with Session() as db:
        return db.scalars(select(model)).all()


def test_upload_list_download_delete_roundtrip(rig):
    e = rig.env()
    r = e.up(PDF, name="../../My Policy.docx")
    assert r.status_code == 201
    f = r.json()
    assert f["name"] == "My Policy.pdf" and f["type"] == "pdf" and f["size_bytes"] == len(PDF) and "object_key" not in f
    (stored,) = rows(rig.Session, m.EvidenceFile)
    assert rig.store.objects[stored.object_key] == PDF and "My Policy" not in stored.object_key and stored.tenant_id == e.tid
    assert rig.scanner.scanned == [len(PDF)]
    assert rig.client.get(f"/compliance/assessments/{e.aid}/evidence", headers=e.admin).json()[0]["id"] == f["id"]
    assert rig.client.get(f"/compliance/assessments/{e.aid}/evidence", params={"control_id": "other"}, headers=e.admin).json() == []
    ctl = next(c for d in rig.client.get(f"/compliance/assessments/{e.aid}", headers=e.admin).json()["domains"] for c in d["controls"] if c["id"] == "gov-owner")
    assert [x["name"] for x in ctl["evidence"]] == ["My Policy.pdf"]
    d = rig.client.get(f"/compliance/evidence/{f['id']}", headers=e.admin)
    assert d.content == PDF and d.headers["content-type"] == "application/pdf" and d.headers["x-content-type-options"] == "nosniff"
    assert d.headers["content-disposition"] == 'attachment; filename="My Policy.pdf"' and "sandbox" in d.headers["content-security-policy"]
    assert rig.client.delete(f"/compliance/evidence/{f['id']}", headers=e.admin).json() == {"deleted": True}
    assert rig.store.objects == {} and rows(rig.Session, m.EvidenceFile) == []
    events = [a.event for a in rows(rig.Session, m.AuditLog)]
    assert "compliance.evidence_uploaded" in events and "compliance.evidence_deleted" in events


def test_a_spoofed_type_is_refused_whatever_the_name_or_content_type_says(rig):
    e = rig.env()
    r = e.up(b"MZ\x90\x00" + b"\x01" * 100, name="report.pdf", headers={**e.admin, "Content-Type": "application/pdf"})
    assert r.status_code == 415 and rig.store.objects == {} and rows(rig.Session, m.EvidenceFile) == []
    assert e.up(b"").status_code == 422
    assert e.up(zip_of("a.txt")).status_code == 415


def test_size_limits_apply_by_declared_length_and_by_actual_stream(rig, monkeypatch):
    e = rig.env()
    monkeypatch.setenv("COMPLIANCE_MAX_UPLOAD_MB", "0.01")
    assert e.up(PDF + b"x" * 20_000).status_code == 413
    assert rig.scanner.scanned == [] and rig.store.objects == {}                        # rejected before scanning


def test_infected_files_are_rejected_and_nothing_is_stored(rig):
    e = rig.env()
    r = e.up(PDF + b"EICAR-TEST")
    assert r.status_code == 422 and "virus" in r.json()["detail"] and rig.store.objects == {} and rows(rig.Session, m.EvidenceFile) == []
    assert "compliance.evidence_rejected" in [a.event for a in rows(rig.Session, m.AuditLog)]


def test_a_missing_or_failing_scanner_fails_closed(rig, client):
    e = rig.env()
    rig.scanner.down = True
    assert e.up(PDF).status_code == 503 and rig.store.objects == {}
    main.app.dependency_overrides[deps.get_virus_scanner] = lambda: None
    assert e.up(PDF).status_code == 503
    main.app.dependency_overrides[deps.get_virus_scanner] = lambda: rig.scanner
    main.app.dependency_overrides[deps.get_evidence_store] = lambda: None
    assert e.up(PDF).status_code == 503
    assert rows(rig.Session, m.EvidenceFile) == []


def test_store_failure_leaves_no_row_and_failed_delete_keeps_it(rig):
    e = rig.env()
    rig.store.fail_put = True
    assert e.up(PDF).status_code == 503 and rows(rig.Session, m.EvidenceFile) == []
    rig.store.fail_put = False
    fid = e.up(PDF).json()["id"]
    rig.store.fail_delete = True
    assert rig.client.delete(f"/compliance/evidence/{fid}", headers=e.admin).status_code == 503
    assert len(rows(rig.Session, m.EvidenceFile)) == 1 and len(rig.store.objects) == 1


def test_limits_per_control_and_per_tenant(rig, monkeypatch):
    e = rig.env()
    for i in range(10):
        assert e.up(PDF + bytes([i])).status_code == 201
    assert e.up(PDF).status_code == 409
    assert e.up(PDF, control="gov-policy").status_code == 201                       # another control is fine
    monkeypatch.setenv("COMPLIANCE_TENANT_MAX_MB", "0.0001")
    assert e.up(PDF, control="acc-mfa").status_code == 413


def test_validation_of_assessment_and_control(rig):
    e = rig.env()
    assert e.up(PDF, control="no-such").status_code == 404
    assert e.up(PDF, control="us-notice").status_code == 404                        # not in this assessment's frameworks
    assert e.up(PDF, aid=9999).status_code == 404
    fid = e.up(PDF).json()["id"]
    rig.client.post(f"/compliance/assessments/{e.aid}/archive", headers=e.admin)
    assert e.up(PDF).status_code == 409
    assert rig.client.delete(f"/compliance/evidence/{fid}", headers=e.admin).status_code == 409
    assert rig.client.get(f"/compliance/evidence/{fid}", headers=e.admin).status_code == 200      # read stays possible


def test_permissions_module_gate_and_staff_have_no_access(rig, client):
    e = rig.env()
    fid = e.up(PDF).json()["id"]
    off = rig.env("B", enable=False)
    for call in (lambda h: client.post(f"/compliance/assessments/{e.aid}/evidence/gov-owner", content=PDF, headers=h),
                 lambda h: client.get(f"/compliance/assessments/{e.aid}/evidence", headers=h),
                 lambda h: client.get(f"/compliance/evidence/{fid}", headers=h),
                 lambda h: client.delete(f"/compliance/evidence/{fid}", headers=h)):
        assert call(e.emp).status_code == 403
        assert call(off.admin).status_code == 403
        assert call({"X-API-Key": "bad"}).status_code in (401, 403, 422)
    assert len(rows(rig.Session, m.EvidenceFile)) == 1


def test_tenant_isolation_of_evidence(rig, client):
    a, b = rig.env("A"), rig.env("B")
    fid = a.up(PDF).json()["id"]
    assert client.get(f"/compliance/evidence/{fid}", headers=b.admin).status_code == 404
    assert client.delete(f"/compliance/evidence/{fid}", headers=b.admin).status_code == 404
    assert client.get(f"/compliance/assessments/{a.aid}/evidence", headers=b.admin).status_code == 404
    assert b.up(PDF, aid=a.aid).status_code == 404
    assert client.get(f"/compliance/assessments/{b.aid}/evidence", headers=b.admin).json() == []
    assert len(rig.store.objects) == 1 and len(rows(rig.Session, m.EvidenceFile)) == 1


def test_no_file_content_in_audit_or_database_text(rig):
    e = rig.env()
    e.up(b"%PDF-1.7 TOPSECRET-CONTENT-123")
    blob = " ".join(f"{a.event} {a.detail}" for a in rows(rig.Session, m.AuditLog))
    blob += " ".join(str(vars(f)) for f in rows(rig.Session, m.EvidenceFile))
    assert "TOPSECRET" not in blob
