import socket, sys, threading
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from networkportscanner import (parse_ports, classify_target, check_authorization,
                                sanitize_banner, scan_ports, scan_port, exposure_note)

def test_parse_list(): assert parse_ports("443,22,80") == [22, 80, 443]
def test_parse_range(): assert parse_ports("8000-8002,22") == [22, 8000, 8001, 8002]
def test_parse_dedup(): assert parse_ports("80,80") == [80]
def test_parse_bad_port():
    with pytest.raises(ValueError): parse_ports("70000")
def test_parse_bad_range():
    with pytest.raises(ValueError): parse_ports("90-80")
def test_parse_too_many():
    with pytest.raises(ValueError): parse_ports("1-2000")
def test_classify_loopback(): assert classify_target("127.0.0.1") == ("127.0.0.1", "loopback")
def test_classify_private(): assert classify_target("192.168.1.10")[1] == "private"
def test_classify_public(): assert classify_target("8.8.8.8")[1] == "public"
def test_public_refused_without_flag():
    assert check_authorization("public", False) is not None
def test_public_allowed_with_flag():
    assert check_authorization("public", True) is None
def test_loopback_always_allowed():
    assert check_authorization("loopback", False) is None
def test_scan_public_raises():
    with pytest.raises(PermissionError): scan_ports("8.8.8.8", [53], delay=0)
def test_sanitize_banner():
    assert sanitize_banner(b"SSH-2.0-OpenSSH\r\n\x00\xff") == "SSH-2.0-OpenSSH...."
def test_open_port_and_banner():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]
    def serve():
        conn, _ = srv.accept(); conn.sendall(b"HELLO-LAB\r\n"); conn.close(); srv.close()
    threading.Thread(target=serve, daemon=True).start()
    r = scan_port("127.0.0.1", port, timeout=2, banner=True)
    assert r.state == "open" and "HELLO-LAB" in r.banner
def test_closed_loopback_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    assert scan_port("127.0.0.1", port, timeout=1).state == "closed"

def test_exposure_flags_open_control_plane_public():
    assert "REVIEW" in exposure_note(2375, "open", "public")
    assert "Docker" in exposure_note(2375, "open", "private")
def test_exposure_loopback_is_informational():
    note = exposure_note(6443, "open", "loopback")
    assert "loopback only" in note and "REVIEW" not in note
def test_exposure_never_flags_closed_or_ordinary():
    assert exposure_note(2375, "closed", "public") == ""
    assert exposure_note(443, "open", "public") == ""
