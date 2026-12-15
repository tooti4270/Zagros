"""SAN-drift reissue: multi-SAN certs, CA/key preserved."""
from app.cores.drivers.openconnect.backend import LocalOpenConnectBackend
from app.cores.drivers.strongswan.backend import LocalStrongSwanBackend
from app.cores.pki import cert_sans


def test_strongswan_multi_san_and_drift_preserves_ca(tmp_path):
    backend = LocalStrongSwanBackend({"work_dir": str(tmp_path / "ss")})
    first = backend.ensure_pki("203.0.113.7")
    sans = cert_sans(backend.pki_paths()["server_crt"])
    assert {"IP:203.0.113.7", "DNS:zagros-ipsec"} <= sans
    # no drift -> same cert
    assert backend.ensure_pki("203.0.113.7")["server_crt"] == first["server_crt"]
    # drift -> reissued, CA preserved
    second = backend.ensure_pki("198.51.100.9")
    assert second["ca_crt"] == first["ca_crt"]
    assert second["server_crt"] != first["server_crt"]
    sans = cert_sans(backend.pki_paths()["server_crt"])
    assert {"IP:198.51.100.9", "DNS:zagros-ipsec"} <= sans


def test_openconnect_multi_san_and_drift(tmp_path):
    backend = LocalOpenConnectBackend({"work_dir": str(tmp_path / "oc")})
    backend.ensure_server_cert("203.0.113.7")
    sans = cert_sans(backend.cert_path)
    assert {"IP:203.0.113.7", "DNS:zagros-openconnect"} <= sans
    key_before = open(backend.key_path).read()
    backend.ensure_server_cert("198.51.100.9")
    assert open(backend.key_path).read() == key_before
    sans = cert_sans(backend.cert_path)
    assert {"IP:198.51.100.9", "DNS:zagros-openconnect"} <= sans
