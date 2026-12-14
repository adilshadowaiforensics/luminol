"""tools/make_sbom.py: every shipped file listed with its own SHA-256 and the right licence, deterministic output.
Synthetic zip only (no network, no release needed)."""
import hashlib
import json
import os
import subprocess
import sys
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "make_sbom.py")
FILES = {
    "LUMINOL.cmd": b"@echo off\r\n",
    "Luminol-Check.ps1": b"$LuminolVersion = '9.8.7'\r\n",
    "LICENSE": b"Apache License\n",
    "SHA256SUMS.txt": b"abc  LUMINOL.cmd\n",
    "ui/assets/luminol.ico": b"\x00\x00\x01\x00",
    "ui/assets/fonts/IBMPlexSans-400.ttf": b"\x00\x01\x00\x00font",
    "ui/assets/fonts/OFL.txt": b"SIL OPEN FONT LICENSE Version 1.1\n",
    "ui/assets/fonts/README.txt": b"IBM Plex fonts used by ...\n",
}


def make_zip(path, files=FILES, top="LUMINOL-Check-9.8.7/"):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(files):
            z.writestr(top + name, files[name])


def run(zip_path, out_path):
    p = subprocess.run([sys.executable, "-I", TOOL, str(zip_path), str(out_path)], capture_output=True, text=True)
    return p


def test_every_file_with_hash_licence_and_runtime(tmp_path):
    z = tmp_path / "LUMINOL-Check-9.8.7.zip"
    make_zip(z)
    out = tmp_path / "sbom.cdx.json"
    p = run(z, out)
    assert p.returncode == 0, p.stdout + p.stderr
    bom = json.loads(out.read_text(encoding="ascii"))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    meta = bom["metadata"]["component"]
    assert meta["version"] == "9.8.7"
    assert meta["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256(z.read_bytes()).hexdigest()}]
    files = {c["name"]: c for c in bom["components"] if c["type"] == "file"}
    assert set(files) == set(FILES)
    for name, data in FILES.items():
        assert files[name]["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}], name
    licence = {n: c["licenses"][0]["license"]["id"] for n, c in files.items()}
    assert licence["ui/assets/fonts/IBMPlexSans-400.ttf"] == "OFL-1.1"
    assert licence["ui/assets/fonts/OFL.txt"] == "OFL-1.1"
    assert licence["ui/assets/fonts/README.txt"] == "Apache-2.0"  # our own note about the fonts
    assert licence["Luminol-Check.ps1"] == "Apache-2.0" and licence["ui/assets/luminol.ico"] == "Apache-2.0"
    runtime = [c for c in bom["components"] if c["type"] == "platform"]
    assert len(runtime) == 1 and runtime[0]["name"] == "Windows PowerShell" and runtime[0]["version"] == "5.1"
    deps = bom["dependencies"][0]
    assert deps["ref"] == meta["bom-ref"] and runtime[0]["bom-ref"] in deps["dependsOn"]
    assert len(deps["dependsOn"]) == len(FILES) + 1


def test_output_is_byte_identical_across_runs(tmp_path):
    z = tmp_path / "LUMINOL-Check-9.8.7.zip"
    make_zip(z)
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    assert run(z, a).returncode == 0 and run(z, b).returncode == 0
    assert a.read_bytes() == b.read_bytes()


def test_different_zip_gives_different_serial(tmp_path):
    z1, z2 = tmp_path / "one" / "LUMINOL-Check-9.8.7.zip", tmp_path / "two" / "LUMINOL-Check-9.8.7.zip"
    z1.parent.mkdir()
    z2.parent.mkdir()
    make_zip(z1)
    make_zip(z2, dict(FILES, **{"LUMINOL.cmd": b"@echo on\r\n"}))
    o1, o2 = tmp_path / "o1.json", tmp_path / "o2.json"
    assert run(z1, o1).returncode == 0 and run(z2, o2).returncode == 0
    assert json.loads(o1.read_text())["serialNumber"] != json.loads(o2.read_text())["serialNumber"]


@pytest.mark.parametrize("name,top", [("other.zip", "LUMINOL-Check-9.8.7/"),
                                      ("LUMINOL-Check-9.8.7.zip", "Wrong-Top/")])
def test_refuses_what_is_not_a_release_zip(tmp_path, name, top):
    z = tmp_path / name
    make_zip(z, top=top)
    p = run(z, tmp_path / "out.json")
    assert p.returncode != 0
    assert not (tmp_path / "out.json").exists()
