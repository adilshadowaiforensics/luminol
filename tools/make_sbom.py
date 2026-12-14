"""CycloneDX 1.6 SBOM for one LUMINOL release zip: every shipped file with its SHA-256 and licence, plus the runtime.

    python tools/make_sbom.py LUMINOL-Check-0.1.1.zip LUMINOL-Check-0.1.1.cdx.json

Reads only the zip. Standard library only. Deterministic: the same zip always gives byte-identical output (no clock,
serial number derived from the zip's SHA-256), so anyone can regenerate it and compare.

Licences: LUMINOL's own files are Apache-2.0 (LICENSE). The bundled IBM Plex fonts and their licence text are
OFL-1.1 (ui/assets/fonts/OFL.txt). Windows PowerShell 5.1 is required at run time and is not shipped in the zip.
"""
import hashlib
import json
import re
import sys
import uuid
import zipfile

SUPPLIER = "Adil Ali, trading as Shadow AI Forensics"
REPO = "https://github.com/adilshadowaiforensics/luminol"
FONT_LICENSED = re.compile(r"^ui/assets/fonts/(.+\.ttf|OFL\.txt)$")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def licence_for(path):
    return "OFL-1.1" if FONT_LICENSED.match(path) else "Apache-2.0"


def build(zip_path):
    with open(zip_path, "rb") as f:
        zip_bytes = f.read()
    zip_name = zip_path.replace("\\", "/").rsplit("/", 1)[-1]
    m = re.match(r"^LUMINOL-Check-(\d+\.\d+\.\d+)\.zip$", zip_name)
    if not m:
        raise SystemExit(f"not a LUMINOL release zip name: {zip_name}")
    version = m.group(1)
    top = f"LUMINOL-Check-{version}/"
    app_ref = f"luminol-check@{version}"
    runtime_ref = "platform:windows-powershell@5.1"
    files = []
    with zipfile.ZipFile(zip_path) as z:
        for info in sorted(z.infolist(), key=lambda i: i.filename):
            if info.is_dir():
                continue
            if not info.filename.startswith(top):
                raise SystemExit(f"entry outside {top}: {info.filename}")
            path = info.filename[len(top):]
            files.append({
                "type": "file",
                "bom-ref": f"file:{path}",
                "name": path,
                "hashes": [{"alg": "SHA-256", "content": sha256(z.read(info))}],
                "licenses": [{"license": {"id": licence_for(path)}}],
            })
    if not files:
        raise SystemExit("zip has no files")
    zip_sha = sha256(zip_bytes)
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"{REPO}/releases/{zip_name}#{zip_sha}")),
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": app_ref,
                "name": "LUMINOL Check",
                "version": version,
                "supplier": {"name": SUPPLIER, "url": ["https://shadowaiforensics.com"]},
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "hashes": [{"alg": "SHA-256", "content": zip_sha}],
                "externalReferences": [
                    {"type": "vcs", "url": REPO},
                    {"type": "distribution", "url": f"{REPO}/releases/tag/v{version}"},
                ],
                "properties": [{"name": "luminol:release-asset", "value": zip_name}],
            },
        },
        "components": files + [{
            "type": "platform",
            "bom-ref": runtime_ref,
            "name": "Windows PowerShell",
            "version": "5.1",
            "scope": "required",
            "description": "Run-time requirement, included in Windows 10 and Windows 11. Not shipped in the zip.",
        }],
        "dependencies": [
            {"ref": app_ref, "dependsOn": [runtime_ref] + [c["bom-ref"] for c in files]},
        ],
    }
    return json.dumps(bom, indent=2, ensure_ascii=True) + "\n"


def main(argv):
    if len(argv) != 3:
        raise SystemExit("usage: python tools/make_sbom.py <LUMINOL-Check-x.y.z.zip> <output.cdx.json>")
    text = build(argv[1])
    with open(argv[2], "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print(f"SBOM written: {argv[2]} ({text.count('\"type\": \"file\"')} files)")


if __name__ == "__main__":
    main(sys.argv)
