"""Construct a scanner-only Docker archive with synthetic package metadata; never execute it."""
import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path


def add(archive: tarfile.TarFile, name: str, body: bytes) -> None:
    member = tarfile.TarInfo(name)
    member.size = len(body)
    member.mode = 0o644
    archive.addfile(member, io.BytesIO(body))


def build(output: Path) -> None:
    layer_io = io.BytesIO()
    with tarfile.open(fileobj=layer_io, mode="w") as layer:
        for name in ("etc", "var", "var/lib", "var/lib/dpkg", "usr", "usr/local", "usr/local/lib", "usr/local/lib/python3.12", "usr/local/lib/python3.12/site-packages", "usr/local/lib/python3.12/site-packages/requests-2.19.1.dist-info"):
            directory = tarfile.TarInfo(name)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            layer.addfile(directory)
        add(layer, "usr/local/lib/python3.12/site-packages/requests-2.19.1.dist-info/METADATA", b"Metadata-Version: 2.1\nName: requests\nVersion: 2.19.1\n")
        add(layer, "etc/os-release", b'NAME="Debian GNU/Linux"\nID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\nPRETTY_NAME="Debian 12"\n')
        add(layer, "var/lib/dpkg/status", b"Package: openssl\nStatus: install ok installed\n"
            b"Architecture: amd64\nVersion: 3.0.9-1\nDescription: synthetic fixture\n\n")
    layer_bytes = layer_io.getvalue()
    config = {
        "architecture": "amd64", "os": "linux",
        "config": {"User": "65532"},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_bytes).hexdigest()]},
        "history": [{"created_by": "synthetic metadata-only fixture"}],
    }
    config_bytes = json.dumps(config).encode()
    filename = hashlib.sha256(config_bytes).hexdigest() + ".json"
    manifest = [{"Config": filename, "RepoTags": ["secureflow-synthetic:local"], "Layers": ["layer.tar"]}]
    with tarfile.open(output, mode="x") as archive:
        add(archive, filename, config_bytes)
        add(archive, "layer.tar", layer_bytes)
        add(archive, "manifest.json", json.dumps(manifest).encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
