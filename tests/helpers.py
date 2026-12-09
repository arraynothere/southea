import base64
import hashlib
import os
import tempfile


def sha(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def make_dist(root, name, version, files):
    """Create a fake installed distribution under root. files: {relative_path: bytes}."""
    info = os.path.join(root, "%s-%s.dist-info" % (name, version))
    os.makedirs(info, exist_ok=True)
    with open(os.path.join(info, "METADATA"), "w") as fh:
        fh.write("Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, version))
    record = []
    for rel, data in files.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
        record.append("%s,%s,%d" % (rel, sha(data), len(data)))
    with open(os.path.join(info, "RECORD"), "w") as fh:
        fh.write("\n".join(record) + "\n")
    return info


def tmpdir():
    return tempfile.TemporaryDirectory()
