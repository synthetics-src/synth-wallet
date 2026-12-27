"""Package the checked participant sources and Linux executables in a deterministic tar."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

root = Path(__file__).resolve().parent
binary_dir = Path(sys.argv[1])
target = Path(sys.argv[2])
executables = {"zallet", "zallet-synth-mainnet", "zebrad-synth-mainnet", "receiver-input"}
assets = root / "participant"
files = {p.relative_to(assets).as_posix(): p.read_bytes() for p in assets.rglob("*") if p.is_file()}
for name in executables:
    binary = (binary_dir / name).read_bytes()
    if not binary.startswith(b"\x7fELF\x02\x01"):
        raise SystemExit("Expected Linux x86-64 executables")
    files[name] = binary
receiver_pin = hashlib.sha256(files["receiver-input"]).hexdigest().encode("ascii")
token = b"__RECEIVER_INPUT_SHA256__"
if files["client.py"].count(token) != 1:
    raise SystemExit("Receiver build binding is missing")
files["client.py"] = files["client.py"].replace(token, receiver_pin)
pins = {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}
files["FILES.json"] = json.dumps(pins, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
with target.open("xb") as out, tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
    for name in sorted(files):
        entry = tarfile.TarInfo(name)
        entry.mode = 0o555 if name in executables else 0o444
        entry.size = len(files[name])
        archive.addfile(entry, io.BytesIO(files[name]))
