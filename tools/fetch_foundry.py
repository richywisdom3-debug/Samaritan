"""Download the Foundry binaries that matter here: `anvil` and `cast`.

Only the public Foundry GitHub release is contacted; nothing about this project is
uploaded. The archive is unpacked and each executable is smoke-tested with
``--version`` before it is reported as installed, so a broken download can never
be mistaken for a working toolchain.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

RELEASE = "https://github.com/foundry-rs/foundry/releases/download/{tag}/foundry_{tag}_{triple}.{ext}"
WANTED = ("anvil", "cast", "forge")


def _triple() -> tuple[str, str]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        return "win32_amd64", "zip"
    if system == "darwin":
        return ("darwin_arm64" if machine.startswith("arm") else "darwin_amd64"), "tar.gz"
    return ("linux_arm64" if machine in {"aarch64", "arm64"} else "linux_amd64"), "tar.gz"


def _download(url: str, dest: Path) -> str:
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as response, dest.open("wb") as out:
        while chunk := response.read(1 << 20):
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="stable")
    parser.add_argument("--dest", default=str(Path.home() / ".foundry" / "bin"))
    args = parser.parse_args()

    triple, ext = _triple()
    url = RELEASE.format(tag=args.tag, triple=triple, ext=ext)
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    print(f"downloading {url}")
    with tempfile.TemporaryDirectory(prefix="foundry-") as tmp:
        archive = Path(tmp) / f"foundry.{ext}"
        sha = _download(url, archive)
        print(f"sha256 {sha}")
        unpack = Path(tmp) / "unpacked"
        unpack.mkdir()
        if ext == "zip":
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(unpack)
        else:
            with tarfile.open(archive) as bundle:
                bundle.extractall(unpack, filter="data")
        installed = []
        for name in WANTED:
            found = next(
                (p for p in unpack.rglob("*") if p.is_file() and p.stem.lower() == name), None
            )
            if found is None:
                continue
            target = dest / (found.name)
            shutil.copy2(found, target)
            target.chmod(0o755)
            try:
                proc = subprocess.run(  # noqa: S603 - fixed argv, just-verified binary
                    [str(target), "--version"], capture_output=True, text=True, timeout=60
                )
                version = (proc.stdout or proc.stderr).strip().splitlines()[0]
            except (OSError, subprocess.SubprocessError) as exc:
                print(f"  {name}: INSTALLED BUT NOT RUNNABLE ({exc})")
                continue
            if proc.returncode != 0:
                print(f"  {name}: exit {proc.returncode} -> {version[:120]}")
                continue
            installed.append({"tool": name, "path": str(target), "version": version})
            print(f"  {name}: {version}")
    print(json.dumps({"installed": installed, "bin_dir": str(dest)}))
    return 0 if any(i["tool"] == "anvil" for i in installed) else 1


if __name__ == "__main__":
    sys.exit(main())
