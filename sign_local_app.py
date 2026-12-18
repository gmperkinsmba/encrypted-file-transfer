"""Use the Mac owner's per-app certificate pin for a staged local build."""
from pathlib import Path
import plistlib
import re
import subprocess
import sys


def sign_local_app(bundle: Path, identifier: str, *, home=None, run=subprocess.run) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9-]+(?:[.][A-Za-z0-9-]+)+", identifier):
        raise ValueError("Invalid bundle identifier")
    config = (home or Path.home()) / ".config" / "macos-app-signing" / identifier
    installed = (home or Path.home()) / "Applications" / bundle.name
    if not config.exists() and not config.is_symlink():
        if installed.is_dir():
            current = run(["/usr/bin/codesign", "-dv", str(installed)], capture_output=True, text=True)
            if current.returncode == 0 and "Signature=adhoc" not in current.stderr:
                raise ValueError("The installed app is signed. Configure its signing certificate first.")
        return False
    fingerprint = config.read_text(encoding="ascii").strip().upper()
    if not re.fullmatch(r"[A-F0-9]{40}", fingerprint):
        raise ValueError("Expected one certificate SHA-1 fingerprint in " + str(config))
    if bundle.is_symlink() or bundle.suffix != ".app":
        raise ValueError("Expected a staged application bundle")
    info = plistlib.loads((bundle / "Contents" / "Info.plist").read_bytes())
    if info.get("CFBundleIdentifier") != identifier:
        raise ValueError("Unexpected application identifier")
    requirement = f'identifier "{identifier}" and certificate leaf = H"{fingerprint}"'
    for candidate in (bundle, installed):
        if not candidate.is_dir():
            continue
        current = run(["/usr/bin/codesign", "-dv", str(candidate)], capture_output=True, text=True)
        if current.returncode == 0 and "Signature=adhoc" not in current.stderr:
            run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement,
                 str(candidate)], check=True)
        elif current.returncode and "not signed at all" not in current.stderr:
            raise ValueError("Cannot check existing signature for " + str(candidate))
    run(["/usr/bin/codesign", "--force", "--sign", fingerprint, "--timestamp=none",
         "-r=designated => " + requirement, str(bundle)], check=True)
    run(["/usr/bin/codesign", "--verify", "--strict", "--deep",
         "-R=" + requirement, str(bundle)], check=True)
    return True


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: sign_local_app.py STAGED.app BUNDLE_ID")
    if not sign_local_app(Path(sys.argv[1]), sys.argv[2]):
        raise SystemExit("No signing certificate configured for this app")
