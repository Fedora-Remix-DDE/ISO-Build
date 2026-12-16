#!/usr/bin/python3
"""Use the same file list for RPM preflight and offline SquashFS extraction."""
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

PRIVATE = "usr/libexec/fedora-dde-installer"
DESKTOP = "usr/share/applications/fedora-dde-installer.desktop"
POLICY = "usr/share/polkit-1/actions/org.fedoradde.installer.policy"
LAUNCHER = "usr/bin/fedora-dde-installer-launch"
SESSION = PRIVATE + "/session"
EXECUTABLES = ("usr/bin/fedora-dde-installer", LAUNCHER, SESSION)
MODULES = ("dde_session/guard.py", "dde_session/transaction.py", "dde_session/storage.py",
           "pyanaconda/display.py", "pyanaconda/modules/boss/installation.py",
           "pyanaconda/modules/storage/installation.py")
FILES = (*EXECUTABLES, DESKTOP, POLICY, *(PRIVATE + "/" + name for name in MODULES))
OBSOLETE = ("usr/bin/fedora-dde-installer-parted", "usr/share/fedora-dde-installer/tools",
            "usr/lib/systemd/system/fedora-dde-installer.service")


def verify(root, listing=None):
    for name in FILES:
        path = root / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing or invalid installer file: {name}")
        if name in EXECUTABLES and not path.stat().st_mode & 0o111:
            raise ValueError(f"Installer file is not executable: {name}")
    if "Exec=/" + LAUNCHER not in (root / DESKTOP).read_text().splitlines():
        raise ValueError("Unexpected desktop launcher")
    action = ET.parse(root / POLICY).find("./action[@id='org.fedoradde.installer.launch']")
    if action is None or action.findtext("annotate[@key='org.freedesktop.policykit.exec.path']") != "/" + SESSION:
        raise ValueError("Unexpected polkit session path")
    if "consume(storage)" not in (root / PRIVATE / "pyanaconda/modules/storage/installation.py").read_text():
        raise ValueError("Missing pre-write approval check")
    # The extracted tree is deliberately partial. Search the complete image
    # listing for retired files instead of relying on their absence here.
    if listing:
        with listing.open() as entries:
            for entry in entries:
                relative = entry.rstrip("\n").removeprefix("squashfs-root/")
                if relative in OBSOLETE or any(relative.startswith(name + "/") for name in OBSOLETE):
                    raise ValueError(f"Obsolete installer component: {relative}")
    for name in OBSOLETE:
        if (root / name).exists() or (root / name).is_symlink():
            raise ValueError(f"Obsolete installer component: {name}")
    print("Verified installer desktop, session, polkit policy and Anaconda modules.")


if __name__ == "__main__":
    if sys.argv[1:] == ["paths"]:
        print(*FILES, sep="\n")
    elif len(sys.argv) in (2, 3):
        verify(*map(Path, sys.argv[1:]))
    else:
        raise SystemExit("Usage: check-installer.py paths | ROOT [SQUASHFS-LISTING]")
