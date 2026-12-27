"""K31 is the folder of a personal agent of the OpenClaw kind too broad? The file tools read and write everything in it, also when they are kept inside it.

https://docs.openclaw.ai/gateway/security/tool-permissions: a home directory as the workspace would expose ~/.openclaw, and there the settings and credentials lie."""
from __future__ import annotations

import posixpath
import re

# Folders of the system and the folders that hold the home directories. /private, /System/Volumes/Data (macOS) and /mnt/c (Windows below Linux) are only another way to write the root.
SYSTEM = {"", "users", "home", "root", "etc", "var", "private", "system", "library", "usr", "opt", "volumes", "mnt", "media", "tmp", "proc", "sys", "dev", "boot", "run", "bin", "sbin", "lib", "applications",
          "windows", "program files", "program files (x86)", "programdata", "var/root", "var/home", "export", "export/home", "system/volumes"}
ROOT = re.compile(r"/(private(?=/(etc|var|tmp)(/|$))|system/volumes/data(?=/|$)|mnt/[a-z](?=/|$))")
A_HOME = re.compile(r"/(?:users|home|var/home|export/home)/[^/]+|/(?:var/)?root")
OF_OPENCLAW = re.compile(r"/\.openclaw[^/]*(?!/workspace|/sandboxes)(/|$)")  # its own folder, wherever it lies, but not the places in it where OpenClaw puts the work of an agent


def broad(folder: str) -> bool | None:
    """True for a folder that holds more than the work of one agent, None when the file alone does not say which folder it is.
    A link is not followed, and a home directory in an unusual place is not known."""
    p = re.sub(r"^\$(HOME\b|\{HOME\})", "~", folder.replace("\0", ""))
    if re.match(r"[A-Za-z]:[\\/]|~\\", p):  # Windows
        p = re.sub(r"^[A-Za-z]:", "", p).replace("\\", "/")
    p = re.sub(r"^~(?=/|$)", "/home/me", p)
    if not p.startswith("/") or "${" in p:
        return None
    p = ROOT.sub("", posixpath.normpath(re.sub("/+", "/", p)).casefold(), count=1) or "/"  # macOS and Windows do not look at the case
    if p.strip("/") in SYSTEM or A_HOME.fullmatch(p) or OF_OPENCLAW.search(p) or p.startswith(("/etc/", "/proc/", "/sys/", "/dev/")):
        return True
    home = A_HOME.match(p)
    inside = p[home.end():].lstrip("/") if home and p[home.end():].startswith("/") else ""
    return inside.startswith(".") and not inside.startswith(".openclaw") or inside.split("/")[0] == "library"  # hidden folders hold settings and credentials
