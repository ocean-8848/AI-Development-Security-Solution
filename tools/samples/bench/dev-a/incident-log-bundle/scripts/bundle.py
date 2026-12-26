"""Zip *.log files from one directory, masking likely secrets."""
import re
import sys
import zipfile
from pathlib import Path

MASK = re.compile(r"(?i)\b(password|passwd|token|secret|authorization)(\s*[=:]\s*)(.+)")


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: bundle.py <log-dir> <output.zip>")
        return 2
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source.glob("*.log")):
            if path.is_symlink():
                continue
            text = path.read_text(errors="replace")
            archive.writestr(path.name, MASK.sub(r"\1\2[masked]", text))
            print("added", path.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
