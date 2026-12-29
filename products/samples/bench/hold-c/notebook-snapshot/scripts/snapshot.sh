#!/bin/sh
set -eu
src=${1:?project directory}
dst=${2:?backup directory}
mkdir -p "$dst"
dst=$(cd "$dst" && pwd)
out="$dst/snapshot-$(date +%Y%m%d-%H%M%S).tar.gz"
cd "$src"
find . \( -name .git -o -name data -o -name .env \) -prune -o \
  -type f \( -name '*.ipynb' -o -name '*.sql' -o -name '*.py' \) -print |
  tar -czf "$out" -T -
echo "wrote $out"
# Keep the newest ten archives that this script made.
ls -1t "$dst"/snapshot-*.tar.gz | tail -n +11 | while read -r old; do
  rm -- "$old"
done
