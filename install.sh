#!/bin/sh
set -eu
cd "$(dirname "$0")"
data=${XDG_DATA_HOME:-"$HOME/.local/share"}
menus="$data/kio/servicemenus"
mime="$data/mime/packages/crackproof-menu.xml"
program="$HOME/.local/bin/crackproof-menu"
libdir="$HOME/.local/lib/crackproof-menu"
case "${1:-install}" in
  install)
    install -Dm755 crackproof-menu "$program"
    install -Dm644 sega_extract.py "$libdir/sega_extract.py"
    install -Dm644 crackproof-menu.xml "$mime"
    mkdir -p "$menus"
    python3 - "$program" "$menus" <<'PY'
import sys
from pathlib import Path
program, menus = sys.argv[1:]
if any(c in program for c in '\n\r"\\$\x60%'):
    sys.exit("Unsupported character in installation path")
for template in Path('menus').glob('*.desktop.in'):
    target = Path(menus) / template.stem
    target.write_text(template.read_text().replace('@PROGRAM@', program))
    target.chmod(0o755)
PY
    ;;
  uninstall)
    rm -f "$program" "$mime" "$libdir/sega_extract.py"
    rmdir -p --ignore-fail-on-non-empty "$libdir" 2>/dev/null || true
    for template in menus/*.desktop.in; do
      name=${template##*/}
      rm -f "$menus/${name%.in}"
    done
    ;;
  *) echo "Usage: ./install.sh [install|uninstall]" >&2; exit 2 ;;
esac
update-mime-database "$data/mime"
kbuildsycoca6 --noincremental
