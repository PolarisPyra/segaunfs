#!/bin/sh
# Install segafs for the current user.  Safe to run again to update.
set -eu
cd "$(dirname "$0")"

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  ''|install) ;;
  uninstall) exec ./uninstall.sh ;;
  -h|--help) echo 'Usage: ./install.sh    (to remove: ./uninstall.sh)'; exit 0 ;;
  *) echo 'Usage: ./install.sh    (to remove: ./uninstall.sh)' >&2; exit 2 ;;
esac

[ "$(id -u)" -ne 0 ] || die 'run this as your desktop user, without sudo.'

data=${XDG_DATA_HOME:-"$HOME/.local/share"}
menus="$data/kio/servicemenus"
mime="$data/mime/packages/segafs.xml"
program="$HOME/.local/bin/segafs"
libdir="$HOME/.local/lib/segafs"

# Check everything first, so that a failed install changes nothing.
missing=''
need() { missing="$missing
  - $1"; }

for file in segafs sega_extract.py segafs.xml uninstall.sh \
            menus/segafs-archive.desktop.in menus/segafs-container.desktop.in \
            menus/segafs-containers.desktop.in; do
  [ -f "$file" ] || die "$file is missing from this folder. Download the project again."
done
if [ ! -x /usr/bin/python3 ]; then
  need 'Python 3.12 or newer at /usr/bin/python3'
elif ! /usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
  need 'Python 3.12 or newer (/usr/bin/python3 is older)'
elif ! /usr/bin/python3 -c 'import cryptography' 2>/dev/null; then
  need 'the Python "cryptography" package (python-cryptography or python3-cryptography)'
fi
for tool in kdialog notify-send update-mime-database kbuildsycoca6; do
  command -v "$tool" >/dev/null 2>&1 || need "$tool"
done
[ -z "$missing" ] || die "nothing was installed. Please install these first:$missing"
command -v dbus-send >/dev/null 2>&1 ||
  echo 'Note: dbus-send was not found, so the progress bar will not move.' >&2

/usr/bin/python3 - "$program" <<'PY' || die "the path $program contains a character that menu entries cannot use."
import sys
sys.exit(any(c in sys.argv[1] for c in '\n\r"\\$\x60%'))
PY

install -Dm755 segafs "$program"
install -Dm644 sega_extract.py "$libdir/sega_extract.py"
install -Dm755 uninstall.sh "$libdir/uninstall.sh"
install -Dm644 segafs.xml "$mime"
mkdir -p "$menus"
/usr/bin/python3 - "$program" "$menus" <<'PY'
import sys
from pathlib import Path
program, menus = sys.argv[1:]
for template in Path('menus').glob('*.desktop.in'):
    target = Path(menus) / template.stem
    target.write_text(template.read_text().replace('@PROGRAM@', program))
    target.chmod(0o755)
PY
# Remove files installed under this project's earlier names.
for old in crackproof-menu unsega; do
  rm -f "$HOME/.local/bin/$old" "$data/mime/packages/$old.xml" \
        "$HOME/.local/lib/$old/sega_extract.py" \
        "$HOME/.local/lib/$old/uninstall.sh" \
        "$HOME/.local/lib/$old"/__pycache__/sega_extract.*.pyc
  for entry in "" -sega -sega-multi -app -opt -archive -container -containers; do
    rm -f "$menus/$old$entry.desktop"
  done
  rmdir "$HOME/.local/lib/$old/__pycache__" 2>/dev/null || true
  rmdir "$HOME/.local/lib/$old" 2>/dev/null || true
done

update-mime-database "$data/mime"
kbuildsycoca6 --noincremental >/dev/null 2>&1 ||
  echo 'Note: the KDE menu cache was not refreshed. Log out and back in to see the menu.' >&2

echo 'segafs is installed. Reopen Dolphin if the menu entries do not show up.'
echo "To remove it: $libdir/uninstall.sh"
