#!/bin/sh
# Remove segaunfs for the current user.  Extracted files are kept.
# Needs no other project file, so the installed copy works by itself.
set -eu

case "${1:-}" in
  '') ;;
  -h|--help) echo 'Usage: uninstall.sh'; exit 0 ;;
  *) echo 'Usage: uninstall.sh' >&2; exit 2 ;;
esac

if [ "$(id -u)" -eq 0 ]; then
  echo 'uninstall.sh: run this as your desktop user, without sudo.' >&2
  exit 1
fi

data=${XDG_DATA_HOME:-"$HOME/.local/share"}
menus="$data/kio/servicemenus"
libdir="$HOME/.local/lib/segaunfs"

found=0
remove() {
  for path in "$@"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      rm -f -- "$path"
      echo "Removed $path"
      found=1
    fi
  done
}

remove "$HOME/.local/bin/segaunfs" \
       "$menus/segaunfs-archive.desktop" \
       "$menus/segaunfs-container.desktop" \
       "$menus/segaunfs-containers.desktop" \
       "$data/mime/packages/segaunfs.xml" \
       "$libdir/sega_extract.py" \
       "$libdir/uninstall.sh"
rm -f -- "$libdir"/__pycache__/sega_extract.*.pyc
# Only removes these folders when they are empty.
rmdir "$libdir/__pycache__" 2>/dev/null || true
rmdir "$libdir" 2>/dev/null || true

if [ "$found" -eq 0 ]; then
  echo 'segaunfs is not installed.'
  exit 0
fi

if [ -d "$data/mime/packages" ] && command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database "$data/mime" || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
fi
echo 'segaunfs is uninstalled. Extracted files were kept.'
