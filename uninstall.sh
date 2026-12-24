#!/bin/sh
# Remove crackproof-menu for the current user.  Extracted files are kept.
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
libdir="$HOME/.local/lib/crackproof-menu"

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

# The -app and -opt entries come from older versions.
remove "$HOME/.local/bin/crackproof-menu" \
       "$menus/crackproof-menu.desktop" \
       "$menus/crackproof-menu-sega.desktop" \
       "$menus/crackproof-menu-sega-multi.desktop" \
       "$menus/crackproof-menu-app.desktop" \
       "$menus/crackproof-menu-opt.desktop" \
       "$data/mime/packages/crackproof-menu.xml" \
       "$libdir/sega_extract.py" \
       "$libdir/uninstall.sh"
rm -f -- "$libdir"/__pycache__/sega_extract.*.pyc
# Only removes these folders when they are empty.
rmdir "$libdir/__pycache__" 2>/dev/null || true
rmdir "$libdir" 2>/dev/null || true

if [ "$found" -eq 0 ]; then
  echo 'crackproof-menu is not installed.'
  exit 0
fi

if [ -d "$data/mime/packages" ] && command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database "$data/mime" || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
fi
echo 'crackproof-menu is uninstalled. Extracted files were kept.'
