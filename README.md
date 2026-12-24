# crackproof-menu

A KDE Dolphin service menu for extracting a single local archive. Right-click a file and choose **Extract .app Here (ZIP or tar only)**, **Extract .opt Here (ZIP or tar only)**, or **Extract Here** for standard archives. Each action uses KDE’s archive icon and appears directly in the context menu.

**Format support** depends on the file contents. The Python helper reads unencrypted ZIP and tar archives, including gzip, bzip2 and xz compressed tar files. The .app and .opt labels identify filename extensions only. Encrypted SEGA containers are unsupported. This project includes no keys, game files, FUSE drivers or decryption tools.

For example, extracting a ZIP named `demo.app` creates `demo (extracted)` beside the source. The helper stages files in a temporary directory and stops if the destination exists. It leaves the archive intact and never runs or separately unpacks executables. No drive is mounted. Use trusted archives and allow enough disk space for the expanded files.

## Install

Use KDE Plasma 6 with Dolphin, Python 3.12 or newer at `/usr/bin/python3`, GNU coreutils, Git, KDialog, notify-send, update-mime-database and kbuildsycoca6.

Run as your desktop user without sudo.

```sh
git clone https://github.com/PolarisPyra/crackproof-menu.git
cd crackproof-menu
./install.sh
```

The installer writes the helper to `~/.local/bin` and the menu entries and MIME definitions under `$XDG_DATA_HOME` (default `~/.local/share`). It replaces matching crackproof-menu files. It registers *.app and *.opt globally for this user, which may affect other files with those extensions. It sets no default opener.

Reopen Dolphin if the actions are missing. Check **Settings → Configure Dolphin → Context Menu** and select one local file at a time.

## Remove

From the checkout run `./install.sh uninstall`. This removes the helper, menu entries and MIME definitions and refreshes KDE’s caches. Extracted files stay in place.
