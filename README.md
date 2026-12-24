# crackproof-menu

A KDE Dolphin service menu for extracting a single local archive. Right-click a file and choose **Extract .app Here**, **Extract .opt Here**, or **Extract Here** for standard archives. Each action uses KDE's archive icon and appears directly in the context menu.

**Format support** depends on the file contents, not the extension:

* **SEGA ALL.Net containers** (`.app` / `.opt`) are decrypted and extracted natively by `sega_extract.py`, in pure Python: BootId and per-page AES-128-CBC decryption, NTFS plus layered dynamic-VHD reading for `.app` game images, and exFAT reading for `.opt` option images. The per-game key table is embedded; a container whose game id is not in the table cannot be decrypted. Extraction is read-only: nothing is mounted and the container is never modified.
* **Unencrypted ZIP and tar archives** (including gzip, bzip2 and xz compressed tar files) are extracted with the Python standard library, as before. A `.app` or `.opt` file that is really a ZIP or tar archive still works.

For example, extracting a file named `demo.app` creates `demo (extracted)` beside the source. The helper stages files in a temporary directory and stops if the destination exists. It leaves the archive intact and never runs or separately unpacks executables. No drive is mounted. Large `.app` containers show a progress dialog while extracting. Use trusted archives and allow enough disk space for the expanded files.

## Install

Use KDE Plasma 6 with Dolphin, Python 3.12 or newer at `/usr/bin/python3` with the `cryptography` package (for example the distro package `python3-cryptography`, or `pip install --user cryptography`), GNU coreutils, Git, KDialog, notify-send, update-mime-database and kbuildsycoca6.

Run as your desktop user without sudo.

```sh
git clone https://github.com/PolarisPyra/crackproof-menu.git
cd crackproof-menu
./install.sh
```

The installer writes the helper to `~/.local/bin`, the SEGA extractor to `~/.local/lib/crackproof-menu`, and the menu entries and MIME definitions under `$XDG_DATA_HOME` (default `~/.local/share`). It replaces matching crackproof-menu files. It registers *.app and *.opt globally for this user, which may affect other files with those extensions. It sets no default opener.

Reopen Dolphin if the actions are missing. Check **Settings → Configure Dolphin → Context Menu** and select one local file at a time.

## Remove

From the checkout run `./install.sh uninstall`. This removes the helper, the SEGA extractor, the menu entries and MIME definitions and refreshes KDE's caches. Extracted files stay in place.