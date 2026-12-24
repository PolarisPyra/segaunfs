# unsega

A KDE Dolphin service menu for extracting local archives. Right-click one or more `.app` / `.opt` files and choose **Extract encrypted SEGA container** (**containers** when several are selected), or right-click a standard archive and choose **Extract Here**. Each action uses KDE's archive icon and appears directly in the context menu.

**Group updates:** select a base game and its updates together and extract them in one go. You get one folder with the complete updated game, and the updates are put in the right order for you. Selecting just an update works too, as long as its base game is in the same folder. See [Base games and updates](#base-games-and-updates).

**Format support** depends on the file contents, not the extension:

* **SEGA ALL.Net containers** (`.app` / `.opt`) are decrypted and extracted natively by `sega_extract.py`, in pure Python: BootId and per-page AES-128-CBC decryption, NTFS plus layered dynamic-VHD reading for `.app` game images, and exFAT reading for `.opt` option images. The per-game key table is embedded; a container whose game id is not in the table cannot be decrypted. Extraction is read-only: nothing is mounted and the container is never modified.
* **Unencrypted ZIP and tar archives** (including gzip, bzip2 and xz compressed tar files) are extracted with the Python standard library, as before. A `.app` or `.opt` file that is really a ZIP or tar archive still works.

## Base games and updates

An update package only holds what changed since the package it was made for, so it cannot be read without that package. Extracting an update always gives the complete updated game:

* **Select one update** and its base game is found automatically if it is in the same folder. Packages are matched by the ID stored inside them, so file names do not matter.
* **Select a base game and its updates together** to get one folder, named after the newest update. Updates that build on each other are applied in order. When several updates were each made for the same base, every one of them already replaces the whole difference, so only the newest is applied and the notification lists the ones that were not needed.
* **Select only a base game** to extract it without updates.
* Selected files that do not belong together are extracted separately, one after another.

If a needed package is missing, the error names the version to look for.

## Output

For example, extracting a file named `demo.app` creates `demo (extracted)` beside the source. The helper stages files in a temporary directory and stops if the destination exists. It leaves the archive intact and never runs or separately unpacks executables. No drive is mounted. Large `.app` containers show a progress dialog while extracting. Use trusted archives and allow enough disk space for the expanded files.

## Install

Use KDE Plasma 6 with Dolphin, Python 3.12 or newer at `/usr/bin/python3` with the `cryptography` package (for example the distro package `python3-cryptography`, or `pip install --user cryptography`), GNU coreutils, Git, KDialog, notify-send, update-mime-database and kbuildsycoca6.

Run as your desktop user without sudo.

```sh
git clone https://github.com/PolarisPyra/unsega.git
cd unsega
./install.sh
```

The installer first checks that everything it needs is there. If something is missing, it lists what to install and changes nothing. Run it again after a `git pull` to update.

It writes the helper to `~/.local/bin`, the SEGA extractor and a copy of the uninstaller to `~/.local/lib/unsega`, and the menu entries and MIME definitions under `$XDG_DATA_HOME` (default `~/.local/share`). It replaces matching unsega files and removes an install from before the project was renamed from crackproof-menu. It registers *.app and *.opt globally for this user, which may affect other files with those extensions. It sets no default opener.

Reopen Dolphin if the actions are missing. Check **Settings → Configure Dolphin → Context Menu** and select only local files. **Extract encrypted SEGA container** appears only when every selected file is a `.app` or `.opt`; **Extract Here** takes one archive at a time.

## Remove

From the checkout:

```sh
./uninstall.sh
```

If you no longer have the checkout, run the installed copy:

```sh
~/.local/lib/unsega/uninstall.sh
```

This removes the helper, the SEGA extractor, the menu entries and the MIME definitions, and refreshes KDE's caches. Extracted files stay in place.
