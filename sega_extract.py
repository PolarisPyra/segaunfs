#!/usr/bin/env python3
"""Pure-Python extraction of SEGA ALL.Net fscrypt containers (.app / .opt).

Read-only: BootId decryption, per-page AES-128-CBC, layered dynamic-VHD
reading on top of NTFS for .app containers, and exFAT reading for .opt
containers.  Containers are never modified and nothing is mounted.

Container layout (verified against real SDHD .app/.opt images):

  * The first 96 bytes are a BootId, decrypted with AES-128-CBC under a
    fixed key/IV.  It carries the game id (or OS id), the block size,
    the block count and the header block count.
  * From ``header_block_count * block_size`` onwards the file holds
    encrypted page data.  Every 4096-byte page is decrypted with
    AES-128-CBC; the per-page IV is derived from the page's plaintext
    offset ("custom IV" mode) or taken from the per-game key table.
  * APP containers decrypt to an NTFS volume that holds up to ten
    layered dynamic VHD files (``internal_0.vhd`` .. ``internal_9.vhd``);
    the top layer's partition is the game filesystem.
  * An update package only holds a differencing VHD.  Its parent, named
    by UUID, is in another package (the base game or an earlier update),
    so the layers of the whole chain are stacked across containers.
  * OPTION containers decrypt to a bare exFAT filesystem.

Requires python3 and the ``cryptography`` package.  Game keys are
embedded below.

Extraction maps every file to its byte extents in the container first,
then a few threads read, decrypt and write large page-aligned windows in
on-disk order.  Cost is dominated by disk I/O, not by Python.

CLI:  ``sega_extract.py <container>... <output-dir>``
"""

from __future__ import annotations

import bisect
import mmap
import os
import queue
import struct
import sys
import threading
import time
import uuid
from array import array
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

__version__ = '1.2'

__all__ = ['SegaError', 'Container', 'is_container', 'inspect', 'plan',
           'extract', 'GAME_KEYS']

# ---------------------------------------------------------------------------
# Fixed container constants.
# ---------------------------------------------------------------------------

BOOTID_KEY = bytes.fromhex('09ca5efd30c9aaef3804d0a7e3fa7120')
BOOTID_IV = bytes.fromhex('b155c22c2e7f0491fa7f0fdc217aff90')

# First-page plaintext signatures, used as the CBC IV when deriving the
# per-container IV for containers with use_custom_iv set.
NTFS_HEADER = bytes.fromhex('eb52904e544653202020200010010000')
EXFAT_HEADER = bytes.fromhex('eb769045584641542020200000000000')

# Keys for OPTION (.opt) containers.
OPTION_KEY = bytes.fromhex('5c84a9e726eaa5dd351f2b0750c23697')
OPTION_IV = bytes.fromhex('c063bf6f562d084d7963c987f5281761')

# Per-game (and per-OS) AES key table.
GAME_KEYS = {
    'SBZS': (bytes.fromhex('2ecbcff65ce0abecc10547f8ac8351d8'), bytes.fromhex('f2ac6c2817d0574bba113d497e319f3e')),
    'SBZT': (bytes.fromhex('9ab9ce55ed9c194a715a73a7699f795b'), bytes.fromhex('8552de88fedda6e859369fb000f44d5b')),
    'SBZU': (bytes.fromhex('eb1228254cdd3077eb3e441c0227bf40'), bytes.fromhex('3f9b4676118cee129fe2f1cb2747bca5')),
    'SBZV': (bytes.fromhex('3274a399594d84779625940b69c02d3f'), bytes.fromhex('675ba66d29c87923f5f154c406afee42')),
    'SDAP': (bytes.fromhex('41b5027c5e99d94aa9335d6d71838ecf'), bytes.fromhex('41b5027c5e99d94aa9335d6d71838ecf')),
    'SDAQ': (bytes.fromhex('c28f22bc1b339ae64180739886dc83d6'), bytes.fromhex('0a29fd145d72bf8dedd436025df0a9fc')),
    'SDAV': (bytes.fromhex('eed95513266a499a55e265b049169c44'), bytes.fromhex('84c0e5931d91a6a477d62c271546056e')),
    'SDBE': (bytes.fromhex('7053fb944572e5b631a665cef4b5bcdd'), bytes.fromhex('ae4d7e884002c79eb35711554d613057')),
    'SDBN': (bytes.fromhex('c1f14ae2e85b095e313c8baec125805e'), bytes.fromhex('3c538eea66251acd5404b93f8976a7f7')),
    'SDBT': (bytes.fromhex('a6a870671fd432ec637adf7a822f97da'), bytes.fromhex('2c277f31cd550cfa2c993b4dd56b85ae')),
    'SDBX': (bytes.fromhex('3dc19c2d0c20ac199d5fa46e7f6335a6'), bytes.fromhex('d8f029ec90fe55be67584f742c55ef8b')),
    'SDBZ': (bytes.fromhex('521bde4460f4184edd879136adeea5ee'), bytes.fromhex('1b8324032db69d7b0954794aa229fe68')),
    'SDCA': (bytes.fromhex('1649490a03d6c2aec1c496982cb0405c'), bytes.fromhex('4680711c7e67a26f9230d5af74b5dcfb')),
    'SDCD': (bytes.fromhex('43b38502d8f6d3c7b02b95fc28db5308'), bytes.fromhex('6dfcb94bf74f152b55f3e0c7f35b44b5')),
    'SDCF': (bytes.fromhex('df986883da837538e37b959a3e4117cd'), bytes.fromhex('dabf539738852f17714811af70435a83')),
    'SDCH': (bytes.fromhex('e2da769e94f1d3aca1930cdbe0708c9f'), bytes.fromhex('c7dcce203c84ab0477236d697570dadc')),
    'SDCR': (bytes.fromhex('4961a51fd36f14e72664f52373052160'), bytes.fromhex('25d7d1341a282c5e0a34c64562c023ec')),
    'SDCT': (bytes.fromhex('d6ae51f10ec76da93c981800fc3ad3cb'), bytes.fromhex('fb8e43e280d330d06581732f2e11a6dc')),
    'SDCX': (bytes.fromhex('79504ccc509b67d1f7a3f593e6f9d9d6'), bytes.fromhex('1551ea8926f2aee233eec309de3e5f3c')),
    'SDDB': (bytes.fromhex('875679b2cd1637962b0db25c51fb21a6'), bytes.fromhex('8ef44722a0566e8f572356245687fbe5')),
    'SDDD': (bytes.fromhex('564e967873de6cbcd22efeca6952e9dc'), bytes.fromhex('4e3dd465cf09cd82b259f7bed5fc2d6d')),
    'SDDF': (bytes.fromhex('65058573a0cb81749e694ae164c61b04'), bytes.fromhex('981c4f45e3c6958f054e5d00916bdf2b')),
    'SDDJ': (bytes.fromhex('630fe52276537bd7fb267adf175f4e99'), bytes.fromhex('dc5755be57ded2cdb34433bbba2204ff')),
    'SDDL': (bytes.fromhex('992458295fd06d6a8af0dfb3f6854c19'), bytes.fromhex('8484906d4cd5fd225e032843ed37495d')),
    'SDDM': (bytes.fromhex('0127958210f6ae9bdeb8975018b5af24'), bytes.fromhex('181716badccff4bc2b1e29ae02a1bbbb')),
    'SDDN': (bytes.fromhex('41dd8e66290117ac67d311a2f0a6416e'), bytes.fromhex('73e18e8418f6ceefb11e2767fdea190c')),
    'SDDP': (bytes.fromhex('cf6d64427eeca47674e17bcd46d1ea8c'), bytes.fromhex('ce5174093d26ca2a31b58541e85ac276')),
    'SDDS': (bytes.fromhex('161bec6d90989d0e26d791170607a440'), bytes.fromhex('81dc26a27028e2092332038aa1bffc47')),
    'SDDT': (bytes.fromhex('3f7658728b9517d3314e684fa2e2a045'), bytes.fromhex('41578833c547aaff04db597a6e9eb784')),
    'SDDU': (bytes.fromhex('649ae9982625f90c55af86713c55d3fd'), bytes.fromhex('187116fc4647a7d3b6f2303a34f0a2fe')),
    'SDDW': (bytes.fromhex('118565d344f3e14ca69299eeac049bb9'), bytes.fromhex('9d6d392ec35ed94ef9fe0a5be0573981')),
    'SDDX': (bytes.fromhex('428bff0f9e7aafc169a7a75751ffda98'), bytes.fromhex('f8250594f425332c6d349d7ea0e86669')),
    'SDEA': (bytes.fromhex('9f9cf148ac3c50aaf925af1dfb27f58b'), bytes.fromhex('4d8ebbd971896b8a4a3dd84a23b329fc')),
    'SDEB': (bytes.fromhex('d511ed690415f6359843a134fd47836a'), bytes.fromhex('ac139b382acdd112e31564ea7f38186c')),
    'SDEC': (bytes.fromhex('f272e5016863af2ba0337f50de686f6e'), bytes.fromhex('5327e132631e7f71b61be7cc0df382ce')),
    'SDED': (bytes.fromhex('21fcec779a16769f5277a36fb542992c'), bytes.fromhex('22b50239f1b40ccc3e55a2d69c69b160')),
    'SDEE': (bytes.fromhex('191eb7440672dab08ddbb7195efb356f'), bytes.fromhex('c278b5386dc38bd76d71dbcd826954cf')),
    'SDEG': (bytes.fromhex('721853dbe2d30bafe24f0edbd210deeb'), bytes.fromhex('4dfb0bcec86159aab297166bcd509e6f')),
    'SDEJ': (bytes.fromhex('9de1ea6ae38d9011f55d8ee864395d24'), bytes.fromhex('f60cde21982876d12d17662a48d90836')),
    'SDEM': (bytes.fromhex('700617f293696c07fb9f356d3b99240d'), bytes.fromhex('667d026d6cdf329ff351dbaf7098e81d')),
    'SDEP': (bytes.fromhex('fa2b7ca53a823c152d940972cbf532f5'), bytes.fromhex('f4af35120c48617704bb5b8471797a62')),
    'SDER': (bytes.fromhex('7d73367ebb218ec82930d58dc6d7950b'), bytes.fromhex('9788c3eca2db6ba92bac4f6f7b706308')),
    'SDET': (bytes.fromhex('4643e7b2c3006e0264163edc8545fb72'), bytes.fromhex('612bca81ea2958ffbac36f780f1ed688')),
    'SDEU': (bytes.fromhex('23b3e9bb47e3ac9998f6e6c1adc4ae33'), bytes.fromhex('a964714cea60688407bf554bd1c27ec2')),
    'SDEV': (bytes.fromhex('3c1f018d88926d98163b07a1563a4818'), bytes.fromhex('ca7373c9c7dfebac0fc24254c030e4ad')),
    'SDEZ': (bytes.fromhex('d136eba05d40e82682e6aad8d9e8688c'), bytes.fromhex('c484deeaa0249ef46695f63694b7372f')),
    'SDFA': (bytes.fromhex('8e816b4362db24a230877885864d206d'), bytes.fromhex('8e5a0ba6a0a1150d47d12bdb64debba7')),
    'SDFE': (bytes.fromhex('f61719c371e5bca6788c139a53091617'), bytes.fromhex('67d43173e343813fa2097fd32992a8e2')),
    'SDFG': (bytes.fromhex('3398fb86bfe630a14979411879861ac7'), bytes.fromhex('a794c49c2c7639cd80571807c17246ff')),
    'SDFL': (bytes.fromhex('2449b48067b9176a6e0f9563481e97f4'), bytes.fromhex('616f8710454632eb4fb1d89d8c19c19a')),
    'SDFN': (bytes.fromhex('29f62e22c6a9fd8be327631c68546405'), bytes.fromhex('2a860976e6d98513825f291e56cfb5ee')),
    'SDFP': (bytes.fromhex('570b87263a7ca0aa4c1388e204ee6d4b'), bytes.fromhex('7640886011a2300a91fad9f36a8c4775')),
    'SDFT': (bytes.fromhex('92a25f388c50737e39c3c2f006645f31'), bytes.fromhex('a97e72f990417488cb4c67f8f0c3fb25')),
    'SDFV': (bytes.fromhex('fe82db9a60295d829b95f03c2276018b'), bytes.fromhex('34d82772ae18174f0a181dc53399ea9c')),
    'SDGA': (bytes.fromhex('0a6610a62ef670c65b7e7b1750ffb7a1'), bytes.fromhex('17a2a22915f81c5896edbba4c412585e')),
    'SDGB': (bytes.fromhex('7ca4e6b6f3d6e8b26472973887d7fa3a'), bytes.fromhex('53fe7135762de3f97e7fe76b0fef3f27')),
    'SDGH': (bytes.fromhex('b3e30e7eabac3767ade13c69c9b2f22b'), bytes.fromhex('03deaea3742d69675b36cddc8b15ac91')),
    'SDGK': (bytes.fromhex('9dc4a17fc39fca5a8a358984801caaa7'), bytes.fromhex('e0445b11dcfa0dae56c85e8787e11d9b')),
    'SDGP': (bytes.fromhex('c87ab31247e7b6ff95fdd79fb91f9f37'), bytes.fromhex('2467ab3c031e3dc0568b7077efd27c36')),
    'SDGQ': (bytes.fromhex('c5356dae7b066bce88984aec36deb62d'), bytes.fromhex('4e9f2982460e2fd907bde15709edfba7')),
    'SDGS': (bytes.fromhex('a5150cc5065d2c59ee2f8f332cbd29d5'), bytes.fromhex('84014d26696f290ad7ead70c7549bd81')),
    'SDGT': (bytes.fromhex('9d0bba20d1e84f2459399f5383beee72'), bytes.fromhex('5d340013fdfb2464d253093602fe4b64')),
    'SDGV': (bytes.fromhex('573f5c8cc44f10f31ec749b695ebe886'), bytes.fromhex('6bfca86f9d208a7944cdfc25ea3cd220')),
    'SDGY': (bytes.fromhex('c04b663a59055acbdfebc6d3df0e6a04'), bytes.fromhex('76fc5f1d88605107947d0c1ff347022d')),
    'SDGZ': (bytes.fromhex('9ad74efb208d6ee4fe5ee770331712cf'), bytes.fromhex('45f6e53f0eb8fae6665b45444a61e266')),
    'SDHD': (bytes.fromhex('3abd00d7a820ce862eaf474bf6c8f33e'), bytes.fromhex('0f1e7eea78da7e037e0552c2843e1b6a')),
    'SDHH': (bytes.fromhex('fc6f887f3717c5d6713113b92fa3fb27'), bytes.fromhex('ad76606460dbe1e91e41bef7ab0c1535')),
    'SDHJ': (bytes.fromhex('985ea66ecb5b1f208c90e2b898f0b073'), bytes.fromhex('164a65422e7f01b7f1b0849fc7737cdb')),
    'SDHK': (bytes.fromhex('bc92d63c2a099ca2315a483c3041fdd7'), bytes.fromhex('b14d8449b6d4325d83a2774b13dd21ff')),
    'SDHN': (bytes.fromhex('892123a26d7c03d49edd12a80ee0c58f'), bytes.fromhex('76aa15a6868b8dbdf7207906354d5169')),
    'SDHR': (bytes.fromhex('1fb897cab97c8170a6ac0a21685c58d9'), bytes.fromhex('f9b60f65b01e8e836a4bc20f7d39faf5')),
    'ACA': (bytes.fromhex('e4281bcf48c4d28eb05772ce6f98587a'), bytes.fromhex('6cee7f5a2c4b5f1e93c5949114ff0b74')),
}

PAGE = 4096
SECTOR = 512
BULK_READ_MIN = 64 * 1024
PAGE_GROUP = 16 * PAGE          # metadata reads fetch this much at once
MAX_CACHED_GROUPS = 512        # ~32 MiB of decrypted metadata
MFT_CHUNK = 1 << 20            # MFT records are read this much at once
MAX_CACHED_MFT_CHUNKS = 96
MAX_CACHED_RECORDS = 16384     # MFT records kept in memory
MAX_CACHED_BITMAPS = 2048      # VHD block bitmaps kept in memory
BAT_UNUSED = 0xFFFFFFFF
CHUNK = 1 << 20                # directory read chunk size
WINDOW = 4 << 20               # extraction reads/decrypts this much at once
WINDOW_GAP = 64 * 1024         # unneeded bytes worth reading to merge windows
MAX_PIECES = 512               # file pieces per window
WORKERS = 2                    # extraction threads
PROGRESS_INTERVAL = 0.1        # seconds between progress callbacks

# Directories are marked in $FILE_NAME with bit 28
# (these containers do not use the conventional 0x10 bit).
NTFS_IS_DIRECTORY = 0x1000_0000


class SegaError(Exception):
    """Every container/format problem; the message is safe to show."""


def _cbc_decrypt(key, iv, data):
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


# ---------------------------------------------------------------------------
# Container: BootId parsing + paged AES decryption.
# ---------------------------------------------------------------------------

def _probe(path):
    """Read and sanity-check the BootId; return the decrypted 96 bytes."""
    with open(path, 'rb') as f:
        raw = f.read(96)
    if len(raw) < 96:
        raise SegaError('file is too small to be a SEGA container')
    b = _cbc_decrypt(BOOTID_KEY, BOOTID_IV, raw)
    if b[13] not in (0, 1, 2):
        raise SegaError('not a SEGA ALL.Net container')
    block_count, block_size, header_blocks = struct.unpack_from('<QQQ', b, 32)
    if block_size < 512 or block_size > (1 << 24):
        raise SegaError('container has an implausible block size')
    if header_blocks >= block_count:
        raise SegaError('container has an implausible block count')
    if header_blocks * block_size >= os.path.getsize(path):
        raise SegaError('container header extends past the end of the file')
    return b


def is_container(path):
    """Cheap content sniff for the menu helper.  Never raises."""
    try:
        _probe(path)
        return True
    except Exception:
        return False


class Container:
    """An opened fscrypt container: BootId plus paged AES decryption."""

    def __init__(self, path):
        self.path = str(path)
        b = _probe(self.path)
        self.container_type = b[13]
        self.use_custom_iv = bool(b[15])
        self.game_id = b[16:20]
        self.os_id = b[64:67]
        self.timestamp = struct.unpack_from('<H5B', b, 20)
        self.version = (b[30], b[29], b[28])
        self.base_version = (b[78], b[77], b[76])   # updates only
        self.block_count, self.block_size, self.header_blocks = \
            struct.unpack_from('<QQQ', b, 32)
        self.data_offset = self.header_blocks * self.block_size
        self.length = self.block_size * (self.block_count - self.header_blocks)

        if self.container_type == 2:
            key, iv = OPTION_KEY, OPTION_IV
            expected = EXFAT_HEADER
        else:
            raw_id = self.os_id if self.container_type == 0 else self.game_id
            what = 'OS id' if self.container_type == 0 else 'game id'
            try:
                gid = raw_id.decode('utf-8')
            except UnicodeDecodeError:
                raise SegaError(f'container has an invalid {what}') from None
            keys = GAME_KEYS.get(gid)
            if keys is None:
                raise SegaError(
                    f'no decryption keys are known for {gid!r}; '
                    'this container cannot be extracted')
            key, iv = keys
            expected = NTFS_HEADER

        if self.use_custom_iv or iv is None:
            with open(self.path, 'rb') as f:
                f.seek(self.data_offset)
                head = f.read(16)
            if len(head) < 16:
                raise SegaError('container is too small to derive an IV')
            iv = _cbc_decrypt(key, expected, head)

        self.key = key
        self.iv = iv
        self.fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
        self._groups = {}

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    # -- reading ----------------------------------------------------------

    def read_at(self, offset, n):
        """Read up to ``n`` plaintext bytes; short only at end of data."""
        if offset >= self.length or n <= 0:
            return b''
        n = min(n, self.length - offset)
        return self._read(offset, n)

    def read_exact_at(self, offset, n):
        """Read exactly ``n`` plaintext bytes or raise."""
        if n <= 0:
            return b''
        if offset >= self.length or offset + n > self.length:
            raise SegaError(
                f'container data ends early (wanted {n} bytes at {offset})')
        return self._read(offset, n)

    def read_uncached(self, offset, n):
        """Like read_exact_at, but reads only the pages that are needed."""
        if offset < 0 or offset + n > self.length:
            raise SegaError(
                f'container data ends early (wanted {n} bytes at {offset})')
        start = offset // PAGE * PAGE
        end = -(-(offset + n) // PAGE) * PAGE
        return self._load(start, end - start)[offset - start:
                                              offset - start + n]

    def extents(self, offset, n):
        yield offset, n

    def _read(self, offset, n):
        if n >= BULK_READ_MIN:
            return self.read_uncached(offset, n)
        out = bytearray()
        while len(out) < n:
            cur = offset + len(out)
            in_group = cur % PAGE_GROUP
            group = self._group(cur - in_group)
            piece = group[in_group:in_group + n - len(out)]
            if not piece:
                raise SegaError('container data ends early')
            out += piece
        return bytes(out)

    def _group(self, start):
        group = self._groups.get(start)
        if group is None:
            end = min(start + PAGE_GROUP, -(-self.length // PAGE) * PAGE)
            group = self._load(start, end - start)
            if len(self._groups) >= MAX_CACHED_GROUPS:
                del self._groups[next(iter(self._groups))]   # oldest
            self._groups[start] = group
        return group

    def _load(self, page_offset, n):
        """Read and decrypt whole pages; returns bytes."""
        ct = os.pread(self.fd, n, self.data_offset + page_offset)
        while len(ct) < n:
            more = os.pread(self.fd, n - len(ct),
                            self.data_offset + page_offset + len(ct))
            if not more:
                raise SegaError('container data ends early')
            ct += more
        out = bytearray(n + 16)
        self.decrypt_pages(ct, out, page_offset)
        return bytes(memoryview(out)[:n])

    def decrypt_pages(self, ct, out, page_offset):
        """Decrypt whole pages from ``ct`` into ``out`` (thread-safe).

        ``out`` needs at least 15 spare bytes after the plaintext.

        Every page is its own CBC stream, but CBC decryption only differs
        between streams in what gets XORed into the first block.  So the
        whole buffer is decrypted as one stream in a single OpenSSL call,
        and then each page's first 16 bytes are corrected: XOR out the
        previous page's last ciphertext block, XOR in the page's IV (the
        file IV with the page offset XORed into both halves).  The
        correction runs per byte column over all pages at once.
        """
        n = len(ct)
        pages = n // PAGE
        dec = Cipher(algorithms.AES(self.key), modes.CBC(bytes(16))) \
            .decryptor()
        dec.update_into(ct, out)
        offsets = struct.pack(
            f'<{pages}Q', *range(page_offset, page_offset + n, PAGE))
        with memoryview(ct) as src, memoryview(out) as dst:
            for k in range(16):
                column = (
                    int.from_bytes(dst[k:n:PAGE], 'little')
                    ^ int.from_bytes(src[PAGE - 16 + k:n:PAGE], 'little') << 8
                    ^ int.from_bytes(offsets[k % 8::8], 'little')
                    ^ int.from_bytes(self.iv[k:k + 1] * pages, 'little'))
                # The shift pushed the last page's block (which belongs to
                # no page here) one byte past the end; mask it off.
                column &= (1 << 8 * pages) - 1
                dst[k:n:PAGE] = column.to_bytes(pages, 'little')


class ContainerSet:
    """Several containers behind one offset space.

    The plaintext of container ``i`` starts at ``i * SPACING``, so an
    extent's offset also says which container it is in.
    """
    SPACING = 1 << 48

    def __init__(self, containers):
        self.containers = containers

    def split(self, offset):
        """``(container index, offset inside that container)``"""
        return divmod(offset, self.SPACING)

    def read_exact_at(self, offset, n):
        index, offset = self.split(offset)
        return self.containers[index].read_exact_at(offset, n)

    def read_uncached(self, offset, n):
        index, offset = self.split(offset)
        return self.containers[index].read_uncached(offset, n)


def read_extents(container, extents):
    """Join the plaintext of an extents() iterable into bytes."""
    out = []
    for source, n in extents:
        if source is None:
            out.append(bytes(n))
        elif isinstance(source, int):
            out.append(container.read_exact_at(source, n))
        else:
            out.append(source)
    return out[0] if len(out) == 1 else b''.join(out)


# ---------------------------------------------------------------------------
# Attribute values (resident / data runs / attribute-list stitched).
#
# Everything readable has an ``extents(offset, n)`` generator that maps a byte
# range to ``(source, length)`` pieces without reading the data.  A source is
# a plaintext offset in the container, ``None`` for zeros, or literal bytes.
# ---------------------------------------------------------------------------

class ResidentValue:
    __slots__ = ('data',)

    def __init__(self, data):
        self.data = data

    @property
    def len(self):
        return len(self.data)

    def read_at(self, offset, n):
        if offset >= len(self.data) or n <= 0:
            return b''
        return self.data[offset:offset + n]

    def extents(self, offset, n):
        data = self.read_at(offset, n)
        if data:
            yield data, len(data)


class RunsValue:
    """Non-resident attribute value built from NTFS data runs.

    ``runs`` is a list of ``(file_offset, length, disk_offset_or_None)``;
    a ``None`` disk offset means a sparse (zero) run.
    """
    __slots__ = ('total', 'runs', 'starts', 'reader')

    def __init__(self, total, runs, reader):
        self.total = total
        self.runs = runs
        self.starts = [r[0] for r in runs]
        self.reader = reader

    @property
    def len(self):
        return self.total

    def read_at(self, offset, n):
        if offset >= self.total or n <= 0:
            return b''
        want = min(n, self.total - offset)
        out = bytearray()
        idx = bisect.bisect_right(self.starts, offset) - 1
        pos = offset
        while len(out) < want:
            if idx >= len(self.runs):
                break
            file_off, length, disk = self.runs[idx]
            if pos < file_off + length:
                in_run = pos - file_off
                take = min(length - in_run, want - len(out))
                if disk is None:
                    out += b'\0' * take
                    pos += take
                else:
                    chunk = self.reader.read_at(disk + in_run, take)
                    if not chunk:
                        break
                    out += chunk
                    pos += len(chunk)
            idx += 1
        return bytes(out)

    def extents(self, offset, n):
        end = min(offset + n, self.total)
        idx = max(bisect.bisect_right(self.starts, offset) - 1, 0)
        while offset < end and idx < len(self.runs):
            file_off, length, disk = self.runs[idx]
            in_run = offset - file_off
            take = min(length - in_run, end - offset)
            if take > 0:
                if disk is None:
                    yield None, take
                else:
                    yield from self.reader.extents(disk + in_run, take)
                offset += take
            idx += 1


class StitchedValue:
    """Value continued across several attribute-list entries.

    ``segments`` is a list of ``(span, value)`` in attribute-list order;
    ``total`` is the first segment's reported data size.
    """
    __slots__ = ('segments', 'starts', 'total')

    def __init__(self, segments, total):
        self.segments = segments
        self.starts = []
        acc = 0
        for span, _ in segments:
            self.starts.append(acc)
            acc += span
        self.total = total

    @property
    def len(self):
        return self.total

    def read_at(self, offset, n):
        if offset >= self.total or n <= 0:
            return b''
        want = min(n, self.total - offset)
        out = bytearray()
        idx = bisect.bisect_right(self.starts, offset) - 1
        pos = offset
        while len(out) < want:
            if idx >= len(self.segments):
                break
            span, value = self.segments[idx]
            local = pos - self.starts[idx]
            if local >= span:
                idx += 1
                continue
            chunk = value.read_at(local, min(want - len(out), span - local))
            if not chunk:
                idx += 1
                continue
            out += chunk
            pos += len(chunk)
        return bytes(out)

    def extents(self, offset, n):
        end = min(offset + n, self.total)
        idx = max(bisect.bisect_right(self.starts, offset) - 1, 0)
        while offset < end and idx < len(self.segments):
            span, value = self.segments[idx]
            local = offset - self.starts[idx]
            take = min(span - local, end - offset)
            if take > 0:
                yield from value.extents(local, take)
                offset += take
            idx += 1


def read_value_exact(value, offset, n):
    """Read exactly ``n`` bytes from any value, or raise."""
    out = bytearray()
    while len(out) < n:
        chunk = value.read_at(offset + len(out), n - len(out))
        if not chunk:
            break
        out += chunk
    if len(out) < n:
        raise SegaError('attribute value ends early')
    return bytes(out)


# ---------------------------------------------------------------------------
# NTFS.
# ---------------------------------------------------------------------------

class _RawAttr:
    __slots__ = ('off', 'ty', 'length', 'nonres', 'name', 'flags', 'inst',
                 'rec')

    def __init__(self, off, ty, length, nonres, name, flags, inst, rec):
        self.off = off
        self.ty = ty
        self.length = length
        self.nonres = nonres
        self.name = name
        self.flags = flags
        self.inst = inst
        self.rec = rec


class Ntfs:
    """Read-only NTFS volume over a reader with read_at/read_exact_at."""

    def __init__(self, reader):
        self.reader = reader
        boot = reader.read_exact_at(0, 512)
        if boot[3:7] != b'NTFS':
            raise SegaError('not an NTFS volume')
        if boot[510] != 0x55 or boot[511] != 0xAA:
            raise SegaError('NTFS volume has a bad boot signature')
        sector_size, = struct.unpack_from('<H', boot, 11)
        if sector_size < 512 or sector_size > 4096 or sector_size & (sector_size - 1):
            raise SegaError('unsupported NTFS sector size')
        spc_raw = boot[13]
        if spc_raw > 128:
            exponent = 256 - spc_raw
            if exponent > 12:
                raise SegaError('unsupported NTFS cluster size')
            spc = 1 << exponent
        else:
            if spc_raw < 1 or spc_raw & (spc_raw - 1):
                raise SegaError('unsupported NTFS cluster size')
            spc = spc_raw
        self.cluster_size = sector_size * spc
        if self.cluster_size < 512 or self.cluster_size > (1 << 21):
            raise SegaError('unsupported NTFS cluster size')
        self.mft_lcn, = struct.unpack_from('<Q', boot, 48)
        if self.mft_lcn == 0:
            raise SegaError('NTFS volume has an invalid MFT location')
        rec_info = struct.unpack_from('<b', boot, 64)[0]
        if rec_info > 0:
            self.file_record_size = self.cluster_size * rec_info
        else:
            exponent = abs(rec_info)
            if exponent < 10 or exponent > 12:
                raise SegaError('unsupported NTFS record size')
            self.file_record_size = 1 << exponent
        self.mft_position = self.mft_lcn * self.cluster_size
        self._mft = None       # (runs, data_size) of MFT record 0's $DATA
        self._records = {}
        self._mft_chunks = {}

    # -- MFT ---------------------------------------------------------------

    def read_record(self, n):
        rec = self._records.get(n)
        if rec is None:
            rec = self._load_record(n)
            if len(self._records) >= MAX_CACHED_RECORDS:
                self._records.clear()
            self._records[n] = rec
        return rec

    def _mft_data(self):
        if self._mft is None:
            rec0 = self._load_record(0)
            attr = None
            for a in self._raw_attributes(rec0):
                if a.ty == 0x80 and a.name == '' and a.nonres:
                    attr = a
                    break
            if attr is None:
                raise SegaError('MFT record 0 has no non-resident $DATA')
            runs, data_size = self._parse_runs(attr)
            self._mft = (runs, data_size)
        return self._mft

    def _load_record(self, n):
        if n == 0:
            pos = self.mft_position
        else:
            runs, _ = self._mft_data()
            target = n * self.file_record_size
            pos = None
            for (fo, length, disk) in runs:
                if fo <= target < fo + length:
                    if disk is None:
                        raise SegaError(f'MFT record {n} is in a sparse run')
                    pos = disk + (target - fo)
                    break
            if pos is None:
                raise SegaError(f'MFT record {n} is out of range')
        data = bytearray(self._read_record_bytes(n, pos))
        if data[:4] != b'FILE':
            raise SegaError(f'MFT record {n} has a bad signature')
        self._fixup(data)
        return bytes(data)

    def _read_record_bytes(self, n, pos):
        size = self.file_record_size
        if n == 0:
            return self.reader.read_exact_at(pos, size)
        # Records are small and mostly all needed, so read the MFT in chunks.
        index, in_chunk = divmod(n * size, MFT_CHUNK)
        chunk = self._mft_chunks.get(index)
        if chunk is None:
            runs, _ = self._mft_data()
            mft = RunsValue(runs[-1][0] + runs[-1][1], runs, self.reader)
            try:
                chunk = mft.read_at(index * MFT_CHUNK, MFT_CHUNK)
            except SegaError:
                chunk = b''
            if len(self._mft_chunks) >= MAX_CACHED_MFT_CHUNKS:
                del self._mft_chunks[next(iter(self._mft_chunks))]  # oldest
            self._mft_chunks[index] = chunk
        data = chunk[in_chunk:in_chunk + size]
        if len(data) < size:        # unreadable neighbour: read it alone
            data = self.reader.read_exact_at(pos, size)
        return data

    @staticmethod
    def _fixup(data):
        """Apply the NTFS update-sequence fixup array to a record."""
        usa_off, usa_cnt = struct.unpack_from('<HH', data, 4)
        if usa_cnt < 1:
            raise SegaError('record has an invalid update sequence count')
        usn = struct.unpack_from('<H', data, usa_off)[0]
        if usa_off + usa_cnt * 2 > len(data):
            raise SegaError('record update sequence array is truncated')
        if (usa_cnt - 1) * SECTOR > len(data):
            raise SegaError('record update sequence exceeds the record')
        for i in range(usa_cnt - 1):
            pos = SECTOR * (i + 1) - 2
            new = struct.unpack_from('<H', data, usa_off + 2 + i * 2)[0]
            if struct.unpack_from('<H', data, pos)[0] != usn:
                raise SegaError('record update sequence number mismatch')
            data[pos:pos + 2] = struct.pack('<H', new)

    # -- attributes ----------------------------------------------------------

    def _raw_attributes(self, rec):
        first_attr, = struct.unpack_from('<H', rec, 20)
        data_size, = struct.unpack_from('<I', rec, 24)
        end = min(data_size, len(rec))
        off = first_attr
        while off + 16 <= end:
            ty, length = struct.unpack_from('<II', rec, off)
            if ty == 0xFFFFFFFF:
                break
            if length < 16 or off + length > end:
                raise SegaError('NTFS attribute has an invalid length')
            nonres = rec[off + 8]
            name_len = rec[off + 9]
            name_off, = struct.unpack_from('<H', rec, off + 10)
            flags, = struct.unpack_from('<H', rec, off + 12)
            inst, = struct.unpack_from('<H', rec, off + 14)
            if name_len:
                if name_off + name_len * 2 > length:
                    raise SegaError('NTFS attribute name is truncated')
                name = rec[off + name_off:off + name_off + name_len * 2] \
                    .decode('utf-16-le', 'replace')
            else:
                name = ''
            yield _RawAttr(off, ty, length, nonres, name, flags, inst, rec)
            off += length

    def _parse_runs(self, attr):
        """Parse a non-resident attribute's data runs."""
        runs_off, = struct.unpack_from('<H', attr.rec, attr.off + 32)
        data_size, = struct.unpack_from('<Q', attr.rec, attr.off + 48)
        off = attr.off + runs_off
        end = attr.off + attr.length
        if off > end:
            raise SegaError('NTFS data run offset is out of bounds')
        runs = []
        lcn = 0
        file_off = 0
        while off < end:
            header = attr.rec[off]
            off += 1
            if header == 0:
                break
            len_bytes = header & 0xF
            vcn_bytes = (header >> 4) & 0xF
            if len_bytes > 8 or vcn_bytes > 8:
                raise SegaError('NTFS data run has an invalid header')
            cluster_count = int.from_bytes(attr.rec[off:off + len_bytes],
                                           'little')
            off += len_bytes
            delta = int.from_bytes(attr.rec[off:off + vcn_bytes], 'little',
                                   signed=True)
            off += vcn_bytes
            if cluster_count == 0:
                raise SegaError('NTFS data run has zero clusters')
            length = cluster_count * self.cluster_size
            if delta != 0:
                lcn += delta
                runs.append((file_off, length, lcn * self.cluster_size))
            else:
                runs.append((file_off, length, None))
            file_off += length
        return runs, data_size

    def _value_from_attr(self, attr):
        if attr.flags & 0x4001:   # COMPRESSED | ENCRYPTED
            raise SegaError(
                'compressed or encrypted NTFS data is not supported')
        if not attr.nonres:
            vlen, = struct.unpack_from('<I', attr.rec, attr.off + 16)
            voff, = struct.unpack_from('<H', attr.rec, attr.off + 20)
            data = attr.rec[attr.off + voff: attr.off + voff + vlen]
            if len(data) < vlen:
                raise SegaError('resident NTFS attribute value is truncated')
            return ResidentValue(data)
        runs, data_size = self._parse_runs(attr)
        return RunsValue(data_size, runs, self.reader)

    def find_value(self, mft, ty, name):
        """Value of attribute (``ty``, ``name``) of MFT record ``mft``.

        Handles attributes that live in other MFT records and are only
        reachable through the record's $ATTRIBUTE_LIST, including values
        split across several connected attribute entries.
        """
        rec = self.read_record(mft)
        attrs = list(self._raw_attributes(rec))
        direct = next((a for a in attrs
                       if a.ty == ty and a.name == name), None)
        if direct is not None:
            return self._value_from_attr(direct)
        alist = next((a for a in attrs if a.ty == 0x20), None)
        if alist is None:
            raise SegaError(
                f'NTFS attribute {ty:#x} ({name or "unnamed"}) not found')
        entries = self._alist_entries(alist)
        first_idx = None
        for i, e in enumerate(entries):
            if e['ty'] == ty and e['name'] == name and e['base'] != mft:
                first_idx = i
                break
        if first_idx is None:
            raise SegaError(
                f'NTFS attribute {ty:#x} ({name or "unnamed"}) not found')

        inst = entries[first_idx]['inst']
        segments = []
        total = None
        for e in entries[first_idx:]:
            if e['base'] == mft:
                break
            if segments and (e['ty'] != ty or e['inst'] != inst):
                break
            base_rec = self.read_record(e['base'])
            ba = self._find_attr_in(base_rec, ty, inst)
            if not ba.nonres:
                if not segments:
                    return self._value_from_attr(ba)
                raise SegaError('connected NTFS attribute is resident')
            runs, data_size = self._parse_runs(ba)
            if total is None:
                total = data_size
            span = sum(r[1] for r in runs)
            segments.append((span, RunsValue(span, runs, self.reader)))
        if len(segments) == 1:
            return RunsValue(total, segments[0][1].runs, self.reader)
        return StitchedValue(segments, total)

    def _find_attr_in(self, rec, ty, inst):
        for a in self._raw_attributes(rec):
            if a.ty == ty and a.inst == inst:
                return a
        raise SegaError('an attribute list entry points at a missing attribute')

    def _alist_entries(self, alist):
        value = self._value_from_attr(alist)
        data = read_value_exact(value, 0, value.len)
        entries = []
        off = 0
        n = len(data)
        while off + 26 <= n:
            ty, entry_len = struct.unpack_from('<IH', data, off)
            name_len = data[off + 6]
            name_off = data[off + 7]
            lowest_vcn, = struct.unpack_from('<q', data, off + 8)
            base_ref, = struct.unpack_from('<Q', data, off + 16)
            inst, = struct.unpack_from('<H', data, off + 24)
            if entry_len < 26 or off + entry_len > n:
                raise SegaError('attribute list entry has an invalid length')
            if name_len:
                if name_off + name_len * 2 > entry_len:
                    raise SegaError('attribute list entry name is truncated')
                name = data[off + name_off:off + name_off + name_len * 2] \
                    .decode('utf-16-le', 'replace')
            else:
                name = ''
            entries.append({'ty': ty, 'name': name, 'vcn': lowest_vcn,
                            'base': base_ref & 0xFFFFFFFFFFFF, 'inst': inst})
            off += entry_len
        return entries

    # -- directories ----------------------------------------------------------

    def directory_entries(self, mft):
        """Yield ``(child_mft, key_bytes)`` for every entry of a directory."""
        rec = self.read_record(mft)
        root = None
        for a in self._raw_attributes(rec):
            if a.ty == 0x90 and a.name == '$I30':
                root = a
                break
        if root is None:
            raise SegaError('directory has no $INDEX_ROOT')
        if root.nonres:
            raise SegaError('$INDEX_ROOT is unexpectedly non-resident')
        vlen, = struct.unpack_from('<I', root.rec, root.off + 16)
        voff, = struct.unpack_from('<H', root.rec, root.off + 20)
        val = root.rec[root.off + voff: root.off + voff + vlen]
        if len(val) < 32:
            raise SegaError('$INDEX_ROOT is truncated')
        rec_size, = struct.unpack_from('<I', val, 8)
        ent_off, idx_size, _alloc, node_flags = \
            struct.unpack_from('<IIIB', val, 16)
        if rec_size < 512 or rec_size > (1 << 20):
            raise SegaError('invalid index record size')
        # The crate semantics: entries run from 16+entries_offset to
        # 16+index_size (index_size is the total node size).
        if idx_size < ent_off or 16 + idx_size > len(val):
            raise SegaError('$INDEX_ROOT node exceeds its attribute value')
        large = bool(node_flags & 1)
        alloc = self.find_value(mft, 0xA0, '$I30') if large else None
        yield from self._walk_index(val, 16 + ent_off, idx_size - ent_off,
                                    rec_size, alloc, 0)

    def _walk_index(self, node, start, size, rec_size, alloc, depth):
        if depth > 64:
            raise SegaError('directory index tree is too deep')
        pos = start
        end = start + size
        while pos + 16 <= end:
            entry_len, key_len = struct.unpack_from('<HH', node, pos + 8)
            flags = node[pos + 12]
            if entry_len < 16 or pos + entry_len > end:
                raise SegaError('index entry has an invalid length')
            has_subnode = bool(flags & 1)
            is_last = bool(flags & 2)
            if has_subnode:
                if alloc is None:
                    raise SegaError('index entry has a subnode but the '
                                    'directory has no $INDEX_ALLOCATION')
                vcn_at = max(pos + entry_len - 8, pos + 16)
                vcn, = struct.unpack_from('<q', node, vcn_at)
                sub = self._index_record(alloc, rec_size, vcn)
                se, si, _sa, _sf = struct.unpack_from('<IIIB', sub, 24)
                if si < se or 24 + si > len(sub):
                    raise SegaError('index allocation node is truncated')
                yield from self._walk_index(sub, 24 + se, si - se, rec_size,
                                            alloc, depth + 1)
            if not is_last and key_len > 0:
                fileref, = struct.unpack_from('<Q', node, pos)
                yield (fileref & 0xFFFFFFFFFFFF,
                       node[pos + 16:pos + 16 + key_len])
            if is_last:
                return
            pos += entry_len

    def _index_record(self, alloc, rec_size, vcn):
        if vcn < 0:
            raise SegaError('index record has a negative VCN')
        data = read_value_exact(alloc, vcn * self.cluster_size, rec_size)
        if data[:4] != b'INDX':
            raise SegaError('index allocation record has a bad signature')
        record_vcn, = struct.unpack_from('<q', data, 16)
        if record_vcn != vcn:
            raise SegaError('index allocation record VCN mismatch')
        data = bytearray(data)
        self._fixup(data)
        return bytes(data)

    # -- scanning -------------------------------------------------------------

    def scan(self):
        """Walk the whole volume; return ``(entries, warnings)``."""
        warnings = []
        found = {}
        stack = [('', 5)]
        visited = {5}
        while stack:
            parent_path, mft = stack.pop()
            try:
                dir_entries = list(self.directory_entries(mft))
            except SegaError as exc:
                warnings.append(
                    f'skipping directory "{parent_path or "/"}": {exc}')
                continue
            for child_mft, key in dir_entries:
                try:
                    name, is_dir, size, namespace = parse_file_name(key)
                except SegaError:
                    continue
                if name in ('.', '..') or name.startswith('$'):
                    continue
                if namespace == 2:      # DOS namespace
                    continue
                full = f'{parent_path}/{name}' if parent_path else name
                found[full.lower()] = Entry(full, is_dir, size, mft=child_mft)
                if is_dir and child_mft not in visited:
                    visited.add(child_mft)
                    stack.append((full, child_mft))
        return list(found.values()), warnings


def parse_file_name(key):
    """Parse a $FILE_NAME index key into (name, is_dir, size, namespace)."""
    if len(key) < 68:
        raise SegaError('$FILE_NAME key is too short')
    size, = struct.unpack_from('<Q', key, 48)
    attrs, = struct.unpack_from('<I', key, 56)
    name_len = key[64]
    namespace = key[65]
    if len(key) < 66 + name_len * 2:
        raise SegaError('$FILE_NAME name is truncated')
    name = key[66:66 + name_len * 2].decode('utf-16-le', 'replace')
    return name, bool(attrs & NTFS_IS_DIRECTORY), size, namespace


class Entry:
    __slots__ = ('path', 'is_dir', 'size', 'mft', 'stream')

    def __init__(self, path, is_dir, size, mft=None, stream=None):
        self.path = path
        self.is_dir = is_dir
        self.size = size
        self.mft = mft          # NTFS: MFT record of the file
        self.stream = stream    # exFAT: (first_cluster, length, no_fat_chain)


# ---------------------------------------------------------------------------
# Dynamic VHD layers.
# ---------------------------------------------------------------------------

def sector_runs(bitmap, start, length):
    """Split [start, start+length) into (run_start, run_end, present)."""
    end = start + length

    def present(sector):
        byte = sector >> 3
        if byte >= len(bitmap):
            return False
        return (bitmap[byte] >> (7 - (sector & 7))) & 1 == 1

    runs = []
    run_start = start
    sector = start // SECTOR
    state = present(sector)
    while True:
        sector += 1
        boundary = sector * SECTOR
        if boundary >= end:
            runs.append((run_start, end, state))
            return runs
        # Skip whole bitmap bytes that match the current state.
        if sector % 8 == 0:
            want = 0xFF if state else 0x00
            while ((sector + 8) * SECTOR <= end
                   and (bitmap[sector >> 3] if (sector >> 3) < len(bitmap)
                        else 0) == want):
                sector += 8
            if sector * SECTOR >= end:
                runs.append((run_start, end, state))
                return runs
        nxt = present(sector)
        if nxt != state:
            runs.append((run_start, sector * SECTOR, state))
            run_start = sector * SECTOR
            state = nxt


class _Layer:
    __slots__ = ('disk_type', 'disk_size', 'block_size', 'bitmap_size',
                 'bat', 'runs', 'run_starts', 'is_resident', 'resident',
                 'uuid', 'parent_uuid', 'cluster_size', 'origin')


DIFFERENCING = 4        # VHD disk type that needs a parent


class PackageLayers:
    """The internal_0..9.vhd layers inside one APP container."""

    def __init__(self, container):
        ntfs = Ntfs(container)
        self.cluster_size = ntfs.cluster_size
        try:
            root = list(ntfs.directory_entries(5))
        except SegaError as exc:
            raise SegaError(
                f'cannot read the container root directory: {exc}') from exc
        named = []
        for child_mft, key in root:
            try:
                name, is_dir, _size, namespace = parse_file_name(key)
            except SegaError:
                continue
            if not is_dir:
                named.append((name, namespace, child_mft))
        self.layers = []
        for n in range(10):
            target = f'internal_{n}.vhd'
            cands = [(ns, m) for (name, ns, m) in named
                     if name.lower() == target]
            if not cands:
                continue
            cands.sort(key=lambda t: 1 if t[0] == 2 else 0)
            self.layers.append(self._probe_layer(ntfs, cands[0][1]))
        if not self.layers:
            raise SegaError('container has no internal_N.vhd layers')

    def _probe_layer(self, ntfs, mft):
        value = ntfs.find_value(mft, 0x80, '')
        vhd_size = value.len
        if vhd_size < 512:
            raise SegaError(f'VHD file is too small ({vhd_size} bytes)')
        layer = _Layer()
        layer.cluster_size = self.cluster_size
        layer.origin = 0
        layer.parent_uuid = None
        layer.is_resident = isinstance(value, ResidentValue)
        layer.resident = value.data if layer.is_resident else b''
        layer.runs = []
        layer.run_starts = []
        if not layer.is_resident:
            if not isinstance(value, RunsValue):
                raise SegaError(
                    'VHD file data is spread over an attribute list')
            vcn = 0
            for (_fo, length, disk) in value.runs:
                clusters = length // self.cluster_size
                if disk is not None:
                    layer.runs.append((vcn, clusters, disk))
                    layer.run_starts.append(vcn)
                vcn += clusters
            if not layer.runs:
                raise SegaError('VHD file has no data runs')
        footer = read_value_exact(value, vhd_size - 512, 512)
        if footer[:8] != b'conectix':
            raise SegaError('VHD file has no footer signature')
        data_offset, = struct.unpack_from('>Q', footer, 16)
        layer.disk_size, = struct.unpack_from('>Q', footer, 48)
        layer.disk_type, = struct.unpack_from('>I', footer, 60)
        layer.uuid = uuid.UUID(bytes=footer[68:84])
        if layer.disk_type not in (2, 3, DIFFERENCING):
            raise SegaError(f'unknown VHD disk type {layer.disk_type}')
        if layer.disk_size == 0:
            raise SegaError('VHD file reports zero size')
        layer.block_size = 0
        layer.bitmap_size = 0
        layer.bat = ()
        if layer.disk_type != 2:
            header = read_value_exact(value, data_offset, 1024)
            if header[:8] != b'cxsparse':
                raise SegaError('VHD dynamic header signature missing')
            table_offset, = struct.unpack_from('>Q', header, 16)
            max_entries, = struct.unpack_from('>I', header, 28)
            layer.block_size, = struct.unpack_from('>I', header, 32)
            if layer.disk_type == DIFFERENCING:
                layer.parent_uuid = uuid.UUID(bytes=header[40:56])
            if layer.block_size == 0 or layer.block_size % SECTOR:
                raise SegaError('VHD has an invalid block size')
            if max_entries == 0 or max_entries > (1 << 28):
                raise SegaError('VHD block allocation table is invalid')
            sectors = layer.block_size // SECTOR
            layer.bitmap_size = ((sectors + 7) // 8 + 511) // 512 * 512
            bat_data = read_value_exact(value, table_offset, max_entries * 4)
            layer.bat = struct.unpack(f'>{max_entries}I', bat_data)
        return layer


class VhdStack:
    """The VHD layers of a base package and its updates, read as one disk.

    ``containers`` is a ContainerSet ordered from the base package to the
    newest update.
    """

    def __init__(self, containers):
        self.container = containers
        self.layers = []
        for index, container in enumerate(containers.containers):
            layers = PackageLayers(container).layers
            bottom = layers[0]
            if bottom.disk_type == DIFFERENCING and (
                    not self.layers
                    or bottom.parent_uuid != self.layers[-1].uuid):
                raise SegaError(
                    f'{os.path.basename(container.path)} is an update and '
                    'needs the package it was made for')
            if self.layers and bottom.disk_type != DIFFERENCING:
                raise SegaError(
                    f'{os.path.basename(container.path)} is not an update')
            for layer in layers:
                layer.origin = index * containers.SPACING
            self.layers += layers
        self.total_size = self.layers[-1].disk_size
        self._bitmaps = {}

    # -- reading ----------------------------------------------------------

    def read_at(self, offset, n):
        return read_extents(self.container, self.extents(offset, n))

    def extents(self, offset, n):
        n = min(n, self.total_size - offset)
        if n > 0:
            yield from self._layer_extents(len(self.layers) - 1, offset, n)

    def _layer_extents(self, layer_index, offset, length):
        layer = self.layers[layer_index]
        if layer.disk_type == 2:      # fixed disk: data is used as-is
            yield from self._raw_extents(layer_index, offset, length)
            return
        block_size = layer.block_size
        end_offset = offset + length
        while offset < end_offset:
            block_index, in_block = divmod(offset, block_size)
            chunk_len = min(block_size - in_block, end_offset - offset)
            bat_entry = (layer.bat[block_index]
                         if block_index < len(layer.bat) else BAT_UNUSED)
            if bat_entry == BAT_UNUSED:
                yield from self._parent_extents(layer_index, offset,
                                                chunk_len)
            else:
                block_offset = bat_entry * SECTOR
                data_offset = block_offset + layer.bitmap_size
                bitmap = self._get_bitmap(layer_index, block_index,
                                          block_offset, layer)
                if bitmap is None:    # every sector is present
                    runs = ((in_block, in_block + chunk_len, True),)
                else:
                    runs = sector_runs(bitmap, in_block, chunk_len)
                # Run bounds are relative to the block, not to ``offset``.
                for (start, end, present) in runs:
                    if present:
                        yield from self._raw_extents(
                            layer_index, data_offset + start, end - start)
                    else:
                        yield from self._parent_extents(
                            layer_index, offset - in_block + start,
                            end - start)
            offset += chunk_len

    def _parent_extents(self, layer_index, offset, length):
        if layer_index == 0:
            yield None, length
        else:
            yield from self._layer_extents(layer_index - 1, offset, length)

    def _get_bitmap(self, layer_index, block_index, block_offset, layer):
        """Sector bitmap of a block, or None when all sectors are present."""
        key = (layer_index, block_index)
        try:
            return self._bitmaps[key]
        except KeyError:
            pass
        if len(self._bitmaps) >= MAX_CACHED_BITMAPS:
            self._bitmaps.clear()
        # Bitmaps are scattered between data blocks: skip the page cache.
        bitmap = b''.join(
            bytes(n) if source is None
            else self.container.read_uncached(source, n)
            if isinstance(source, int) else source
            for source, n in self._raw_extents(layer_index, block_offset,
                                               layer.bitmap_size))
        used = layer.block_size // SECTOR // 8
        if layer.block_size % (SECTOR * 8) == 0 \
                and bitmap[:used] == b'\xff' * used:
            bitmap = None
        self._bitmaps[key] = bitmap
        return bitmap

    def _raw_extents(self, layer_index, offset, length):
        """Map raw bytes of one layer through its NTFS data runs."""
        layer = self.layers[layer_index]
        if layer.is_resident:
            data = layer.resident[offset:offset + length]
            if data:
                yield data, len(data)
            if len(data) < length:
                yield None, length - len(data)
            return
        if offset < 0:
            raise SegaError('VHD offset is negative')
        cs = layer.cluster_size
        while length > 0:
            idx = bisect.bisect_right(layer.run_starts, offset // cs) - 1
            if idx < 0:
                raise SegaError('VHD offset precedes the first data run')
            vcn_start, clusters, disk = layer.runs[idx]
            in_run = offset - vcn_start * cs
            take = min(length, clusters * cs - in_run)
            if take <= 0:
                raise SegaError(
                    'VHD offset falls in a sparse gap of its VHD file')
            yield layer.origin + disk + in_run, take
            offset += take
            length -= take


# ---------------------------------------------------------------------------
# Partition detection.
# ---------------------------------------------------------------------------

def find_ntfs_partition(stack):
    """Byte offset of the NTFS partition inside the VHD stack."""
    mbr = stack.read_at(0, 512)
    mbr = mbr + b'\0' * (512 - len(mbr))
    if mbr[510] != 0x55 or mbr[511] != 0xAA:
        if mbr[3:7] == b'NTFS':
            return 0
        gpt = stack.read_at(512, 512)
        gpt = gpt + b'\0' * (512 - len(gpt))
        if gpt[:8] == b'EFI PART':
            entries_lba, = struct.unpack_from('<Q', gpt, 72)
            num_entries, = struct.unpack_from('<I', gpt, 80)
            entry_size, = struct.unpack_from('<I', gpt, 84)
            if entry_size < 128 or entry_size > 4096:
                raise SegaError('GPT entry table has an invalid entry size')
            for i in range(min(num_entries, 1024)):
                entry = stack.read_at(entries_lba * 512 + i * entry_size,
                                      entry_size)
                entry = entry + b'\0' * (entry_size - len(entry))
                if entry[:16] == b'\0' * 16:
                    continue
                first_lba, = struct.unpack_from('<Q', entry, 32)
                return first_lba * 512
        raise SegaError('could not find an NTFS partition table')
    for i in range(4):
        off = 446 + i * 16
        ptype = mbr[off + 4]
        start_lba, = struct.unpack_from('<I', mbr, off + 8)
        if ptype in (0x07, 0x17):
            return start_lba * 512
    for i in range(4):
        off = 446 + i * 16
        ptype = mbr[off + 4]
        start_lba, = struct.unpack_from('<I', mbr, off + 8)
        if ptype != 0 and start_lba > 0:
            partition_offset = start_lba * 512
            boot = stack.read_at(partition_offset, 512)
            if boot[3:7] == b'NTFS':
                return partition_offset
    raise SegaError('no NTFS partition found in the VHD stack')


class PartitionReader:
    """Reads a partition inside the VHD stack at a fixed byte offset."""

    def __init__(self, stack):
        self.stack = stack
        self.offset = find_ntfs_partition(stack)

    def read_at(self, offset, n):
        return self.stack.read_at(self.offset + offset, n)

    def read_exact_at(self, offset, n):
        data = self.read_at(offset, n)
        if len(data) < n:
            raise SegaError('partition data ends early')
        return data

    def extents(self, offset, n):
        return self.stack.extents(self.offset + offset, n)


def find_exfat_partition(container):
    """Byte offset of the exFAT partition inside the container."""
    head = container.read_at(0, 512)
    head = head + b'\0' * (512 - len(head))
    if head[3:11] == b'EXFAT   ':
        return 0

    def check(offset):
        if offset <= 0:
            return False
        boot = container.read_at(offset, 512)
        return len(boot) >= 11 and boot[3:11] == b'EXFAT   '

    if head[510] == 0x55 and head[511] == 0xAA:
        for i in range(4):
            off = 446 + i * 16
            ptype = head[off + 4]
            start_lba, = struct.unpack_from('<I', head, off + 8)
            if ptype in (0x07, 0x17, 0x0C) and start_lba > 0:
                if check(start_lba * 512):
                    return start_lba * 512
        for i in range(4):
            off = 446 + i * 16
            ptype = head[off + 4]
            start_lba, = struct.unpack_from('<I', head, off + 8)
            if ptype != 0 and start_lba > 0:
                if check(start_lba * 512):
                    return start_lba * 512

    gpt = container.read_at(512, 512)
    gpt = gpt + b'\0' * (512 - len(gpt))
    if gpt[:8] == b'EFI PART':
        entries_lba, = struct.unpack_from('<Q', gpt, 72)
        num_entries, = struct.unpack_from('<I', gpt, 80)
        entry_size, = struct.unpack_from('<I', gpt, 84)
        for i in range(min(num_entries, 128)):
            entry = container.read_at(entries_lba * 512 + i * entry_size,
                                      entry_size)
            entry = entry + b'\0' * (entry_size - len(entry))
            if entry[:16] == b'\0' * 16:
                continue
            first_lba, = struct.unpack_from('<Q', entry, 32)
            if check(first_lba * 512):
                return first_lba * 512
    raise SegaError('could not find an exFAT partition in the container')


# ---------------------------------------------------------------------------
# exFAT (OPTION containers).
# ---------------------------------------------------------------------------

class _NullStream:
    def read_at(self, offset, n):
        return b''

    def extents(self, offset, n):
        return iter(())


class _ClusterFile:
    """A byte range spread over an exFAT cluster chain."""
    __slots__ = ('vol', 'chain', 'data_len')

    def __init__(self, vol, chain, data_len):
        self.vol = vol
        self.chain = chain
        self.data_len = data_len

    def read_at(self, offset, n):
        if offset >= self.data_len or n <= 0:
            return b''
        want = min(n, self.data_len - offset)
        out = bytearray()
        cs = self.vol.cluster_size
        cur = offset
        while len(out) < want:
            idx = cur // cs
            if idx >= len(self.chain):
                break
            pos = self.vol.cluster_offset(self.chain[idx]) + cur % cs
            take = min(want - len(out), cs - cur % cs)
            chunk = self.vol.container.read_at(self.vol.part_offset + pos,
                                               take)
            if not chunk:
                break
            out += chunk
            cur += len(chunk)
        return bytes(out)

    def extents(self, offset, n):
        end = min(offset + n, self.data_len)
        cs = self.vol.cluster_size
        chain = self.chain
        while offset < end and offset // cs < len(chain):
            first = last = offset // cs
            while (last + 1 < len(chain) and (last + 1) * cs < end
                   and chain[last + 1] == chain[last] + 1):
                last += 1
            self.vol.cluster_offset(chain[last])        # bounds check
            pos = self.vol.cluster_offset(chain[first]) + offset % cs
            take = min((last + 1) * cs, end) - offset
            yield self.vol.part_offset + pos, take
            offset += take


class ExFat:
    """Read-only exFAT volume inside an OPTION container."""

    def __init__(self, container):
        self.container = container
        self.part_offset = find_exfat_partition(container)
        boot = container.read_exact_at(self.part_offset, 512)
        if boot[3:11] != b'EXFAT   ':
            raise SegaError('not an exFAT volume')
        volume_flags, = struct.unpack_from('<H', boot, 106)
        bps_shift = boot[108]
        spc_shift = boot[109]
        num_fats = boot[110]
        if not (9 <= bps_shift <= 12):
            raise SegaError('invalid exFAT bytes-per-sector shift')
        if spc_shift > 25 - bps_shift:
            raise SegaError('invalid exFAT sectors-per-cluster shift')
        if num_fats not in (1, 2):
            raise SegaError('invalid exFAT FAT count')
        active = bool(volume_flags & 1)
        if (active and num_fats != 2) or (not active and num_fats != 1):
            raise SegaError(
                'exFAT active-FAT flag does not match the FAT count')
        self.bps = 1 << bps_shift
        self.spc = 1 << spc_shift
        self.cluster_size = self.bps * self.spc
        self.fat_offset, = struct.unpack_from('<I', boot, 80)
        self.fat_length, = struct.unpack_from('<I', boot, 84)
        self.cluster_heap_offset, = struct.unpack_from('<I', boot, 88)
        self.cluster_count, = struct.unpack_from('<I', boot, 92)
        self.root_cluster, = struct.unpack_from('<I', boot, 96)
        if self.cluster_count == 0:
            raise SegaError('invalid exFAT cluster count')
        if self.cluster_count > (1 << 28):
            raise SegaError('exFAT cluster count is implausibly large')
        if not (2 <= self.root_cluster <= self.cluster_count + 1):
            raise SegaError('invalid exFAT root cluster')
        fat_index = 1 if active else 0
        fat_pos = self.part_offset \
            + (self.fat_offset + self.fat_length * fat_index) * self.bps
        fat_raw = container.read_exact_at(fat_pos, self.cluster_count * 4)
        # array('I') uses the machine's native byte order (little-endian on
        # every platform this tool runs on).
        self.fat = array('I')
        self.fat.frombytes(fat_raw)

    def cluster_offset(self, cluster):
        if cluster < 2 or cluster - 2 >= self.cluster_count:
            raise SegaError(f'invalid exFAT cluster {cluster}')
        sector = self.cluster_heap_offset + self.spc * (cluster - 2)
        return sector * self.bps

    def chain(self, first):
        out = []
        c = first
        n = len(self.fat)
        while 2 <= c < n and self.fat[c] != 0xFFFFFFF7:
            out.append(c)
            if len(out) > self.cluster_count:
                raise SegaError('exFAT cluster chain contains a loop')
            c = self.fat[c]
        return out

    def open_stream(self, first_cluster, data_length, no_fat_chain):
        if first_cluster == 0:
            return _NullStream()
        if no_fat_chain:
            count = (data_length + self.cluster_size - 1) // self.cluster_size
            chain = list(range(first_cluster, first_cluster + count))
        else:
            chain = self.chain(first_cluster)
            if not chain:
                raise SegaError(
                    f'exFAT cluster chain starting at {first_cluster} '
                    'is empty')
            if data_length > self.cluster_size * len(chain):
                raise SegaError('exFAT data length exceeds its cluster chain')
        return _ClusterFile(self, chain, data_length)

    def _read_all(self, stream, limit):
        out = bytearray()
        off = 0
        while off < limit:
            chunk = stream.read_at(off, min(CHUNK, limit - off))
            if not chunk:
                break
            out += chunk
            off += len(chunk)
        if len(out) < limit:
            raise SegaError('exFAT stream ends early')
        return bytes(out)

    def _parse_dir_items(self, data, is_root):
        """Parse 32-byte directory entries; return item tuples."""
        items = []
        pos = 0
        n = len(data)
        while pos + 32 <= n:
            t = data[pos]
            ent = data[pos:pos + 32]
            pos += 32
            if 0 < t < 0x80:
                continue                    # unused entry
            if t < 0x81:
                break                       # end of directory
            if t & 0x40:
                raise SegaError(
                    'secondary exFAT directory entry at primary position')
            if t == 0x85:
                secondary_count = ent[1]
                if secondary_count < 2:
                    raise SegaError(
                        'exFAT file entry without stream or name')
                file_attrs, = struct.unpack_from('<H', ent, 4)
                is_dir = bool(file_attrs & 0x10)
                if pos + 32 > n:
                    raise SegaError('truncated exFAT stream extension')
                se = data[pos:pos + 32]
                pos += 32
                if se[0] != 0xC0:
                    raise SegaError('expected exFAT stream extension entry')
                se_flags = se[1]
                name_length = se[3]
                valid_len, = struct.unpack_from('<Q', se, 8)
                first_cluster, = struct.unpack_from('<I', se, 20)
                data_len, = struct.unpack_from('<Q', se, 24)
                if (first_cluster == 0 and data_len != 0) or first_cluster < 2:
                    raise SegaError('invalid exFAT stream extension')
                if not (se_flags & 1):
                    raise SegaError(
                        'exFAT stream extension lacks the '
                        'allocation-possible flag')
                if name_length == 0:
                    raise SegaError('exFAT stream without a name length')
                if valid_len > data_len:
                    raise SegaError(
                        'exFAT valid data length exceeds data length')
                if is_dir and valid_len != data_len:
                    raise SegaError('invalid exFAT directory stream length')
                no_fat_chain = bool(se_flags & 2)
                name_count = secondary_count - 1
                if name_count != (name_length + 14) // 15:
                    raise SegaError(
                        'exFAT file name entry count does not match')
                chunks = []
                byte_len = 2 * name_length
                for _ in range(name_count):
                    if pos + 32 > n:
                        raise SegaError('truncated exFAT file name entry')
                    ne = data[pos:pos + 32]
                    pos += 32
                    if ne[0] != 0xC1:
                        raise SegaError('expected exFAT file name entry')
                    if ne[1] & 1:
                        raise SegaError(
                            'exFAT file name entry has the '
                            'allocation-possible flag set')
                    take = min(30, byte_len)
                    chunks.append(ne[2:2 + take])
                    byte_len -= take
                try:
                    name = b''.join(chunks).decode('utf-16-le')
                except UnicodeDecodeError:
                    raise SegaError('invalid exFAT file name encoding') \
                        from None
                items.append((name, is_dir, valid_len, first_cluster,
                              data_len, no_fat_chain))
            elif is_root and t in (0x81, 0x82, 0x83, 0xA0):
                continue        # allocation bitmap / upcase / label / GUID
            else:
                raise SegaError(
                    f'unexpected exFAT directory entry type {t:#04x}')
        return items

    def scan(self):
        """Walk the whole volume; return ``(entries, warnings)``."""
        self.warnings = []
        entries = []
        chain = self.chain(self.root_cluster)
        if not chain:
            raise SegaError('exFAT root cluster chain is empty')
        root_data = self._read_all(
            _ClusterFile(self, chain, self.cluster_size * len(chain)),
            self.cluster_size * len(chain))
        root_items = self._parse_dir_items(root_data, True)
        self._walk(root_items, '', entries)
        return entries, self.warnings

    def _walk(self, items, prefix, entries):
        for (name, is_dir, valid_len, first_cluster, data_len,
             no_fat_chain) in items:
            if not name:
                self.warnings.append(
                    f'skipping unnamed entry under "{prefix or "/"}"')
                continue
            path = f'{prefix}/{name}' if prefix else name
            if is_dir:
                entries.append(Entry(path, True, 0,
                                     stream=(first_cluster, data_len,
                                             no_fat_chain)))
                try:
                    stream = self.open_stream(first_cluster, data_len,
                                              no_fat_chain)
                    data = self._read_all(stream, data_len)
                    sub = self._parse_dir_items(data, False)
                except SegaError as exc:
                    self.warnings.append(f'skipping directory "{path}": {exc}')
                    continue
                self._walk(sub, path, entries)
            else:
                entries.append(Entry(path, False, valid_len,
                                     stream=(first_cluster, valid_len,
                                             no_fat_chain)))


# ---------------------------------------------------------------------------
# Extraction driver.
# ---------------------------------------------------------------------------

def _safe_join(outdir, rel):
    """Validated destination path string for a path inside the container."""
    if not rel or rel.startswith(('/', '\\')):
        raise SegaError(f'unsafe path inside container: {rel!r}')
    rel = rel.replace('\\', '/')
    for comp in rel.split('/'):
        if comp in ('', '.', '..'):
            raise SegaError(f'unsafe path inside container: {rel!r}')
    return f'{outdir}/{rel}'


class _Output:
    """One destination file; opened by its first piece, closed by its last."""
    __slots__ = ('dest', 'size', 'remaining', 'fd', 'lock')

    def __init__(self, dest, size):
        self.dest = dest
        self.size = size
        self.remaining = size
        self.fd = -1
        self.lock = threading.Lock()

    def write(self, data, offset):
        """Write one piece; returns True when the file is complete."""
        n = len(data)
        with self.lock:
            if self.fd < 0:
                self.fd = self._open()
                if n < self.size:       # zero extents stay holes
                    os.ftruncate(self.fd, self.size)
        done = 0
        while done < n:
            done += os.pwrite(self.fd, data[done:] if done else data,
                              offset + done)
        return self.finish(n)

    def finish(self, n):
        """Account for ``n`` bytes; returns True when the file is complete."""
        with self.lock:
            self.remaining -= n
            if self.remaining:
                return False
            self.close()
            return True

    def create_empty(self):
        """Create a file that has no data to write, only a size."""
        fd = self._open()
        try:
            os.ftruncate(fd, self.size)
        finally:
            os.close(fd)

    def _open(self):
        return os.open(self.dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                       | os.O_CLOEXEC, 0o666)

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


class _Window:
    """A page-aligned container range and the file pieces inside it."""
    __slots__ = ('start', 'end', 'pieces')

    def __init__(self):
        self.start = self.end = 0
        self.pieces = []    # (output, file_offset, source, length)


class _Pipeline:
    """Worker threads that read, decrypt and write windows."""

    def __init__(self, containers, on_progress):
        self.containers = containers
        self.on_progress = on_progress
        self.lock = threading.Lock()
        self.done_files = 0
        self.done_bytes = 0
        self.error = None
        self.outputs = set()        # files that may still be open
        self.last_progress = time.monotonic()
        self.fds = [self._open(c) for c in containers.containers]
        self.queue = queue.Queue(WORKERS * 2)
        self.threads = [threading.Thread(target=self._work, daemon=True)
                        for _ in range(WORKERS)]
        for t in self.threads:
            t.start()

    @staticmethod
    def _open(container):
        """Open a container for reading data.

        Direct I/O skips the page cache: no extra copy, and a huge
        container does not push everything else out of memory.
        """
        direct = getattr(os, 'O_DIRECT', 0)
        if direct and container.data_offset % PAGE == 0:
            fd = -1
            try:
                fd = os.open(container.path,
                             os.O_RDONLY | os.O_CLOEXEC | direct)
                os.preadv(fd, [mmap.mmap(-1, PAGE)], container.data_offset)
                return fd
            except OSError:         # not supported by this filesystem
                if fd >= 0:
                    os.close(fd)
        return os.open(container.path, os.O_RDONLY | os.O_CLOEXEC)

    # -- called from the main thread ----------------------------------------

    def submit(self, window):
        while True:
            self.report()
            try:
                self.queue.put(window, timeout=PROGRESS_INTERVAL)
                return
            except queue.Full:
                pass

    def report(self, force=False):
        if self.error is not None:
            raise self.error
        now = time.monotonic()
        if force or now - self.last_progress >= PROGRESS_INTERVAL:
            self.last_progress = now
            self.on_progress(self.done_files, self.done_bytes)

    def finish(self):
        """Wait for all submitted windows and report the final state."""
        for _ in self.threads:
            self.submit(None)
        for t in self.threads:
            while t.is_alive():
                t.join(PROGRESS_INTERVAL)
                self.report()
        self.report(force=True)

    def shutdown(self):
        """Stop the workers (also after an error) and close every file."""
        if self.error is None and any(t.is_alive() for t in self.threads):
            self.error = SegaError('extraction was interrupted')
        while any(t.is_alive() for t in self.threads):
            try:
                self.queue.put(None, timeout=0.05)
            except queue.Full:
                pass
        for fd in self.fds:
            os.close(fd)
        for output in self.outputs:
            output.close()

    def add_done(self, files, nbytes):
        with self.lock:
            self.done_files += files
            self.done_bytes += nbytes

    # -- worker threads -----------------------------------------------------

    def _work(self):
        # Page-aligned buffers, reused for every window.
        size = WINDOW + PAGE
        ct = memoryview(mmap.mmap(-1, size))
        pt = memoryview(mmap.mmap(-1, size + PAGE))
        while True:
            window = self.queue.get()
            if window is None:
                return
            if self.error is not None:
                continue            # drain the queue
            try:
                self._process(window, ct, pt)
            except BaseException as exc:
                self.error = exc

    def _process(self, window, ct, pt):
        start = window.start
        n = window.end - start
        if n:
            index, local = self.containers.split(start)
            container = self.containers.containers[index]
            got = 0
            while got < n:
                r = os.preadv(self.fds[index], [ct[got:n]],
                              container.data_offset + local + got)
                if r <= 0:
                    raise SegaError('container data ends early')
                got += r
            container.decrypt_pages(ct[:n], pt, local)
        files = nbytes = 0
        for output, offset, source, length in window.pieces:
            if isinstance(source, int):
                source = pt[source - start:source - start + length]
            files += output.write(source, offset)
            nbytes += length
        self.add_done(files, nbytes)


def _extract_files(containers, jobs, pipeline):
    """Map ``(output, value)`` jobs to windows and feed the pipeline."""
    window = _Window()
    for output, value in jobs:
        size = output.size
        offset = 0
        zeros = 0
        if size:
            pipeline.outputs.add(output)
        for source, length in value.extents(0, size) if size else ():
            if source is None:
                zeros += length
                offset += length
                continue
            if not isinstance(source, int):
                if len(window.pieces) >= MAX_PIECES:
                    pipeline.submit(window)
                    window = _Window()
                window.pieces.append((output, offset, source, length))
                offset += length
                continue
            index, local = containers.split(source)
            if local + length > containers.containers[index].length:
                raise SegaError(f'{output.dest}: container data ends early')
            while length:
                start = source // PAGE * PAGE
                take = min(length, start + WINDOW - source)
                end = -(-(source + take) // PAGE) * PAGE
                if window.end == 0:
                    window.start = start
                    window.end = start
                # Join the current window if this piece follows closely.
                if (not window.start <= start <= window.end + WINDOW_GAP
                        or len(window.pieces) >= MAX_PIECES
                        or start >= window.start + WINDOW):
                    pipeline.submit(window)
                    window = _Window()
                    window.start = start
                elif end > window.start + WINDOW:
                    take = window.start + WINDOW - source
                    end = window.start + WINDOW
                window.end = max(window.end, end)
                window.pieces.append((output, offset, source, take))
                source += take
                offset += take
                length -= take
        if offset < size:
            raise SegaError(
                f'{output.dest}: container data ends early '
                f'({offset} of {size} bytes mapped)')
        if zeros == size:
            output.create_empty()
            pipeline.add_done(1, size)
        elif zeros:
            pipeline.add_done(int(output.finish(zeros)), zeros)
        if len(pipeline.outputs) >= 4096:
            pipeline.outputs = {o for o in pipeline.outputs if o.remaining}
    if window.pieces:
        pipeline.submit(window)


class Package:
    """What a container says about itself, for planning an extraction."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.name = os.path.basename(self.path)
        container = Container(self.path)
        try:
            self.game = container.game_id.decode('ascii', 'replace')
            self.version = container.version
            self.base_version = container.base_version
            self.order = (container.version, container.timestamp)
            self.uuid = self.parent_uuid = None
            self.is_app = container.container_type != 2
            if self.is_app:
                layers = PackageLayers(container).layers
                self.uuid = layers[-1].uuid
                self.parent_uuid = layers[0].parent_uuid
        finally:
            container.close()

    @property
    def is_update(self):
        return self.parent_uuid is not None


def version_text(version):
    return '%d.%02d.%02d' % version


def inspect(path):
    """Read a container's Package description, or raise SegaError."""
    return Package(path)


def _packages_beside(path):
    """Every readable .app package in the same folder as ``path``."""
    folder = os.path.dirname(path)
    for name in sorted(os.listdir(folder)):
        if name.lower().endswith('.app'):
            try:
                package = Package(os.path.join(folder, name))
            except (SegaError, OSError, struct.error):
                continue
            if package.is_app:
                yield package


def plan(paths):
    """Turn selected containers into extraction jobs.

    Returns ``(jobs, notes, problems)``.  A job is a list of Packages
    from the base package to the newest update, ready for extract(); notes
    and problems are messages for the user.

    An update is matched to its parent by VHD UUID, first among the
    selected files and then in the update's folder.  Updates that build on
    each other are chained in order.  Updates made for the same parent
    each replace the whole difference, so they cannot be combined: the
    newest one is used.
    """
    jobs, notes, problems = [], [], []
    selected = []
    for path in dict.fromkeys(os.path.abspath(p) for p in paths):
        try:
            package = Package(path)
        except (SegaError, OSError, struct.error) as exc:
            problems.append(f'{os.path.basename(path)}: {exc}')
            continue
        if package.is_app:
            selected.append(package)
        else:
            jobs.append([package])

    known = {}
    for package in selected:
        known.setdefault(package.uuid, package)
    searched = set()

    def chain_for(package):
        chain = [package]
        while chain[0].is_update:
            child = chain[0]
            parent = known.get(child.parent_uuid)
            folder = os.path.dirname(child.path)
            if parent is None and folder not in searched:
                searched.add(folder)
                for other in _packages_beside(child.path):
                    known.setdefault(other.uuid, other)
                parent = known.get(child.parent_uuid)
            if parent is None:
                raise SegaError(
                    f'{child.name} is an update to {child.game} '
                    f'{version_text(child.base_version)}, which was not '
                    'found. Select that package too, or put it in the '
                    'same folder.')
            if any(parent.uuid == p.uuid for p in chain):
                raise SegaError(f'{child.name} has a circular parent')
            chain.insert(0, parent)
        return chain

    groups = {}
    for package in selected:
        try:
            chain = chain_for(package)
        except SegaError as exc:
            problems.append(str(exc))
            continue
        groups.setdefault(chain[0].uuid, []).append(chain)
    for chains in groups.values():
        best = max(chains, key=lambda c: (c[-1].order, len(c)))
        used = {package.uuid for package in best}
        for chain in chains:
            package = chain[-1]
            if package.uuid not in used:
                notes.append(
                    f'{version_text(package.version)} was not needed: '
                    f'{version_text(best[-1].version)} replaces it')
        jobs.append(best)
    return jobs, notes, problems


def extract(paths, outdir, progress=None):
    """Extract one container, or a base package plus updates.

    ``paths`` is a path, or a list of paths ordered from the base package
    to the newest update (see plan()).  ``progress`` (optional) is called
    from this thread as ``progress(files_done, files_total, bytes_done,
    bytes_total)``, a few times per second and once at the end.  Returns
    ``(files, bytes)``.
    """
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]
    outdir = os.path.abspath(outdir)
    os.makedirs(outdir, exist_ok=True)
    containers = []
    try:
        for path in paths:
            container = Container(path)
            containers.append(container)
            missing = (container.data_offset + container.length
                       - os.path.getsize(path))
            if missing > 0:
                raise SegaError(
                    f'{os.path.basename(path)} is incomplete: '
                    f'{missing:,} bytes are missing from the end')
        return _extract(ContainerSet(containers), outdir, progress)
    finally:
        for container in containers:
            container.close()


def _extract(containers, outdir, progress):
    first = containers.containers[0]
    is_option = first.container_type == 2
    if is_option:
        if len(containers.containers) > 1:
            raise SegaError('option containers cannot be combined')
        vol = ExFat(first)
        entries, warnings = vol.scan()

        def value_for(entry):
            return vol.open_stream(*entry.stream)
    else:
        ntfs = Ntfs(PartitionReader(VhdStack(containers)))
        entries, warnings = ntfs.scan()

        def value_for(entry):
            return ntfs.find_value(entry.mft, 0x80, '')

    for w in warnings:
        print(f'warning: {w}', file=sys.stderr)

    # De-duplicate case-insensitive path collisions (last one wins) and
    # sort by path.
    seen = {}
    for e in entries:
        seen[e.path.lower()] = e
    entries = sorted(seen.values(), key=lambda e: e.path)

    # Create all directories first, then plan the files in on-disk order.
    made = {outdir}
    files = []
    total_bytes = 0
    for e in entries:
        dest = _safe_join(outdir, e.path)
        folder = dest if e.is_dir else dest.rpartition('/')[0]
        if folder not in made:
            os.makedirs(folder, exist_ok=True)
            made.add(folder)
        if not e.is_dir:
            files.append((e, dest))
            total_bytes += e.size
    total_files = len(files)
    if not is_option:
        files.sort(key=lambda f: f[0].mft)      # read the MFT in order

    jobs = []
    for e, dest in files:
        value = value_for(e)
        jobs.append((_first_offset(value), _Output(dest, e.size), value))
    jobs.sort(key=lambda job: job[0])

    def on_progress(done_files, done_bytes):
        if progress is not None:
            progress(done_files, total_files, done_bytes, total_bytes)

    pipeline = _Pipeline(containers, on_progress)
    try:
        _extract_files(containers, ((o, v) for _, o, v in jobs), pipeline)
        pipeline.finish()
    finally:
        pipeline.shutdown()
    return total_files, total_bytes


def _first_offset(value):
    """Sort key: roughly where a value's data starts on its volume."""
    if isinstance(value, StitchedValue):
        value = value.segments[0][1]
    if isinstance(value, RunsValue):
        return next((disk for _, _, disk in value.runs if disk is not None),
                    0)
    if isinstance(value, _ClusterFile):
        return value.chain[0] if value.chain else 0
    return 0


def _make_progress():
    state = {'last': 0.0}

    def progress(done, total, done_bytes, total_bytes):
        now = time.monotonic()
        if now - state['last'] >= 1 or done == total:
            state['last'] = now
            print(f'{done}/{total} files '
                  f'({done_bytes / 2**20:.1f}/{total_bytes / 2**20:.1f} MiB)',
                  file=sys.stderr)
    return progress


def main(argv=None):
    argv = list(sys.argv if argv is None else argv)
    if len(argv) < 3:
        print(f'usage: {argv[0]} <container.app|.opt>... <output-dir>',
              file=sys.stderr)
        return 2
    try:
        jobs, notes, problems = plan(argv[1:-1])
        if problems:
            raise SegaError('; '.join(problems))
        if len(jobs) != 1:
            raise SegaError('these containers do not belong together; '
                            'extract them one at a time')
        for note in notes:
            print(f'note: {note}', file=sys.stderr)
        files, nbytes = extract([p.path for p in jobs[0]], argv[-1],
                                progress=_make_progress())
    except SegaError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('interrupted', file=sys.stderr)
        return 130
    print(f'extracted {files} files ({nbytes} bytes)')
    return 0


if __name__ == '__main__':
    sys.exit(main())