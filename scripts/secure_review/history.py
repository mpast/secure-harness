"""Search git history for secrets by reading objects as data.

Git is never run: a repository's config can make git execute commands.
"""

import hashlib
import os
import re
import stat
import struct
import time
import zlib
from collections import OrderedDict, namedtuple

from . import intake, sanitize

MAX_PACK = 256 * 1024 * 1024
MAX_OBJECT = 16 * 1024 * 1024
MAX_WORK = 768 * 1024 * 1024
MAX_OBJECTS = 500000
MAX_CHAIN = 4096
MAX_CACHE = 64 * 1024 * 1024
SECONDS = 120
TYPES = {1: b"commit", 2: b"tree", 3: b"blob", 4: b"tag"}

Found = namedtuple("Found", "path hit")


class Budget(Exception):
    pass


class Damaged(Exception):
    pass


class Reader:
    def __init__(self, root, current):
        self.root = root
        self.current = current  # values present in the working tree, reported there already
        self.deadline = time.monotonic() + SECONDS
        self.work = self.objects = 0
        self.seen, self.values = set(), set()
        self.found, self.names, self.problems = [], {}, set()

    def spend(self, amount):
        self.work += amount
        if self.work > MAX_WORK or time.monotonic() > self.deadline:
            raise Budget()

    def directory(self, parts):
        current = os.open(str(self.root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts:
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                os.close(current)
                current = following
            return current
        except OSError:
            os.close(current)
            raise

    def read(self, directory, name, limit):
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            # Git makes hard links in local clones, but a planted one could point anywhere.
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit or info.st_nlink > 1:
                raise Damaged()
            return handle.read(limit)

    def repository(self, parts):
        try:
            objects = self.directory(parts + ("objects",))
        except OSError:
            self.problems.add("object database unreadable")
            return
        try:
            for name in sorted(os.listdir(objects)):
                if re.fullmatch("[0-9a-f]{2}", name):
                    self.loose(objects, name)
                elif name == "pack":
                    self.packs(objects)
                elif name == "info":
                    self.alternates(objects)
        except OSError:
            self.problems.add("object database unreadable")
        finally:
            os.close(objects)

    def alternates(self, objects):
        try:
            os.stat("info/alternates", dir_fd=objects, follow_symlinks=False)
        except OSError:
            return
        self.problems.add("external object store not followed")

    def loose(self, objects, prefix):
        try:
            folder = os.open(prefix, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=objects)
        except OSError:
            self.problems.add("unreadable objects")
            return
        try:
            for name in os.listdir(folder):
                try:
                    stream = zlib.decompressobj()
                    data = stream.decompress(self.read(folder, name, MAX_OBJECT), MAX_OBJECT + 100)
                    self.spend(len(data) + 64)
                    header, _, content = data.partition(b"\0")
                    if not stream.eof:
                        raise Damaged()
                    self.handle(header.split(b" ")[0], content)
                except (OSError, zlib.error, Damaged):
                    self.problems.add("unreadable objects")
        finally:
            os.close(folder)

    def packs(self, objects):
        try:
            folder = os.open("pack", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=objects)
        except OSError:
            self.problems.add("unreadable packs")
            return
        try:
            for name in sorted(os.listdir(folder)):
                if name.endswith(".pack"):
                    try:
                        self.pack(self.read(folder, name, MAX_PACK))
                    except (OSError, zlib.error, Damaged, IndexError, ValueError, struct.error):
                        self.problems.add("pack unreadable or too large")
        finally:
            os.close(folder)

    def inflate(self, pack, start, size):
        """Return (data or None when too large, offset after the compressed stream)."""
        stream = zlib.decompressobj()
        parts, total, position = [], 0, start
        keep = size <= MAX_OBJECT
        while not stream.eof:
            chunk = pack[position:position + 65536]
            if not chunk:
                raise Damaged()
            position += len(chunk)
            while True:
                output = stream.decompress(chunk, 1024 * 1024)
                self.spend(len(output) + 64)
                total += len(output)
                if total > size:
                    raise Damaged()
                if keep:
                    parts.append(output)
                chunk = stream.unconsumed_tail
                if not chunk:
                    break
        if total != size:
            raise Damaged()
        return (b"".join(parts) if keep else None), position - len(stream.unused_data)

    def pack(self, pack):
        magic, version, count = struct.unpack(">4sII", pack[:12])
        if magic != b"PACK" or version not in (2, 3):
            raise Damaged()
        entries, position = {}, 12
        for _ in range(count):
            self.objects += 1
            if self.objects > MAX_OBJECTS:
                raise Budget()
            offset, byte = position, pack[position]
            position += 1
            kind, size, shift = (byte >> 4) & 7, byte & 15, 4
            while byte & 0x80:
                byte = pack[position]
                position += 1
                size |= (byte & 0x7F) << shift
                shift += 7
                if shift > 60:
                    raise Damaged()
            base = None
            if kind == 6:
                byte = pack[position]
                position += 1
                distance = byte & 0x7F
                while byte & 0x80:
                    byte = pack[position]
                    position += 1
                    distance = ((distance + 1) << 7) | (byte & 0x7F)
                    if distance > len(pack):
                        raise Damaged()
                base = offset - distance
                if not 12 <= base < offset:
                    raise Damaged()
            elif kind == 7:
                base = pack[position:position + 20]
                position += 20
            elif kind not in TYPES:
                raise Damaged()
            data, position = self.inflate(pack, position, size)
            if data is None:
                self.problems.add("object too large")
            else:
                entries[offset] = (kind, base, data)
        self.resolve(entries)

    def resolve(self, entries):
        children, queue = {}, []
        for offset, (kind, base, data) in entries.items():
            if kind in TYPES:
                queue.append(offset)
            else:
                children.setdefault(base, []).append(offset)
        done, cache, cached, resolved = set(), OrderedDict(), [0], 0

        def remember(key, value):
            cache[key] = value
            cached[0] += len(value[1])
            while cached[0] > MAX_CACHE and len(cache) > 1:
                cached[0] -= len(cache.popitem(last=False)[1][1])

        stack = [(offset, None, 0) for offset in queue]
        while stack:
            offset, parent, depth = stack.pop()
            if offset in done or depth > MAX_CHAIN:
                continue
            kind, _, data = entries[offset]
            if parent is None:
                name = TYPES[kind]
            elif parent in cache:
                name, source = cache[parent]
                try:
                    data = self.delta(source, data)
                except (Damaged, IndexError):
                    self.problems.add("unreadable deltas")
                    continue
            else:
                self.problems.add("delta memory limit reached")
                continue
            done.add(offset)
            resolved += 1
            sha = self.handle(name, data)
            waiting = children.pop(offset, []) + children.pop(sha, [])
            if waiting:
                remember(offset, (name, data))
                stack.extend((child, offset, depth + 1) for child in waiting)
        if resolved < len(entries):
            self.problems.add("some deltas could not be resolved")

    def delta(self, source, delta):
        position, sizes = 0, []
        for _ in range(2):
            value = shift = 0
            while True:
                byte = delta[position]
                position += 1
                value |= (byte & 0x7F) << shift
                shift += 7
                if not byte & 0x80:
                    break
                if shift > 60:
                    raise Damaged()
            sizes.append(value)
        if sizes[0] != len(source) or sizes[1] > MAX_OBJECT:
            raise Damaged()
        output = bytearray()
        while position < len(delta):
            command = delta[position]
            position += 1
            if command & 0x80:
                start = length = 0
                for index in range(7):
                    if command & (1 << index):
                        if index < 4:
                            start |= delta[position] << (8 * index)
                        else:
                            length |= delta[position] << (8 * (index - 4))
                        position += 1
                length = length or 0x10000
                if start + length > len(source) or len(output) + length > sizes[1]:
                    raise Damaged()
                output += source[start:start + length]
            elif command:
                if position + command > len(delta) or len(output) + command > sizes[1]:
                    raise Damaged()
                output += delta[position:position + command]
                position += command
            else:
                raise Damaged()
        if len(output) != sizes[1]:
            raise Damaged()
        self.spend(len(output) + 64)
        return bytes(output)

    def handle(self, name, content):
        digest = hashlib.sha1(b"%s %d\0" % (name, len(content)) + content).digest()
        if digest in self.seen:
            return digest
        self.seen.add(digest)
        if name == b"tree":
            for match in re.finditer(rb"[0-7]{5,6} ([^\0]{1,255})\0([\s\S]{20})", content):
                if len(self.names) < MAX_OBJECTS:
                    self.names.setdefault(match.group(2), match.group(1).decode("utf-8", "replace"))
            return digest
        self.spend(len(content))
        text, _ = intake.decode(content, "")
        binary = text is None
        clear = sanitize.plain((intake.searchable(content) if binary else text).replace("\r\n", "\n"))
        for hit in sanitize.secret_scan.find(clear):
            # Low-confidence matches across a whole history are mostly noise.
            if not hit.report or hit.confidence == "low" or (binary and hit.confidence != "high"):
                continue
            value = hashlib.sha256(clear[hit.start:hit.end].encode("utf-8", "replace")).digest()
            if value not in self.values and value not in self.current:
                self.values.add(value)
                self.found.append((digest, hit))
        return digest


def scan(root, snapshot):
    """Return (status, detail, findings) for secrets that exist only in history."""
    if not snapshot.repositories:
        return "skipped", "no git object database in the target", []
    current = {
        hashlib.sha256(file.plain[hit.start:hit.end].encode("utf-8", "replace")).digest()
        for file in snapshot.files if not file.path.lower().startswith(".git/")
        for _, hit in file.hits
    }
    reader = Reader(root, current)
    try:
        for parts in snapshot.repositories:
            reader.repository(parts)
    except Budget:
        reader.problems.add("time or size budget reached")
    found = [
        Found("git-object:%s (%s)" % (digest.hex()[:12], reader.names.get(digest, "name unknown")), hit)
        for digest, hit in reader.found
    ]
    detail = "; ".join(["%d objects" % len(reader.seen)] + sorted(reader.problems))
    return ("partial" if reader.problems else "complete"), detail, found
