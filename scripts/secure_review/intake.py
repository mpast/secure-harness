"""Read an untrusted directory into memory without following, loading, or running it.

Nothing is dropped because of its name, encoding or folder. What cannot be read is a gap.
"""

import codecs
import hashlib
import io
import json
import os
import re
import secrets
import stat
import struct
import zipfile
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from . import sanitize

MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 200 * 1024 * 1024
MAX_FILES = 50000
MAX_ENTRIES = 200000
MAX_DEPTH = 64
MAX_UNPACKED = 32 * 1024 * 1024

# Read last, so padding these cannot use up the budget for the application's own code.
LOW_PRIORITY = {"node_modules", "vendor", "third_party", ".venv", "venv", "site-packages", ".git", ".hg", ".svn", "dist", "build", "target"}
CODE = {
    ".py", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".go", ".rb", ".php", ".phtml",
    ".java", ".kt", ".kts", ".cs", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".swift", ".scala", ".sh",
    ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".pl", ".lua", ".vue", ".svelte", ".html", ".sql", ".ex", ".exs",
}
SHEBANGS = (("python", ".py"), ("node", ".js"), ("ruby", ".rb"), ("php", ".php"), ("bash", ".sh"), ("sh", ".sh"))
CREDENTIAL_NAMES = {".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", "credentials"}
DATA_NAMES = CREDENTIAL_NAMES | {
    "package-lock.json", "npm-shrinkwrap.json", "composer.lock", "pipfile.lock", "packages.lock.json",
    "yarn.lock", "go.sum", "cargo.lock", "poetry.lock", "uv.lock",
}
KEY_VALUE = re.compile(r"[ \t]*(?:[#;].*|(?:export )?[\w./:@-]{1,200}[ \t]*=[^`();|]*|\[[\w .:-]{1,80}\]|machine [\w.-]+.*|)[ \t]*")
PEM_LINE = re.compile(r"-----(?:BEGIN|END) [A-Z0-9 ]{1,60}-----|[A-Za-z0-9+/=]{0,200}")
CODING = re.compile(r"coding[:=][ \t]*([-\w.]{1,40})")


class UnsafeTarget(Exception):
    pass


@dataclass
class File:
    id: str
    path: str
    text: str = field(repr=False)  # raw, for local checks only; never sent or saved
    plain: str = field(repr=False)
    lines: list = field(repr=False)  # redacted; the only form that may leave
    signals: list
    hits: list
    kind: str
    low_priority: bool
    withheld: str = ""


@dataclass
class Snapshot:
    files: list
    skipped: list
    digest: str
    links: list
    repositories: list
    blobs: list  # (path, hits) for content that can only be searched for secrets


def check_target(target, harness, state, home):
    if not os.path.isabs(target):
        raise UnsafeTarget("the target must be an absolute path")
    try:
        path = Path(target).resolve(strict=True)
        harness, state, home = (Path(p).resolve() for p in (harness, state, home))
    except (OSError, RuntimeError):
        raise UnsafeTarget("the target does not exist or cannot be resolved")
    if not path.is_dir():
        raise UnsafeTarget("the target must be a directory")
    if path == Path(path.anchor):
        raise UnsafeTarget("the whole disk cannot be reviewed")
    if contains(path, home):
        raise UnsafeTarget("the target would include your home directory")
    # /System/Volumes/Data is an alias of the whole disk that ancestry checks cannot see.
    for system in ("/System", "/proc", "/sys", "/dev", "/etc", "/private/etc"):
        if os.path.exists(system) and contains(Path(system), path):
            raise UnsafeTarget("system directories cannot be reviewed")
    if contains(path, harness) or contains(harness, path):
        raise UnsafeTarget("the target overlaps this harness")
    if state.exists() and (contains(path, state) or contains(state, path)):
        raise UnsafeTarget("the target overlaps the report directory")
    if contains(home, path):
        for part in (path, *path.parents):
            if os.path.samefile(part, home):
                break
            if os.path.samefile(part.parent, home) and (part.name.startswith(".") or part.name.lower() == "library"):
                raise UnsafeTarget("the target is inside a private area of your home directory")
    return path


def contains(parent, child):
    """Compared by inode, because macOS paths are case-insensitive."""
    return any(p.exists() and os.path.samefile(parent, p) for p in (child, *child.parents))


def file_kind(path, text):
    extension = os.path.splitext(path)[1].lower()
    if extension in CODE:
        return extension
    if text.startswith("#!"):
        first = text[:200].split("\n", 1)[0]
        for word, kind in SHEBANGS:
            if word in first:
                return kind
        return ".sh"
    if text.lstrip()[:5].lower() == "<?php":
        return ".php"
    return extension


def decode(data, extension):
    """Return (text, signal). text is None for data that is really binary."""
    for bom, encoding in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
                          (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if data.startswith(bom):
            return data.decode(encoding, "replace"), "unusual-encoding"
    head = data[:8192]
    if b"\0" in data:
        pairs = len(head) // 2
        if pairs > 8:
            for position, encoding in ((1, "utf-16-le"), (0, "utf-16-be")):
                if head[position::2].count(0) > pairs * 0.8 and head[1 - position::2].count(0) < pairs * 0.1:
                    return data.decode(encoding, "replace"), "unusual-encoding"
        control = sum(byte < 32 and byte not in (9, 10, 12, 13) for byte in head)
        # A stray NUL must not turn source code into an ignored binary.
        if extension not in CODE and control > max(8, len(head) // 10):
            return None, ""
        if extension in CODE and control > max(64, len(head) // 2):
            return None, ""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    if extension in (".py", ".pyw", ".rb") or text.startswith("#!"):
        declared = CODING.search("\n".join(text[:500].split("\n")[:2]))
        if declared:
            name = re.sub(r"[-_.]", "", declared.group(1).lower())
            if name in ("utf7", "u7", "unicode11utf7"):
                return data.decode("utf-7", "replace"), "unusual-encoding"
            if name not in ("utf8", "utf8sig", "ascii", "usascii", "latin1", "iso88591", "binary"):
                return text, "unusual-encoding"
    return text, ""


def withheld(name, text):
    """Withhold only files whose content really is data. A name alone hides nothing."""
    name = name.lower()
    lines = text.split("\n")
    if (name in CREDENTIAL_NAMES or name.startswith(".env") or name.endswith((".env", ".tfvars"))) and all(
        KEY_VALUE.fullmatch(line) for line in lines
    ):
        return "credential file"
    if name.endswith((".pem", ".key")) or name.startswith("id_"):
        if "-----BEGIN " in text and all(PEM_LINE.fullmatch(line.strip()) for line in lines):
            return "key file"
    if name in ("package-lock.json", "npm-shrinkwrap.json", "composer.lock", "pipfile.lock", "packages.lock.json"):
        try:
            if isinstance(json.loads(text, parse_int=str), dict):
                return "lockfile"
        except Exception:  # hostile input: if it does not parse it gets reviewed
            return ""
    if name in ("yarn.lock", "go.sum", "cargo.lock", "poetry.lock", "uv.lock"):
        shape = {
            "yarn.lock": r"#.*|\"?[@\w.-][^();=`]*:|[ \t]+[^();=`]*(?:#[0-9a-f]+)?\"?|",
            "go.sum": r"\S+ v\S+ h1:[A-Za-z0-9+/=]+|",
        }.get(name, r"#.*|\[[\w.\"-]+\]|\[\[[\w.-]+\]\]|[ \t]*[\w.\"-]+ ?= ?(?:[\"\[{].*|true|false|\d+)|[ \t]*[\"{\]}].*|")
        if all(re.fullmatch(shape, line) for line in lines if len(line) < 5000) and max(map(len, lines)) < 5000:
            return "lockfile"
    return ""


def unpack(data):
    """Yield (member, bytes or None) for zip and gzip, within a fixed budget."""
    if data.startswith(b"\x1f\x8b"):
        try:
            stream = zlib.decompressobj(31)
            content = stream.decompress(data, MAX_UNPACKED)
            yield "(gzip)", content
            if not stream.eof or stream.unused_data:
                yield "(rest of gzip)", None
        except zlib.error:
            yield "(gzip)", None
    elif data.startswith(b"PK\x03\x04"):
        try:
            budget = MAX_UNPACKED
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                members = archive.infolist()
                for number, member in enumerate(members):
                    if number >= 5000 or budget <= 0:
                        yield "(remaining members)", None
                        return
                    if member.is_dir():
                        continue
                    if member.flag_bits & 1 or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        yield member.filename, None
                        continue
                    with archive.open(member) as handle:
                        content = handle.read(budget + 1)
                    if len(content) > budget:
                        yield member.filename, None
                        return
                    budget -= len(content)
                    yield member.filename, content
        except (zipfile.BadZipFile, zlib.error, struct.error, OSError, EOFError, ValueError, RuntimeError, NotImplementedError):
            yield "(unreadable archive)", None


def searchable(data):
    """Binary data as text, including strings stored as UTF-16."""
    text = data.decode("latin-1")
    if b"\0" in data:
        text += "\n" + re.sub(rb"([\x20-\x7e])\x00", rb"\1", data).decode("latin-1")
    return re.sub(r"[^\x20-\x7e]+", "\n", text)


def snapshot(root):
    files, skipped, links, repositories, blobs = [], [], [], [], []
    # Compared by inode, so no mount, firmlink or spelling can lead a walk into these.
    private = set()
    for protected in (Path.home(), Path.home() / ".ssh"):
        if protected.exists():
            info = protected.stat()
            private.add((info.st_dev, info.st_ino))
    digest = hashlib.sha256()
    used, entries, ids = 0, 0, set()

    def skip(path, reason):
        skipped.append((path, reason))

    def search_binary(shown, data):
        _, _, _, hits = sanitize.prepare(searchable(data))
        # Random bytes look random: only recognised formats count inside binaries.
        found = [(0, hit) for _, hit in hits if hit.confidence == "high"]
        if found:
            blobs.append((shown, found))

    def read_file(parent, name, shown, low):
        nonlocal used
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except OSError:
            return skip(shown, "unreadable")
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return skip(shown, "not a regular file")
            if info.st_nlink > 1:
                return skip(shown, "hard link (may point outside the target)")
            if info.st_size > MAX_FILE:
                return skip(shown, "file too large")
            if len(files) >= MAX_FILES or used + info.st_size > MAX_TOTAL:
                return skip(shown, "repository limit reached")
            try:
                data = handle.read(MAX_FILE + 1)
            except OSError:
                return skip(shown, "unreadable")
        if len(data) > MAX_FILE:
            return skip(shown, "file grew while reading")
        used += len(data)
        digest.update(shown.encode("utf-8", "surrogateescape") + b"\0" + hashlib.sha256(data).digest())

        inside_git = ".git" in shown.lower().split("/")[:-1]
        if inside_git and re.search(r"(?i)(?:^|/)\.git/(?:objects/|index$)", shown):
            return  # the history reader handles the object database
        extension = os.path.splitext(name)[1].lower()
        if data.startswith((b"PK\x03\x04", b"\x1f\x8b")):
            skip(shown, "archive: searched for secrets only")
            for member, content in unpack(data):
                inner = "%s!%s" % (shown, member)
                if content is None:
                    skip(inner, "archive member could not be read")
                    continue
                used += len(content)
                if used > MAX_TOTAL:
                    return skip(inner, "repository limit reached")
                search_binary(inner, content)
            return
        text, signal = decode(data, extension)
        if text is None:
            search_binary(shown, data)
            return skip(shown, "binary: searched for secrets only")
        clear, lines, signals, hits = sanitize.prepare(text, shown)
        if signal:
            signals.append((1, signal))
        kind = file_kind(shown, clear)
        reason = withheld(name, clear)
        if not reason and (name.lower() in DATA_NAMES or name.lower().startswith(".env")) and kind not in CODE:
            kind = ".js"  # data by name, code by content: Node loads any file name as JavaScript
        if inside_git and kind not in CODE:
            reason = "git metadata"
        while True:
            # Random, so a target cannot predict an id or recognise the canaries.
            file_id = "f" + secrets.token_hex(4)
            if file_id not in ids:
                ids.add(file_id)
                break
        files.append(File(file_id, shown, text, clear, lines, signals, hits, kind, low, reason))

    def open_directory(parts):
        current = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts:
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                os.close(current)
                current = following
            return current
        except OSError:
            os.close(current)
            raise

    # Breadth first, so one deep or huge directory cannot starve the rest.
    normal, later = deque([((), False)]), deque()
    while normal or later:
        parts, low = (normal or later).popleft()
        prefix = "".join(part + "/" for part in parts)
        try:
            directory = open_directory(parts)
        except OSError:
            skip(prefix or ".", "unreadable directory")
            continue
        try:
            names = []
            try:
                with os.scandir(directory) as iterator:
                    for entry in iterator:
                        entries += 1
                        if entries > MAX_ENTRIES:
                            skip(prefix or ".", "entry limit reached")
                            break
                        names.append(entry.name)
            except OSError:
                skip(prefix or ".", "unreadable directory")
                continue
            if (parts and parts[-1].lower() == ".git") or {"HEAD", "objects", "refs"} <= set(names):
                repositories.append(parts)
            for name in sorted(names):
                shown = prefix + name
                try:
                    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                except OSError:
                    skip(shown, "unreadable")
                    continue
                if stat.S_ISLNK(info.st_mode):
                    skip(shown, "symbolic link")
                    try:
                        destination = os.readlink(name, dir_fd=directory)
                    except OSError:
                        continue
                    if os.path.isabs(destination) or os.path.normpath(prefix + destination).split("/")[0] == "..":
                        links.append(shown)
                elif stat.S_ISREG(info.st_mode):
                    read_file(directory, name, shown, low)
                    if name == ".git":
                        skip(shown, "linked git directory: history not followed")
                elif not stat.S_ISDIR(info.st_mode):
                    skip(shown, "special file")
                elif (info.st_dev, info.st_ino) in private:
                    skip(shown, "private directory")
                elif len(parts) >= MAX_DEPTH:
                    skip(shown, "directory too deep")
                elif (parts and parts[-1].lower() == ".git" and name == "objects"):
                    continue  # read by the history reader
                else:
                    child_low = low or name.lower() in LOW_PRIORITY
                    (later if child_low else normal).append((parts + (name,), child_low))
        finally:
            os.close(directory)
    return Snapshot(files, skipped, digest.hexdigest(), links, repositories, blobs)
