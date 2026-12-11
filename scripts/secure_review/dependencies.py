"""Parse lockfiles as text. Never runs a package manager or reads its configuration."""

import json
import re
from collections import namedtuple

from . import sanitize

Package = namedtuple("Package", "ecosystem name version public")

NAMES = {
    "npm": r"(?:@[a-z0-9][a-z0-9._~-]{0,80}/)?[A-Za-z0-9_][A-Za-z0-9._~-]{0,120}",
    "PyPI": r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}",
    "crates.io": r"[A-Za-z0-9][A-Za-z0-9_-]{0,64}",
    "RubyGems": r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}",
    "Packagist": r"[a-z0-9][a-z0-9_.-]{0,80}/[a-z0-9][a-z0-9_.-]{0,100}",
    "NuGet": r"[A-Za-z0-9_][A-Za-z0-9._-]{0,100}",
    "Maven": r"[A-Za-z0-9_][A-Za-z0-9._-]{0,100}:[A-Za-z0-9_][A-Za-z0-9._-]{0,100}",
    "Go": r"[A-Za-z0-9][A-Za-z0-9.-]{0,80}(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,80}){1,8}",
}
VERSION = re.compile(r"v?[0-9][A-Za-z0-9.+_-]{0,79}")
PURL_TYPES = {"npm": "npm", "PyPI": "pypi", "crates.io": "cargo", "RubyGems": "gem", "Packagist": "composer", "Go": "golang", "NuGet": "nuget", "Maven": "maven"}
UNSUPPORTED = {"pom.xml", "packages.config", "bun.lockb"}
# manifest: lockfiles that would resolve it
NEEDS_LOCK = {
    "package.json": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"},
    "pyproject.toml": {"poetry.lock", "uv.lock", "requirements.txt"},
    "pipfile": {"pipfile.lock"},
    "cargo.toml": {"cargo.lock"},
    "gemfile": {"gemfile.lock"},
    "composer.json": {"composer.lock"},
    "build.gradle": {"gradle.lockfile"},
    "build.gradle.kts": {"gradle.lockfile"},
}


def _load(text):
    # Integers stay text: converting a multi-megabyte number takes quadratic time.
    return json.loads(text, parse_int=str)


def _npm(text):
    lock = _load(text)
    if "packages" not in lock:
        raise ValueError("lockfile v1 is unsupported")
    for path, item in lock["packages"].items():
        if "node_modules/" not in path or item.get("link"):
            continue
        name = item.get("name") or path.rsplit("node_modules/", 1)[1]
        public = str(item.get("resolved", "")).startswith("https://registry.npmjs.org/")
        yield Package("npm", name, item.get("version"), public)


def _yarn(text):
    name = version = None
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            if name and version:
                yield Package("npm", name, version, False)
            match = re.match(r'"?((?:@[^/@"\s]{1,90}/)?[^/@"\s,:]{1,130})@', line)
            name, version = (match.group(1) if match else None), None
        elif name:
            found = re.match(r'  version:? "?([^"\s]{1,90})"?$', line)
            if found:
                version = found.group(1)
            elif version and line.startswith("  resolved "):
                public = line[11:].lstrip('"').startswith(("https://registry.yarnpkg.com/", "https://registry.npmjs.org/"))
                yield Package("npm", name, version, public)
                name = None
    if name and version:
        yield Package("npm", name, version, False)


def _pnpm(text):
    inside = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            inside = line.rstrip() == "packages:"
        elif inside:
            match = re.match(r"  ['\"]?/?((?:@[^/@\s]{1,90}/)?[^/@\s'\":]{1,130})@([^('\":\s]{1,90})", line)
            if match:
                yield Package("npm", match.group(1), match.group(2), False)


def _toml_lock(text, ecosystem, is_public):
    for block in text.split("[[package]]")[1:]:
        name, version = (re.search(r'^%s = "([^"\n]{1,150})"' % key, block, re.M) for key in ("name", "version"))
        if name and version:
            yield Package(ecosystem, name.group(1), version.group(1), is_public(block))


def _gems(text):
    public = in_gem = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            in_gem, public = line.strip() == "GEM", False
        elif in_gem and line.startswith("  remote: "):
            public = line[10:].rstrip("/") == "https://rubygems.org"
        elif in_gem:
            match = re.match(r"    ([^\s()]{1,110}) \(([0-9][^\s()-]{0,79})", line)
            if match:
                yield Package("RubyGems", match.group(1), match.group(2), public)


def _composer(text):
    lock = _load(text)
    for item in (lock.get("packages") or []) + (lock.get("packages-dev") or []):
        public = item.get("notification-url") == "https://packagist.org/downloads/"
        yield Package("Packagist", item.get("name"), str(item.get("version", "")).lstrip("v"), public)


def _go(text):
    inside = False
    for line in text.splitlines():
        line = line.split("//")[0].strip()
        if line in ("require (", "require("):
            inside = True
        elif line == ")":
            inside = False
        elif inside or line.startswith("require "):
            parts = (line if inside else line[8:]).split()
            if len(parts) == 2:
                yield Package("Go", parts[0], parts[1].lstrip("v"), False)


def _requirements(text):
    for line in text.splitlines():
        match = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]{0,100})(?:\[[^\]]{0,100}\])?==([^\s;#\\]{1,80})", line)
        if match:
            yield Package("PyPI", match.group(1), match.group(2), False)


def _pipfile(text):
    lock = _load(text)
    for group in ("default", "develop"):
        for name, item in (lock.get(group) or {}).items():
            version = str(item.get("version", ""))
            if version.startswith("=="):
                yield Package("PyPI", name, version[2:], False)


def _nuget(text):
    for framework in _load(text)["dependencies"].values():
        for name, item in framework.items():
            if item.get("resolved"):
                yield Package("NuGet", name, item["resolved"], False)


def _gradle(text):
    for line in text.splitlines():
        match = re.match(r"([^#:=\s]{1,110}:[^:=\s]{1,110}):([^:=\s]{1,80})=", line)
        if match:
            yield Package("Maven", match.group(1), match.group(2), False)


def _bun(text):
    inside = False
    for line in text.splitlines():
        if line.strip().startswith('"packages"'):
            inside = True
        elif inside:
            match = re.match(r'\s{1,8}"[^"\n]{1,200}": ?\["((?:@[^/@"\s]{1,90}/)?[^/@"\s:]{1,130})@([0-9][^"\s]{0,79})"', line)
            if match:
                yield Package("npm", match.group(1), match.group(2), False)


PARSERS = {
    "pipfile.lock": _pipfile,
    "packages.lock.json": _nuget,
    "gradle.lockfile": _gradle,
    "bun.lock": _bun,
    "package-lock.json": _npm,
    "npm-shrinkwrap.json": _npm,
    "yarn.lock": _yarn,
    "pnpm-lock.yaml": _pnpm,
    "poetry.lock": lambda t: _toml_lock(t, "PyPI", lambda b: False),
    "uv.lock": lambda t: _toml_lock(t, "PyPI", lambda b: 'source = { registry = "https://pypi.org/simple" }' in b),
    "cargo.lock": lambda t: _toml_lock(t, "crates.io", lambda b: 'source = "registry+https://github.com/rust-lang/crates.io-index"' in b),
    "gemfile.lock": _gems,
    "composer.lock": _composer,
    "go.mod": _go,
    "requirements.txt": _requirements,
}


def valid(package):
    if not isinstance(package.name, str) or not isinstance(package.version, str):
        return False
    if not re.fullmatch(NAMES[package.ecosystem], package.name) or not VERSION.fullmatch(package.version):
        return False
    return not any(hit.confidence == "high" for hit in sanitize.secret_scan.find(package.name + " " + package.version))


def collect(snapshot):
    found, gaps = {}, []
    present = {file.path.rsplit("/", 1)[-1].lower() for file in snapshot.files}
    for file in snapshot.files:
        if file.low_priority:
            continue  # manifests of installed copies are covered by the root lockfile
        name = file.path.rsplit("/", 1)[-1].lower()
        if name in NEEDS_LOCK and not NEEDS_LOCK[name] & present:
            gaps.append((file.path, "manifest without a lockfile: resolved versions unknown"))
        if re.fullmatch(r"requirements[\w.-]*\.txt", name):
            name = "requirements.txt"
        if name in UNSUPPORTED:
            gaps.append((file.path, "dependency format not supported"))
        if name not in PARSERS:
            continue
        try:
            parsed = list(PARSERS[name](file.plain))
        except Exception:  # hostile input; the file becomes a reported gap
            gaps.append((file.path, "lockfile could not be parsed"))
            continue
        rejected = 0
        for package in parsed:
            if not valid(package):
                rejected += 1
                continue
            key = package[:3]
            # If any lockfile says a coordinate is not public, treat it as private.
            found[key] = found.get(key, True) and package.public
        if rejected:
            gaps.append((file.path, "%d unsafe or unsupported package entries" % rejected))
        if not parsed:
            gaps.append((file.path, "no resolved packages found"))
    return [Package(*key, public) for key, public in sorted(found.items())], gaps


def purl(package):
    name, version = package.name.replace("@", "%40"), package.version.replace("+", "%2B")
    if package.ecosystem == "Go":
        version = "v" + version
    if package.ecosystem == "Maven":
        name = name.replace(":", "/")
    return "pkg:%s/%s@%s" % (PURL_TYPES[package.ecosystem], name, version)
