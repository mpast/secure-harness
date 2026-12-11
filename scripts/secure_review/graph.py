"""Which files belong together, worked out from the text alone.

An import is only ever a lookup among files already in the snapshot. It can never name a
path on disk. All fan-out is capped, because the target controls every byte of the input.
"""

import posixpath
import re
from collections import Counter, deque
from itertools import zip_longest

READ = 1000000  # characters of each file used for linking
MAX_IMPORTS = 300
MAX_LINKS = 60
MAX_DEFINITIONS = 800
MAX_FEATURE = 60
DEPTH = 4
HOLDERS = 16  # definers remembered for an ambiguous name
MAX_LITERALS = 500

FAMILY = {}
for family, kinds in (
    ("py", ".py .pyw"), ("js", ".js .jsx .mjs .cjs .ts .tsx .mts .cts .vue .svelte"), ("go", ".go"), ("rb", ".rb"),
    ("php", ".php .phtml"), ("jvm", ".java .kt .kts .scala"), ("cs", ".cs"), ("rs", ".rs"), ("c", ".c .h .cc .cpp .hpp .m"),
    ("ex", ".ex .exs"), ("swift", ".swift"), ("lua", ".lua"), ("sh", ".sh .bash .zsh"),
    ("html", ".html .erb .jinja .jinja2 .j2 .ejs .twig .jsp .hbs .cshtml"),
):
    for kind in kinds.split():
        FAMILY[kind] = family

IMPORTS = {
    "py": re.compile(r"(?m)^[ \t]{0,40}from[ \t]+([.\w]{1,200})[ \t]+import[ \t]*(\([^)]{0,2000}\)|[^\n#]{1,400})|^[ \t]{0,40}import[ \t]+([\w., \t]{1,300})"),
    "js": re.compile(r"(?:\bfrom|\bimport|\brequire)[ \t]{0,5}\(?[ \t]{0,5}[\"']([^\"'\s]{1,300})[\"']"),
    "go": re.compile(r"(?m)^[ \t]{0,20}(?:import[ \t]+)?(?:[\w.]{1,40}[ \t]+)?\"([\w./-]{2,200})\"[ \t]*$"),
    "rb": re.compile(r"\brequire(?:_relative)?[ \t(]{1,5}[\"']([^\"'\s]{1,200})[\"']"),
    "php": re.compile(r"(?m)^[ \t]{0,20}use[ \t]+\\?([\w\\]{3,200})|\b(?:require|include)(?:_once)?[^;\n\"']{0,60}[\"']([^\"'\s]{1,200})[\"']"),
    "jvm": re.compile(r"(?m)^[ \t]{0,20}import[ \t]+(?:static[ \t]+)?([\w.]{3,200})"),
    "rs": re.compile(r"(?m)^[ \t]{0,20}(?:pub[ \t]+)?mod[ \t]+(\w{1,80})[ \t]*;|\bcrate::([\w:]{1,200})"),
    "c": re.compile(r"(?m)^[ \t]{0,20}#[ \t]{0,5}include[ \t]{0,5}\"([^\"\n]{1,200})\""),
}
DEFINES = re.compile(
    r"\b(?:class|interface|trait|struct|enum|module|object|def|fn|function\*?|type|func(?:[ \t]*\([^)\n]{0,100}\))?)"
    r"[ \t]+(?:self\.)?([A-Za-z_]\w{3,80})|\bexport[ \t]+(?:const|let|var)[ \t]+([A-Za-z_$]\w{3,80})"
)
MODULE_DEFINES = re.compile(r"\bdefmodule[ \t]+(?:[A-Z]\w{0,80}\.){0,6}([A-Z]\w{3,80})")
# Distinctive strings tie together what imports do not: events, queues, routes, templates.
LITERAL = re.compile(r"[\"'`]([A-Za-z0-9_/][A-Za-z0-9_./:-]{5,100})[\"'`]")
C_DEFINES = re.compile(r"(?m)^[A-Za-z_][\w *]{0,80}\b([A-Za-z_]\w{3,80})[ \t]{0,3}\([^;{)]{0,300}\)\s{0,5}\{")
WORD = re.compile(r"[A-Za-z_]\w{3,}")

ENTRY = re.compile(
    r"@\w{0,40}(?:\.|\b)(?:route|get|post|put|patch|delete|websocket)\s{0,3}\(|@(?:Get|Post|Put|Patch|Delete|Request)(?:Mapping)?\b"
    r"|@(?:RestController|Controller|WebServlet|KafkaListener|RabbitListener|SqsListener|shared_task|api_view)\b|\[(?:ApiController|Http(?:Get|Post|Put|Patch|Delete))"
    r"|\b(?:app|router|server|route|r|e|g|mux|api|fastify)\.(?:get|post|put|patch|delete|all|route|GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\s{0,3}\("
    r"|\burlpatterns\b|\bHandleFunc\s{0,3}\(|export\s{1,5}(?:async\s{1,5})?(?:function|const)\s{1,5}(?:GET|POST|PUT|PATCH|DELETE)\b"
    r"|export\s{1,5}default\s{1,5}(?:async\s{1,5})?function\s{0,5}\w{0,40}\s{0,3}\(\s{0,3}req"
    r"|\bexports\.handler\b|\bdef lambda_handler\b|<\s{0,2}ApplicationController\b|Route::(?:get|post|put|patch|delete|resource)"
    r"|\bint main\s{0,3}\(|\bfunc main\s{0,3}\(|\bfn main\s{0,3}\(|\bpublic static void main\b|if __name__ ==|\bsys\.argv\b"
    r"|\brecv(?:from)?\s{0,3}\(|\.(?:consume|subscribe|on_message)\s{0,3}\(|\$_(?:GET|POST|REQUEST|FILES)\b"
    r"|@(?:Query|Mutation|Resolver)\s{0,3}\(|\bMap(?:Get|Post|Put|Delete)\s{0,3}\("
)
ENTRY_PATH = re.compile(r"(?i)(?:^|/)(?:routes?|urls|controllers?|handlers?|views?|endpoints?|resolvers?|webhooks?)(?:\.\w+$|/)|controller\.\w+$")
GUARD_PATH = re.compile(
    r"(?i)(?:^|/)(?:middlewares?|proxy|hooks\.server|guards?|auth\w{0,20}|permissions?|polic(?:y|ies)|application_controller"
    r"|security_?config\w{0,10}|interceptors?|kernel|filters?)\.\w+$"
)
GUARD = re.compile(
    r"\b(?:before_request|before_action|SecurityFilterChain|addFilterBefore|UseAuthorization|MIDDLEWARE)\b"
    r"|\b(?:app|router|r)\.(?:use|Use|middleware|add_middleware)\s{0,3}\("
)
ROLES = set(
    "controller controllers service services repository repo policy policies route routes router handler handlers model models "
    "store storage logic rules table dao view views serializer schema guard middleware usecase interactor permit record finder "
    "api impl test tests spec dto entity index init main manager validator".split()
)
PIECES = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def _stem(path):
    words = [word.lower() for word in PIECES.findall(path.rsplit("/", 1)[-1].split(".")[0])]
    stem = "".join(word for word in words if word not in ROLES)
    return stem if len(stem) >= 3 else ""


def _shared(a, b):
    count = 0
    for left, right in zip(a.split("/")[:-1], b.split("/")[:-1]):
        if left != right:
            break
        count += 1
    return count


class Graph:
    def __init__(self, files):
        self.files = [file for file in files if not file.withheld]
        self.by_id = {file.id: file for file in self.files}
        self.family = {file.id: FAMILY.get(file.kind) for file in self.files}
        self.code = [file for file in self.files if self.family[file.id]]
        self._index()
        self.defined, definers, stems = {}, {}, {}
        for file in self.code:
            names = {}
            patterns = {"c": (DEFINES, C_DEFINES), "ex": (DEFINES, MODULE_DEFINES)}.get(self.family[file.id], (DEFINES,))
            for pattern in patterns:
                line, position = 1, 0
                for count, match in enumerate(pattern.finditer(file.plain[:READ])):
                    if count >= MAX_DEFINITIONS:
                        break
                    line += file.plain.count("\n", position, match.start())
                    position = match.start()
                    names.setdefault(match.group(match.lastindex), line)
            self.defined[file.id] = names
            for name in names:
                holders = definers.setdefault((self.family[file.id], name), [])
                if len(holders) < HOLDERS:
                    holders.append(file)
            stem = _stem(file.path)
            if stem:
                stems.setdefault((self.family[file.id], stem), []).append(file)

        self.links, self.used_by, self.relatives = {}, {}, {}
        # Candidates too ambiguous to send automatically. The model can still ask for them,
        # so planting look-alikes cannot make the real file unreachable.
        self.maybe = {}
        self.by_literal = self._literals()
        for file in self.code:
            imported = self._imports(file)
            imported += self.by_literal.get(file.id, [])
            # Only count names that few files define, or everything would link to everything.
            mentions, seen_words = Counter(), set()
            for word in WORD.findall(file.plain[:READ]):
                holders = definers.get((self.family[file.id], word))
                if not holders or word in self.defined[file.id]:
                    continue
                if len(holders) < 4:
                    for holder in holders:
                        if file.low_priority or not holder.low_priority:
                            mentions[holder.id] += 1
                elif len(word) >= 8 and word not in seen_words:
                    seen_words.add(word)
                    self._maybe(file, holders)
            ordered = list(dict.fromkeys([f.id for f in imported] + [key for key, _ in mentions.most_common(MAX_LINKS)]))
            ordered = [key for key in ordered if key != file.id]
            self.links[file.id] = ordered[:MAX_LINKS]
            if len(ordered) > MAX_LINKS:
                # Over the cap: still offered, starting from the end a flood would have pushed out.
                self._maybe(file, [self.by_id[key] for key in reversed(ordered[MAX_LINKS:])])
            for key in self.links[file.id]:
                users = self.used_by.setdefault(key, [])
                if len(users) < MAX_LINKS:
                    users.append(file.id)
        for group in stems.values():
            if 2 <= len(group) <= 6:
                for file in group:
                    self.relatives[file.id] = [other.id for other in group if other.id != file.id]

        # Loaded by reflection or configuration, as far as the text shows.
        self.unreferenced = sorted((f.id for f in self.code if f.id not in self.used_by and not f.low_priority),
                                   key=lambda key: self.by_id[key].path)
        self.entries = [f.id for f in self.code if ENTRY.search(f.plain[:READ]) or ENTRY_PATH.search(f.path)]
        guards = [f for f in self.code if GUARD_PATH.search(f.path) or GUARD.search(f.plain[:READ])]
        self.guards = [f.id for f in sorted(guards, key=lambda f: (f.low_priority, not GUARD_PATH.search(f.path)))][:200]

    def _index(self):
        self.suffixes, self.folders = {}, {}
        for file in self.code:
            parts = posixpath.splitext(file.path)[0].split("/")
            for size in range(1, min(len(parts), 8) + 1):
                holders = self.suffixes.setdefault("/".join(parts[-size:]), [])
                if len(holders) < 50:
                    holders.append(file)
            folder = file.path.split("/")[:-1]
            for size in range(1, min(len(folder), 8) + 1):
                holders = self.folders.setdefault("/".join(folder[-size:]), [])
                if len(holders) < 50:
                    holders.append(file)
        self.exact = {}
        for file in self.code:
            self.exact.setdefault(posixpath.splitext(file.path)[0], []).append(file)

    def _relative(self, source, spec):
        path = posixpath.normpath(posixpath.join(posixpath.dirname(source.path), spec))
        if path.startswith(("/", "../")) or path == "..":
            return []  # outside the snapshot
        base = posixpath.splitext(path)
        names = [path] + ([base[0]] if base[1].lower() in FAMILY else [])
        names += [posixpath.normpath(posixpath.join(path, inner)) for inner in ("index", "mod", "__init__")]
        for name in names:
            if name in self.exact:
                return self.exact[name][:3]
        return []

    def _suffix(self, source, spec, shortest=1):
        parts = [part for part in spec.split("/") if part not in ("", ".", "..")][-8:]
        if parts and posixpath.splitext(parts[-1])[1].lower() in FAMILY:
            parts[-1] = posixpath.splitext(parts[-1])[0]
        # Longest match first: `App\Support\FileSink` is src/Support/FileSink.php.
        for start in range(0, max(1, len(parts) - shortest + 1)):
            name = "/".join(parts[start:])
            for key in (name, name + "/index", name + "/__init__"):
                found = [f for f in self.suffixes.get(key, ()) if self.family[f.id] == self.family[source.id]
                         and (source.low_priority or not f.low_priority)]
                if found:
                    # A look-alike elsewhere cannot replace the real file: the nearest three are all kept.
                    ranked = sorted(found, key=lambda f: (-_shared(source.path, f.path), len(f.path)))
                    if len(ranked) > 3:
                        self._maybe(source, reversed(ranked))  # farthest first: decoys sit closest
                    return ranked[:3]
        return []

    def _maybe(self, source, candidates):
        pool = self.maybe.setdefault(source.id, [])
        for candidate in candidates:
            if len(pool) >= MAX_LINKS:
                break
            if candidate.id != source.id and candidate.id not in pool:
                pool.append(candidate.id)

    def _literals(self):
        holders, linked = {}, {}
        for file in self.code:
            for count, match in enumerate(LITERAL.finditer(file.plain[:READ])):
                if count >= MAX_LITERALS:
                    break
                value = match.group(1)
                dotted = "." in value and all(part.isidentifier() for part in value.split("."))
                if "/" in value or dotted:
                    target = value.replace(".", "/") if dotted else posixpath.splitext(value)[0].strip("/")
                    found = []
                    if "/" in target:
                        # A URL can name a handler file: /api/x is app/api/x/route.ts.
                        for key in (target, target + "/route", target + "/index"):
                            found += self.suffixes.get(key, ())
                    named = [f for f in found if f is not file and (file.low_priority or not f.low_priority)]
                    linked.setdefault(file.id, []).extend(named[:3])
                camel = len(value) >= 10 and value.isalnum() and not value.islower() and not value.isupper()
                if camel or any(mark in value for mark in "._:/-"):
                    group = holders.setdefault(value, [])
                    if len(group) < HOLDERS and (not group or group[-1] is not file):
                        group.append(file)
        for group in holders.values():
            if 2 <= len(group) <= 3:
                for file in group:
                    linked.setdefault(file.id, []).extend(
                        f for f in group if f is not file and (file.low_priority or not f.low_priority))
            elif 3 < len(group) < HOLDERS:
                for file in group:
                    self._maybe(file, group)
        return linked

    def _imports(self, file):
        family = self.family[file.id]
        pattern = IMPORTS.get(family)
        if not pattern:
            return []
        found = []
        for count, match in enumerate(pattern.finditer(file.plain[:READ])):
            if count >= MAX_IMPORTS:
                break
            if family == "py":
                module, names, plain = match.groups()
                if plain is not None:
                    for item in plain.split(",")[:10]:
                        words = item.split()
                        if words:
                            name = words[0].replace(".", "/")
                            found += self._suffix(file, name, name.count("/") + 1)
                    continue
                dots = len(module) - len(module.lstrip("."))
                base = module[dots:].replace(".", "/")
                members = [words[0] for words in (item.split() for item in names.strip("()").split(",")[:30]) if words]
                if dots:
                    prefix = "../" * (dots - 1) + base
                    for spec in [prefix] + [posixpath.join(prefix, m) for m in members if m.isidentifier()]:
                        found += self._relative(file, spec or ".")
                else:
                    found += self._suffix(file, base, base.count("/") + 1)
                    for member in members:
                        if member.isidentifier():
                            found += self._suffix(file, base + "/" + member, base.count("/") + 2)
                continue
            spec = next((group for group in match.groups() if group), "")
            if family == "js":
                if spec.startswith("."):
                    found += self._relative(file, spec)
                elif spec[:2] in ("@/", "~/", "$/") or spec[:1] == "#":
                    found += self._suffix(file, spec.lstrip("@~$#/"))
                elif "/" in spec:
                    found += self._suffix(file, spec, 2)
            elif family == "go":
                parts = spec.split("/")
                for start in range(len(parts) - 1):
                    package = self.folders.get("/".join(parts[start:][-8:]))
                    if package:
                        found += [f for f in package if self.family[f.id] == "go"][:8]
                        break
            elif family == "rb":
                found += self._relative(file, spec) or self._suffix(file, spec)
            elif family == "php":
                if "\\" in spec:
                    found += self._suffix(file, spec.replace("\\", "/"))
                else:
                    found += self._relative(file, spec.lstrip("/")) or self._suffix(file, spec)
            elif family == "jvm":
                found += self._suffix(file, spec.replace(".", "/"), 2)
            elif family == "rs":
                found += self._relative(file, spec) or self._suffix(file, spec.replace("::", "/"))
            elif family == "c":
                found += self._relative(file, spec) or self._suffix(file, spec)
        return found

    def guards_for(self, file_id, trusted=()):
        path = self.by_id[file_id].path

        def rank(key):
            guard = self.by_id[key].path
            folder = posixpath.dirname(guard)
            covers = not folder or path.startswith(folder + "/")
            return (not covers, key not in trusted, not GUARD_PATH.search(guard), -_shared(path, guard))

        pool = [key for key in dict.fromkeys(list(trusted) + self.guards) if key != file_id and key in self.by_id]
        return sorted(pool, key=rank)[:2]

    def feature(self, file_id, trusted_guards=(), depth=DEPTH):
        """The file, what it reaches, who mounts it, and what guards it, most useful first."""
        ordered, queue = [file_id], deque([(file_id, 0)])
        seen = {file_id}

        def add(key):
            if key not in seen and len(ordered) < MAX_FEATURE:
                seen.add(key)
                ordered.append(key)
                return True
            return False

        while queue:
            key, level = queue.popleft()
            if level < depth:
                for other in self.links.get(key, ()):
                    if add(other):
                        queue.append((other, level + 1))
        for other in self.relatives.get(file_id, ()):
            add(other)
        for other in self.used_by.get(file_id, ())[:3]:
            add(other)
        if file_id in self.entries:
            for other in self.guards_for(file_id, trusted_guards):
                add(other)
        return ordered

    def neighbours(self, file_ids, limit):
        """Files a model may ask for: the ones near what it was given."""
        given, near = set(file_ids), {}
        pools = []
        for key in file_ids:
            # Ambiguous candidates alternate with certain ones, so neither can crowd out the other.
            pools.append(self.maybe.get(key, []))
            pools.append(self.links.get(key, []) + self.used_by.get(key, []) + self.relatives.get(key, []))
        for group in zip_longest(*pools):
            for other in group:
                if other is not None and other not in given:
                    near[other] = None
            if len(near) >= limit:
                break
        for other in self.guards:
            if other not in given:
                near.setdefault(other, None)
        if file_ids and len(near) < limit:
            here = self.by_id[file_ids[0]].path
            for other in sorted(self.unreferenced, key=lambda key: -_shared(here, self.by_id[key].path)):
                if other not in given:
                    near.setdefault(other, None)
                if len(near) >= limit:
                    break
        return list(near)[:limit]
