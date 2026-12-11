"""Portable sink rules on raw text. They work without Semgrep, even if a file does not parse."""

from .patterns import match, rule

PY = (".py", ".pyw")
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".html")
PHP = (".php", ".phtml")
ANY = None
DOCS = (".md", ".rst", ".adoc")

S = r"(?:\s|/\*[^*\n]{0,40}\*/){0,5}"  # space or a comment used to split a call
INPUT = r"(?:req|request)\.(?:query|params|body|args|form|GET|POST|values|json)"

RULES = (
    rule("dynamic-code", ANY, r"(?<![\w.$])(?<!def )(?<!function )eval" + S + r"\(", "injection", "high",
         "Dynamic code evaluation."),
    rule("dynamic-code-python", PY, r"(?<![\w.])(?<!def )exec\s{0,5}\(", "injection", "high", "Dynamic code execution."),
    rule("dynamic-code-js", JS, r"new\s{1,5}Function" + S + r"\(|(?:globalThis|global|window)\[\s{0,3}[\"']eval",
         "injection", "high", "Dynamic code execution."),
    rule("shell-python", PY, r"\bos\.(?:system|popen)\s{0,5}\((?!\s{0,5}[\"'][^\"'\n]{0,200}[\"']\s{0,5}\))|\bshell\s{0,5}=\s{0,5}True\b",
         "injection", "high", "Shell execution."),
    rule("shell-js", JS, r"(?:child_process[\"']?\)?|\bcp|\bchildProcess)\.exec(?:Sync)?" + S + r"\(|(?<![\w.$])(?<!function )exec(?:Sync)?"
         + S + r"\((?![\"'][^\"'\n]{0,200}[\"']\s{0,5}[,)])", "injection", "high", "Shell execution."),
    rule("shell-php", PHP, r"(?<![\w>:])(?:system|shell_exec|passthru|exec|proc_open|popen|assert)\s{0,5}\(\s{0,5}[^)\n]{0,200}\$",
         "injection", "high", "Shell or code execution with a variable."),
    rule("shell-ruby", (".rb",), r"(?<![\w.])(?:system|exec|%x)\s{0,3}[({ ]\s{0,3}[^\n]{0,120}(?:#\{|params)|`[^`\n]{0,120}#\{",
         "injection", "high", "Shell execution with interpolation."),
    rule("shell-go", (".go",), r"exec\.Command(?:Context)?\([^)\n]{0,80}\"(?:/bin/)?(?:ba)?sh\"\s{0,3},\s{0,3}\"-c\"",
         "injection", "high", "Shell execution."),
    rule("shell-java", (".java", ".kt", ".scala"), r"getRuntime\(\)\s{0,5}\.\s{0,5}exec\s{0,5}\(", "injection", "high",
         "Process execution."),
    rule("shell-dotnet", (".cs",), r"Process\.Start\s{0,5}\([^)\n]{0,120}(?:cmd|powershell|/bin/sh|\+|\$\")", "injection", "high",
         "Process execution."),
    rule("sql-built", ANY, r"(?i)\.(?:execute|executemany|query|raw|queryRawUnsafe|executeQuery)\s{0,5}\(\s{0,10}"
         r"(?:f[\"'][^\n]{0,300}\{|`[^`]{0,500}\$\{|\"[^\"\n]{0,300}\"\s{0,3}(?:\+|%\s|\.format)|'[^'\n]{0,300}'\s{0,3}(?:\+|%\s|\.format))",
         "injection", "high", "SQL or query built from strings."),
    rule("sql-assembled", ANY, r"(?i)\"(?:select [^\"\n]{1,200} from |insert into |update [^\"\n]{1,100} set |delete from )[^\"\n]{0,300}\"\s{0,3}(?:\+|%\s|\.format)"
         r"|'(?:select [^'\n]{1,200} from |insert into |update [^'\n]{1,100} set |delete from )[^'\n]{0,300}'\s{0,3}(?:\+|%\s|\.format)"
         r"|sprintf\s{0,3}\(\s{0,3}\"(?:select|insert|update|delete) [^\"\n]{0,300}%[sv]"
         r"|\bf[\"'](?:select [^\n]{1,200} from |insert into |delete from )[^\n]{0,200}\{",
         "injection", "high", "SQL assembled from strings."),
    rule("shell-wrapper", ANY, r"(?:spawn|spawnSync|execFile|execFileSync|subprocess\.\w+|Popen|ProcessBuilder)\s{0,5}\(\s{0,5}\[?\s{0,3}"
         r"[\"'](?:/bin/|/usr/bin/)?(?:ba|z)?sh[\"']\s{0,3},\s{0,3}\[?\s{0,3}[\"']-c", "injection", "high", "Runs a shell."),
    rule("shell-output", PY, r"\b(?:getoutput|getstatusoutput|create_subprocess_shell)\s{0,5}\((?!\s{0,5}[\"'][^\"'\n]{0,200}[\"']\s{0,5}\))",
         "injection", "high", "Shell execution."),
    rule("variable-include", PHP, r"\b(?:include|require)(?:_once)?[\s(]{1,5}[^;\n]{0,120}\$_(?:GET|POST|REQUEST|COOKIE)", "path-traversal", "critical",
         "Includes a file chosen by input."),
    rule("shell-c", (".c", ".cc", ".cpp", ".m"), r"(?<![\w.>:])(?:system|popen)\s{0,3}\(\s{0,3}(?!\"[^\"\n]{0,200}\"\s{0,3}[,)])[\w*&(\"]",
         "injection", "high", "Shell execution."),
    rule("sql-interpolated", (".cs",), r"(?i)\$@?\"(?:select|insert|update|delete) [^\"\n]{0,300}\{", "injection", "high",
         "SQL assembled from strings."),
    rule("echo-input", PHP, r"\b(?:echo|print)\s{1,5}[^;\n(]{0,100}\$_(?:GET|POST|REQUEST|COOKIE)", "xss", "high",
         "Input is printed without encoding."),
    rule("template-from-input", PY, r"(?:\bTemplate|\.from_string)\s{0,3}\(\s{0,3}" + INPUT, "injection", "high",
         "Template built from input."),
    rule("template-injection", PY, r"render_template_string\s{0,5}\((?![\"'][^\"'\n]{0,200}[\"']\s{0,3}[,)])", "injection", "high",
         "Server-side template built at runtime."),
    rule("unsafe-deserialization", PY, r"\b(?:pickle|cPickle|dill|marshal|jsonpickle)\.(?:loads?|decode)\s{0,5}\(|\byaml\.unsafe_load"
         r"|\byaml\.load\s{0,5}\((?![^)\n]{0,200}SafeLoader)", "deserialization", "high", "Unsafe deserialization."),
    rule("unsafe-deserialization-other", (".php", ".rb", ".java", ".kt", ".cs"),
         r"(?<!\w)unserialize\s{0,5}\(|\bMarshal\.load|new ObjectInputStream|new BinaryFormatter", "deserialization", "high",
         "Unsafe deserialization."),
    rule("tls-disabled", ANY, r"\bverify\s{0,5}=\s{0,5}False\b|rejectUnauthorized[\"']?\s{0,5}:\s{0,5}(?:false|0)\b"
         r"|InsecureSkipVerify\s{0,5}:\s{0,5}true|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]{0,2}\s{0,5}=\s{0,5}[\"']?0"
         r"|CURLOPT_SSL_VERIFYPEER\s{0,5}(?:,|=>)\s{0,5}(?:false|0)", "cryptography", "medium", "TLS verification disabled.", asvs="V12"),
    rule("jwt-unverified", ANY, r"verify_signature[\"']?\s{0,5}:\s{0,5}False|algorithms?[\"']?\s{0,3}[:=]\s{0,3}\[?\s{0,3}[\"']none[\"']",
         "authentication", "high", "Token signature is not verified.", asvs="V9"),
    rule("weak-password-hash", ANY, r"(?i)\b(?:md5|sha1)(?:\.new)?\s{0,3}\([^)\n]{0,80}passw", "cryptography", "medium",
         "Fast hash used for a password."),
    rule("weak-random", JS, r"(?i)(?:token|secret|session|nonce|otp|password)\w{0,20}\s{0,3}[:=][^;\n]{0,60}Math\.random", "cryptography",
         "medium", "Predictable randomness for a security value."),
    rule("raw-html", JS, r"\.(?:innerHTML|outerHTML)\s{0,5}\+?=(?!=)(?!\s{0,5}[\"'][^\"'\n]{0,200}[\"']\s{0,5}(?:;|$))"
         r"|insertAdjacentHTML\s{0,5}\(|dangerouslySetInnerHTML|document\.write\s{0,5}\(|\bv-html\s{0,3}=", "xss", "medium", "Raw HTML sink."),
    rule("ssrf", ANY, r"(?:requests\.(?:get|post|put|request)|urlopen|\bfetch|axios(?:\.(?:get|post))?|http\.get)\s{0,5}\(\s{0,5}" + INPUT,
         "ssrf", "high", "Request destination comes from input."),
    rule("path-from-input", ANY, r"(?:sendFile|send_file|readFile(?:Sync)?|createReadStream|\bopen)\s{0,5}\([^)\n]{0,80}" + INPUT,
         "path-traversal", "high", "File path comes from input."),
    rule("open-redirect", ANY, r"\bredirect\s{0,5}\(\s{0,5}" + INPUT, "other", "medium", "Redirect destination comes from input.",
         asvs="V1"),
    rule("debug-enabled", PY, r"\.run\([^)\n]{0,200}debug\s{0,3}=\s{0,3}True|^DEBUG\s{0,3}=\s{0,3}True", "configuration", "medium",
         "Debug mode enabled."),
    rule("decode-and-run", ANY, r"(?:\beval|\bexec|new\s{1,3}Function)\s{0,5}\([^\n]{0,120}(?:base64|atob\s{0,3}\(|b64decode|fromCharCode|fromhex|unhexlify|gzinflate)"
         r"|base64 +(?:-d|--decode|-D)[^\n]{0,40}\| *(?:ba|z)?sh\b", "malicious-code", "critical", "Decodes hidden content and runs it."),
    rule("reverse-shell", ANY, r"/dev/tcp/[^\s]{1,80}|\bnc(?:at)? +-[a-z]{0,4}e +/bin/|socket\.socket[^\n]{0,200}dup2", "malicious-code",
         "critical", "Reverse shell pattern."),
    rule("download-and-run", ANY, r"\b(?:curl|wget)\b[^\n|]{0,300}\| *(?:sudo +)?(?:ba|z)?sh\b", "malicious-code", "high",
         "Downloads and runs code."),
    rule("environment-dump", ANY, r"JSON\.stringify\(\s{0,3}process\.env\s{0,3}\)|json\.dumps\(\s{0,3}(?:dict\()?os\.environ\s{0,3}\)"
         r"|\b(?:env|printenv) *\| *(?:curl|nc|base64)\b", "malicious-code", "high", "Serialises the whole environment, secrets included."),
    rule("credential-access", ANY, r"(?:\.ssh|\.aws|\.gnupg)[\"']?\s{0,3}[/\\,)]\s{0,3}[\"']?(?:id_rsa|id_ed25519|credentials|secring)"
         r"|Library/Keychains|security +find-generic-password|Login Data[\"']|\.config/gh/hosts\.yml", "malicious-code", "critical",
         "Reads the user's credentials."),
)
_BY_KIND = {}


def check(file):
    if file.kind in DOCS:
        return []
    if file.kind not in _BY_KIND:
        _BY_KIND[file.kind] = [r for r in RULES if r.where is None or file.kind in r.where]
    return match(file, _BY_KIND[file.kind])
