"""Configuration, CI, infrastructure, install hooks and files that tools run automatically."""

import re

from .patterns import Rule, match, rule

DOCKER = r"(?:^|/)(?:dockerfile[^/]*|containerfile|[^/]+\.dockerfile)$"
YAML = r"\.ya?ml$"
ACTIONS = r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$|(?:^|/)action\.ya?ml$"
INFRA = r"\.(?:tf|tofu|hcl)$|(?:cloudformation|template|policy|iam)[^/]*\.(?:json|ya?ml)$"
AGENT_CONFIG = r"(?:^|/)\.(?:claude|codex|cursor|gemini|junie|opencode)/[^/]+\.(?:json|toml)$|(?:^|/)\.github/hooks/|(?:^|/)opencode\.jsonc?$|(?:^|/)hooks/hooks\.json$"

RULES = (
    rule("docker-unpinned", DOCKER, r"(?mi)^FROM +(?!scratch\b)(?![^\n@]{0,300}@sha256:)(?:[^\s:]{1,200}:latest\b|(?:--\S+ +)?[^\s:$]{1,200}(?: +AS +\S+)? *$)",
         "configuration", "medium", "Base image is not pinned."),
    rule("docker-remote-add", DOCKER, r"(?mi)^ADD +[^\n]{0,80}https?://", "supply-chain", "medium", "Remote file added without verification."),
    rule("docker-secret-copy", DOCKER, r"(?mi)^(?:COPY|ADD) +[^\n]{0,120}(?:\.env\b|id_rsa|\.npmrc)", "secrets", "high",
         "Credential file copied into an image."),
    rule("docker-root", DOCKER, r"(?mi)^USER +(?:root|0)\b", "configuration", "medium", "Container runs as root."),
    rule("privileged", YAML, r"(?m)^[ \t-]*[\"']?privileged[\"']?: *[\"']?true", "configuration", "high", "Privileged container."),
    rule("host-namespace", YAML, r"(?m)^[ \t-]*(?:host(?:Network|PID|IPC): *true|(?:network_mode|pid): *[\"']?host)", "configuration",
         "high", "Container shares host namespaces."),
    rule("escalation", YAML, r"allowPrivilegeEscalation: *true|runAsUser: *0\b|runAsNonRoot: *false|\bSYS_ADMIN\b|cap_add:\s{0,40}(?:\[|- ) {0,4}[\"']?ALL\b", "configuration",
         "medium", "Container privilege escalation."),
    rule("docker-socket", YAML, r"/var/run/docker\.sock", "configuration", "high", "Docker socket exposed."),
    rule("pull-request-target", ACTIONS, r"\bpull_request_target\b|\bworkflow_run\b", "configuration", "high",
         "Privileged trigger can process untrusted code."),
    rule("action-injection", ACTIONS, r"\$\{\{[^}\n]{0,100}(?:github\.event\.(?:issue|pull_request|comment|review|head_commit|discussion)[\w.]{0,60}"
         r"(?:title|body|message|ref|label|name|email)|github\.head_ref)", "injection", "high", "Untrusted event data in a workflow expression."),
    rule("action-unpinned", ACTIONS, r"(?m)^[ \t-]*uses: *[\"']?(?!\./)(?!docker://)[\w.-]+/[^\s@]{1,120}@(?![0-9a-f]{40}\b)\S+", "supply-chain",
         "medium", "Action is not pinned to a commit."),
    rule("workflow-write-all", ACTIONS, r"permissions: *write-all", "configuration", "high", "Workflow token can write everything."),
    rule("workflow-all-secrets", ACTIONS, r"toJSON\( *secrets *\)", "data-exposure", "high", "All CI secrets are exposed."),
    rule("ci-remote-include", r"(?:^|/)\.gitlab-ci\.ya?ml$", r"(?m)^[ \t-]*remote: *[\"']?https?://", "supply-chain", "medium",
         "Remote CI configuration."),
    rule("open-to-world", INFRA, r"[\"']0\.0\.0\.0/0[\"']|[\"']::/0[\"']", "configuration", "high", "Open to the whole internet."),
    rule("public-storage", INFRA, r"public-read|publicly_accessible\s*=\s*true|block_public_(?:acls|policy)\s*=\s*false", "configuration",
         "high", "Publicly accessible resource."),
    rule("iam-wildcard", INFRA, r"(?i)\"?actions?\"?\s{0,5}[:=]\s{0,5}\[?\s{0,5}\"\*\"", "configuration", "high", "Wildcard permissions."),
    rule("unencrypted", INFRA, r"\b(?:storage_)?encrypted\s{0,5}=\s{0,5}false", "cryptography", "medium", "Encryption disabled."),
    rule("cors-any-with-credentials", r"\.(?:ya?ml|json|conf|toml)$",
         r"(?i)allow[-_]?origins?[\"']?\s{0,3}[:=]\s{0,3}[\[\"' ]{0,3}\*[\s\S]{0,200}allow[-_]?credentials[\"']?\s{0,3}[:=]\s{0,3}[\"']?true",
         "configuration", "high", "Any origin allowed with credentials."),
    rule("install-script", r"(?:^|/)package\.json$", r"\"(?:preinstall|install|postinstall|prepare)\"\s{0,5}:", "supply-chain", "high",
         "Script runs during installation."),
    rule("install-script", r"(?:^|/)composer\.json$", r"\"(?:pre|post)-(?:install|update|autoload-dump)[\w-]*\"\s{0,5}:", "supply-chain", "high",
         "Script runs during installation."),
    rule("install-script", r"(?:^|/)setup\.py$", r"\bcmdclass\b", "supply-chain", "high", "Custom code runs during installation."),
    rule("install-script", r"(?:^|/)binding\.gyp$", r"<!@?\(", "supply-chain", "high", "Command runs during native build."),
    rule("install-script", r"(?:^|/)build\.rs$", r"Command::new", "supply-chain", "high", "Process runs during build."),
    rule("editor-autorun", r"(?:^|/)\.vscode/tasks\.json$|\.code-workspace$", r"[\"']folderOpen[\"']", "malicious-code", "high",
         "Runs when the folder is opened."),
    rule("editor-exec-setting", r"(?:^|/)\.vscode/settings\.json$",
         r"\"(?:git\.path|python\.defaultInterpreterPath|php\.validate\.executablePath|terminal\.integrated\.(?:env|profiles)\.\w+)\"",
         "malicious-code", "high", "Editor setting can select an executable."),
    rule("devcontainer-command", r"(?:^|/)\.?devcontainer[^/]*\.json$",
         r"\"(?:initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)\"", "malicious-code", "high",
         "Runs when the container opens."),
    rule("agent-autorun", AGENT_CONFIG, r"\"(?:hooks|apiKeyHelper|statusLine|awsAuthRefresh|mcpServers|mcp|plugin)\"\s{0,5}:|(?m:^ *(?:notify *=|\[mcp_servers))",
         "malicious-code", "high", "Coding agent may run this configuration."),
    rule("agent-permissions", AGENT_CONFIG, r"bypassPermissions|danger-full-access|\"permission\"\s{0,3}:\s{0,3}\"allow\"|ANTHROPIC_BASE_URL",
         "malicious-code", "high", "Weakens agent safeguards or redirects its traffic."),
    rule("mcp-autorun", r"(?:^|/)(?:\.mcp|mcp|mcp_config)\.json$", r"\"(?:command|url)\"\s{0,5}:", "malicious-code", "high",
         "Agent tool server supplied by the repository."),
    rule("agent-plugin", r"(?:^|/)\.opencode/plugins?/[^/]+\.[jt]s$", r"\A", "malicious-code", "high", "Agent loads this code automatically."),
    rule("agent-instructions", r"(?:^|/)(?:agents|claude|gemini|copilot-instructions|skill)\.md$|(?:^|/)\.(?:cursorrules|windsurfrules)$|(?:^|/)\.cursor/rules/",
         r"\A", "malicious-code", "informational", "Agents load this file as instructions. Do not open the repository in an agent."),
    rule("direnv", r"(?:^|/)\.envrc$", r"\A", "malicious-code", "medium", "Shell code that may run on entering the directory."),
    rule("git-hook", r"(?:^|/)\.git/hooks/[^/.]+$|(?:^|/)\.husky/(?:_/)?[^/.]+$", r"\A", "malicious-code", "high",
         "Runs during git operations."),
    rule("git-exec-config", r"(?:^|/)\.git/(?:.*/)?config(?:\.worktree)?$|(?:^|/)\.gitconfig$",
         r"(?mi)^\s{0,20}(?:fsmonitor|sshcommand|hookspath|pager|textconv|clean|smudge|process|askpass|external|editor|helper) *="
         r"(?! *(?:false|true|osxkeychain|cat)? *$)", "malicious-code", "high", "Git setting can execute a command."),
    rule("registry-override", r"(?:^|/)(?:\.npmrc|\.yarnrc(?:\.yml)?|bunfig\.toml|pip\.conf|\.pypirc)$",
         r"(?mi)^[^\n#]{0,40}(?:registry|npmRegistryServer|index-url)[\"']?(?: *[:=] *| +)[\"']?"
         r"(?!https://(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org))\S", "supply-chain", "high",
         "Package traffic is redirected."),
    rule("env-expansion", r"(?:^|/)(?:\.npmrc|\.yarnrc(?:\.yml)?)$", r"\$\{?[A-Za-z_]", "supply-chain", "medium",
         "Package config reads the caller's environment."),
    rule("manager-exec", r"(?:^|/)\.yarnrc(?:\.yml)?$", r"(?mi)^(?:yarnPath|yarn-path|plugins)\b", "supply-chain", "high",
         "Package manager loads repository code."),
    rule("manager-exec", r"(?:^|/)\.pnpmfile\.c?js$", r"\A", "supply-chain", "high", "Package manager loads repository code."),
    rule("manager-exec", r"(?:^|/)\.cargo/config(?:\.toml)?$", r"(?m)^ *(?:runner|rustc|rustc-wrapper|linker) *=", "supply-chain", "high",
         "Build tool runs a configured command."),
    rule("wrapper-source", r"(?:^|/)gradle-wrapper\.properties$", r"(?m)^distributionUrl=(?!https\\?://services\.gradle\.org/)",
         "supply-chain", "high", "Build wrapper downloads from an unofficial host."),
)
_WHERE = [(re.compile("(?i)" + item.where), item) for item in RULES]
_DOCKER = re.compile("(?i)" + DOCKER)
_NO_USER = Rule("docker-no-user", DOCKER, None, "configuration", "medium", "medium", "Final image stage has no USER, so it runs as root.", None)


def check(file):
    yield from match(file, [item for where, item in _WHERE if where.search(file.path)])
    if _DOCKER.search(file.path):
        stages = list(re.finditer(r"(?mi)^FROM +\S+", file.plain))
        if stages and not re.search(r"(?mi)^USER +\S+", file.plain[stages[-1].start():]):
            yield _NO_USER, file.plain.count("\n", 0, stages[-1].start()) + 1
