"""Does a program need an AI model when it runs? Read its code and say why.

`Reader.follow` starts at the command of a job, reads the script and the local
files that it loads, and collects signs. A sign has a strength:

- `calls`: the code loads a model SDK, posts to a model API path or starts an
  agent. The job needs a model when it runs.
- `mentions`: a provider's host or key name is in the code and nothing shows a
  call. It can be a list of names, so it is not proof.

Nothing here runs a program, and no line of code leaves this module: a sign is
a name, a file and a line number. "No sign" means that this reader found
nothing in the files it could read. `unread` says which part it could not read.

The sensor runs as root and any user can write these files. So each pattern
below is bounded: a hostile file must not cost more time than its size.
"""
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .agentunits import COMMANDS, SHORT_COMMANDS, _read, _tokens

MAX_FILES = 40
MAX_FILE_BYTES = 1024 * 1024
MAX_DEPTH = 4
MAX_SIGNS = 12

# Module or package name -> route. "any": the name does not say which provider.
_PY_SDK = {
    "anthropic": "anthropic", "claude_agent_sdk": "anthropic", "openai": "openai", "agents": "",
    "google.genai": "google", "google.generativeai": "google", "mistralai": "mistral", "groq": "groq",
    "cohere": "cohere", "together": "together", "ollama": "local", "llama_cpp": "local", "vllm": "local",
    "litellm": "any", "langchain": "any", "langgraph": "any", "langchain_openai": "openai",
    "langchain_anthropic": "anthropic", "langchain_ollama": "local", "llama_index": "any", "crewai": "any",
    "autogen": "any", "pydantic_ai": "any", "smolagents": "any", "dspy": "any", "instructor": "any",
    "transformers": "local", "sentence_transformers": "local", "faster_whisper": "local",
}
_JS_SDK = {
    "openai": "openai", "@anthropic-ai/sdk": "anthropic", "@anthropic-ai/claude-agent-sdk": "anthropic",
    "@anthropic-ai/claude-code": "anthropic", "@google/genai": "google", "@google/generative-ai": "google",
    "@openai/agents": "openai", "@openai/codex-sdk": "openai", "ollama": "local", "ai": "any",
    "langchain": "any", "@langchain/core": "any", "@langchain/openai": "openai",
    "@langchain/anthropic": "anthropic", "@openrouter/ai-sdk-provider": "openrouter",
}
_HOSTS = {
    "api.anthropic.com": "anthropic", "api.openai.com": "openai", "chatgpt.com/backend-api": "openai",
    "openai.azure.com": "azure", "bedrock-runtime": "aws", "generativelanguage.googleapis.com": "google",
    "aiplatform.googleapis.com": "google", "openrouter.ai": "openrouter", "api.groq.com": "groq",
    "api.mistral.ai": "mistral", "api.cohere.": "cohere", "api.together.xyz": "together",
    "api.x.ai": "xai", "api.deepseek.com": "deepseek", "api.perplexity.ai": "perplexity",
    "api.fireworks.ai": "fireworks", "api-inference.huggingface.co": "huggingface",
    "router.huggingface.co": "huggingface", "gateway.ai.cloudflare.com": "gateway",
}
_KEYS = {
    "ANTHROPIC_API_KEY": "anthropic", "ANTHROPIC_AUTH_TOKEN": "anthropic", "CLAUDE_CODE_OAUTH_TOKEN": "anthropic",
    "ANTHROPIC_BASE_URL": "any", "OPENAI_API_KEY": "openai", "OPENAI_BASE_URL": "any", "GEMINI_API_KEY": "google",
    "OPENROUTER_API_KEY": "openrouter", "GROQ_API_KEY": "groq", "MISTRAL_API_KEY": "mistral",
    "OLLAMA_HOST": "local",
}
SERVERS = {
    "ollama": "Ollama", "llama-server": "llama.cpp", "llama-swap": "llama-swap", "vllm": "vLLM",
    "lms": "LM Studio", "koboldcpp": "KoboldCpp", "tabbyapi": "TabbyAPI", "local-ai": "LocalAI",
    "litellm": "LiteLLM",
}

_PY_IMPORT = re.compile(r"^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]{0,2000}\)|[^\n]+)|import[ \t]+([^\n]+))", re.M)
_JS_IMPORT = re.compile(r"""(?:\bfrom\s{0,20}|\brequire\(\s{0,20}|\bimport\s{0,20}\(?\s{0,20})["']([^"'\n]{1,200})["']""")
_API = re.compile(r"/v1/(?:chat/completions|completions|messages|responses|embeddings)\b")
_OLLAMA_API = re.compile(r"/api/(?:generate|chat|embed|embeddings)\b")
_ALL = "|".join(sorted(map(re.escape, COMMANDS), key=len, reverse=True))
_SHELL_AGENT = re.compile(rf"(?:^|[|;&(`]|\$\(|\b(?:exec|sudo|nohup|timeout\s+\S+|then|do|env(?:[ \t]+\w+=\S+)*))[ \t]*"
                          rf"(?:[\w./~${{}}-]*/)?({_ALL})(?=\s|$)", re.M)
_QUOTED_AGENT = re.compile(rf"""[\[(,]\s*["'](?:[\w./~-]*/)?({_ALL})["']\s*,\s*["'\w*\[]""")
# A path that ends in a short agent name, such as "/usr/local/bin/pi". A folder
# with that name ("/home/pi") is not one, so the path must hold a bin folder.
_SHORT_PATH = re.compile(rf"""["'][^"'\n]*(?:/bin|/shims)/({"|".join(SHORT_COMMANDS)})["']""")
_SHORT_WHICH = re.compile(rf"""which\(\s*["']({"|".join(SHORT_COMMANDS)})["']""")
# Programs that hand the work to code that a shell script only names.
_RUNNER = re.compile(r"(?:^|[|;&(]|\$\()[ \t]*((?:exec[ \t]+|sudo[ \t]+|nohup[ \t]+|env[ \t]+)*(?:\w+=\S*[ \t]+)*"
                     r"(?:[\w./~${}-]*/)?(python[\d.]*|uvicorn|gunicorn|uv|poetry|pipx|uvx|node|npx|npm|pnpm|yarn|bun|deno|"
                     r"docker|podman|ssh|ruby|perl|php|java)[ \t]+[^\n|;&]*)", re.M)
_ELSEWHERE = {"docker": "runs in a container", "podman": "runs in a container", "ssh": "runs on another machine"}
_CD = re.compile(r"^[ \t]*(?:cd|pushd)[ \t]+([^\s;&|]+)", re.M)
_LOCAL_RUN = re.compile(r"(?:^|[|;&(]|\$\()[ \t]*(ollama[ \t]+run|llama-cli|llm\s+-m)\b", re.M)
_OPEN_PERMISSIONS = re.compile(
    r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--allow-all-tools|"
    r"--permission-mode[= \"',]+bypassPermissions|permission_mode\s*=\s*[\"']bypassPermissions|"
    r"--yolo\b|danger-full-access")
_SCRIPT = re.compile(r"(?<![\w./~${}%-])[\w./~${}%-]{1,300}\.(?:sh|bash|py|mjs|cjs|js|ts|rb|pl)\b")
_OWN = os.path.dirname(os.path.realpath(__file__)) + "/"
_SCRIPT_SUFFIXES = (".sh", ".bash", ".py", ".mjs", ".cjs", ".js", ".ts", ".rb", ".pl")
_DOC = re.compile(r'^[ \t]*[rRuU]?("""|\'\'\')(?:.|\n)*?\1', re.M)
_SH_LINE = re.compile(r"^[ \t]*(?:exec[ \t]+)?([\w./~${}-]+)", re.M)


@dataclass
class Signs:
    found: list = field(default_factory=list)  # {"sign","name","route","file","line"}
    files: list = field(default_factory=list)  # every file that was read, the entry first
    unread: list = field(default_factory=list)  # {"file","why"}
    open_permissions: bool = False
    capped: bool = False
    hashes: list = field(default_factory=list)  # one for each file in `files`

    def add(self, sign: str, name: str, route: str, file: str, line: int) -> None:
        if all((s["sign"], s["name"]) != (sign, name) for s in self.found) and len(self.found) < MAX_SIGNS:
            self.found.append({"sign": sign, "name": name, "route": route, "file": file[:256], "line": line})

    @property
    def use(self) -> str:
        kinds = {s["sign"] for s in self.found}
        for sign, use in (("agent", "agent"), ("calls", "calls"), ("serves", "serves"), ("mentions", "mentions")):
            if sign in kinds:
                return use
        return "unknown" if self.unread or self.capped or not self.files else "none"

    @property
    def routes(self) -> list[str]:
        strong = [s for s in self.found if s["sign"] != "mentions"] or self.found
        named = {s["route"] for s in strong if s["route"]} | {s["route"] for s in self.found if s["route"]}
        return sorted(named - {"any"}) or sorted(named)


def _language(path: Path, text: str) -> str:
    suffix = path.suffix.lower()
    first = text.split("\n", 1)[0] if text.startswith("#!") else ""
    if suffix == ".py" or "python" in first:
        return "python"
    if suffix in (".js", ".mjs", ".cjs", ".ts") or "node" in first or "deno" in first or "bun" in first:
        return "js"
    if suffix in (".sh", ".bash", "") or "sh" in first:
        return "shell"
    return "other"


def _blank(match: re.Match) -> str:
    return "\n" * match.group(0).count("\n")


def _without_blocks(text: str) -> str:
    out, at = [], 0
    while (start := text.find("/*", at)) >= 0 and (end := text.find("*/", start + 2)) >= 0:
        out += [text[at:start], "\n" * text.count("\n", start, end)]
        at = end + 2
    return "".join((*out, text[at:]))


def _joined(code: str) -> str:
    """Shell lines that end in a backslash, joined. The line count stays."""
    out: list[str] = []
    held: list[str] = []
    for line in code.split("\n"):
        if line.endswith("\\"):
            held.append(line[:-1])
            continue
        out.append(" ".join((*held, line)))
        out.extend([""] * len(held))
        held = []
    return "\n".join((*out, " ".join(held))) if held else "\n".join(out)


def _code(text: str, language: str) -> str:
    """The text without comments, with the same line numbers."""
    if language == "python":
        text = _DOC.sub(_blank, text)
    if language == "js":
        return re.sub(r"^[ \t]*//[^\n]*", "", _without_blocks(text), flags=re.M)
    return re.sub(r"^[ \t]*#[^\n]*", "", text, flags=re.M)


class Reader:
    def __init__(self, home: Path | None, cwd: Path | None, root: Path = Path("/"), follow_files: bool = True):
        self.home, self.root = home, root
        self.cwd = cwd or home or Path("/")
        self.out = Signs()
        self._seen: set[str] = set()
        # False reads only the text of commands and config, never a file on disk.
        self.follow_files = follow_files

    # ---- paths

    def _path(self, word: str, base: Path) -> Path | None:
        home = str(self.home or "/root")
        for name in ("%h", "${HOME}", "$HOME"):
            word = word.replace(name, home)
        if word.startswith("~/"):
            word = home + word[1:]
        if "$" in word or "%" in word or not word:
            return None
        path = Path(word) if word.startswith("/") else base / word
        try:
            return path if path.is_file() else None
        except (OSError, ValueError):
            return None

    def _folder(self, word: str, base: Path) -> Path | None:
        home = str(self.home or "/root")
        word = word.strip("\"'").replace("${HOME}", home).replace("$HOME", home)
        folder = base / (home + word[1:] if word.startswith("~") else word)
        try:
            return folder if "$" not in word and folder.is_dir() else None
        except (OSError, ValueError):
            return None

    def _program(self, name: str) -> Path | None:
        if "/" in name:
            return self._path(name, self.cwd)
        folders = [self.home / ".local/bin", self.home / "bin"] if self.home else []
        for folder in (*folders, self.root / "usr/local/bin"):
            if (found := self._path(name, folder)):
                return found
        return None

    @staticmethod
    def _photophore(path: Path) -> bool:
        try:  # only root can put a file there, so a job cannot hide behind the name
            return path.parent.name.startswith("photophore_") and str(path).startswith("/opt/") and \
                path.stat().st_uid == 0 and path.parent.stat().st_uid == 0
        except OSError:
            return False

    # ---- the command of a job

    def follow(self, command: str, where: str, line: int = 0) -> Signs:
        """Signs of one command line and of the files it starts."""
        self._command(_tokens(command), where, line, 0)
        return self.out

    def _command(self, tokens: list[str], where: str, line: int, depth: int) -> None:
        if not tokens:
            return
        joined = " ".join(tokens)
        self._open(joined)
        head = next((t for t in tokens if os.path.basename(t) != "env" and not t.startswith("-") and "=" not in t), "")
        name = os.path.basename(head)
        if name in SHORT_COMMANDS:
            self.out.add("agent", SHORT_COMMANDS[name], "", where, line)
            return
        if name in SERVERS:
            local = name != "litellm"
            sign = "calls" if name == "ollama" and "run" in tokens[1:3] else "serves"
            self.out.add(sign, SERVERS[name], "local" if local else "any", where, line)
            return
        for i, token in enumerate(tokens):
            base = os.path.basename(token)
            if base in COMMANDS:
                self.out.add("agent", COMMANDS[base], "", where, line)
                return
            if " " in token or ";" in token:  # the text of sh -c
                self._shell(token, where, self.cwd, depth, line)
            elif token == "-m" and i + 1 < len(tokens):  # noqa: S105
                self._module(tokens[i + 1], self.cwd, depth, where)
            elif re.fullmatch(r"[\w.]+:\w+", token):  # uvicorn app.main:app
                self._module(token.split(":")[0], self.cwd, depth, where)
        if not self.follow_files:
            return
        known = False
        for i, token in enumerate(tokens[:12]):
            if token.startswith("-") or " " in token:
                continue
            path = self._program(token) if i == 0 or "/" in token else self._path(token, self.cwd)
            if path is not None and (i == 0 or path.suffix in _SCRIPT_SUFFIXES or os.access(path, os.X_OK)):
                known = self._file(path, depth) or known
            elif path is None and token.endswith(_SCRIPT_SUFFIXES):
                self.out.unread.append({"file": token[:256], "why": "file not found"})
        if not known and not (self.out.files or self.out.found or self.out.unread):
            self.out.unread.append({"file": head[:256], "why": "compiled program"})

    def _module(self, name: str, base: Path, depth: int, where: str) -> None:
        stem = base / name.replace(".", "/")
        if name in _PY_SDK or name.split(".")[0] in ("vllm", "llama_cpp"):
            self.out.add("serves", name, "local", where, 0)
        if not self.follow_files:
            return
        for path in (stem.with_name(stem.name + ".py"), stem / "__main__.py", stem / "__init__.py"):
            if path.is_file():
                self._file(path, depth)

    # ---- files

    def _file(self, path: Path, depth: int) -> bool:
        if not self.follow_files:
            return False
        real = os.path.realpath(path)
        if real in self._seen:
            return True
        if depth > MAX_DEPTH or len(self.out.files) >= MAX_FILES:
            self.out.capped = True
            return False
        self._seen.add(real)
        if real.startswith(_OWN) or self._photophore(Path(real)):
            return True  # a sensor's own list of agents is not a use of one
        raw = _read(Path(real), MAX_FILE_BYTES, self.home)
        if raw is None or b"\0" in raw[:4096]:
            # A system program is not a script of the job: python3, flock, ssh.
            if not real.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/bin/")):
                self.out.unread.append({"file": str(path)[:256],
                                        "why": "compiled program" if raw else "not readable or too large"})
            return False
        text = raw.decode("utf-8", "replace")
        language = _language(Path(real), text)
        if real.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/")):
            return False  # a packaged script, such as a wrapper
        self.out.files.append(str(path))
        self.out.hashes.append(hashlib.sha256(raw).hexdigest())
        code = _code(text, language)
        self._text(code, str(path))
        here = Path(real).parent
        if language == "python":
            self._python(code, str(path), here, depth)
        elif language == "js":
            self._js(code, str(path), here, depth)
        elif language == "shell":
            self._shell(code, str(path), here, depth, 1)
        return True

    def _line(self, text: str, at: int) -> int:
        return text.count("\n", 0, at) + 1

    def _open(self, text: str) -> None:
        self.out.open_permissions |= bool(_OPEN_PERMISSIONS.search(text))

    def _text(self, code: str, file: str) -> None:
        """Signs that look the same in each language."""
        self._open(code)
        if m := _SHORT_PATH.search(code) or _SHORT_WHICH.search(code):
            self.out.add("agent", SHORT_COMMANDS[m.group(1)], "", file, self._line(code, m.start()))
        if m := _API.search(code):
            self.out.add("calls", "model API path", "any", file, self._line(code, m.start()))
        if (m := _OLLAMA_API.search(code)) and ("11434" in code or "ollama" in code.lower()):
            self.out.add("calls", "Ollama API path", "local", file, self._line(code, m.start()))
        for table in (_HOSTS, _KEYS):
            for name, route in table.items():
                if (at := code.find(name)) >= 0:
                    self.out.add("mentions", name.rstrip("."), route, file, self._line(code, at))

    def _python(self, code: str, file: str, here: Path, depth: int) -> None:
        for m in _QUOTED_AGENT.finditer(code):
            self.out.add("agent", COMMANDS[m.group(1)], "", file, self._line(code, m.start()))
        for m in _PY_IMPORT.finditer(code):
            line = self._line(code, m.start())
            if m.group(3):
                pairs = [(part.split(" as ")[0].strip(), ()) for part in m.group(3).split("#")[0].split(",")]
            else:
                names = re.sub(r"#[^\n]*", "", m.group(2)).strip("() \n")
                pairs = [(m.group(1), tuple(n.split(" as ")[0].strip() for n in names.split(",")))]
            for module, names in pairs:
                if self._sdk(module, names, file, line):
                    continue
                dots = len(module) - len(module.lstrip("."))
                bases = [here] if not dots else [here.joinpath(*[".."] * (dots - 1))]
                if not dots and self.cwd != here and self.cwd != self.home:
                    bases.append(self.cwd)
                stem = module.lstrip(".").replace(".", "/")
                for base in bases:
                    targets = [base / stem] + [base / stem / n for n in names if n.isidentifier()]
                    for target in targets:
                        for path in (Path(f"{target}.py"), target / "__init__.py"):
                            if path.is_file():
                                self._file(path, depth + 1)

    def _sdk(self, module: str, names, file: str, line: int) -> bool:
        for name in (module, *(f"{module}.{n}" for n in names), module.split(".")[0]):
            if name in _PY_SDK and _PY_SDK[name]:
                self.out.add("calls", name, _PY_SDK[name], file, line)
                return True
        return False

    def _js(self, code: str, file: str, here: Path, depth: int) -> None:
        for m in _QUOTED_AGENT.finditer(code):
            self.out.add("agent", COMMANDS[m.group(1)], "", file, self._line(code, m.start()))
        for m in _JS_IMPORT.finditer(code):
            name = m.group(1)
            if name in _JS_SDK or name.startswith("@ai-sdk/"):
                self.out.add("calls", name, _JS_SDK.get(name, "any"), file, self._line(code, m.start()))
            elif name.startswith("."):
                for suffix in ("", ".js", ".mjs", ".ts", "/index.js", "/index.ts"):
                    path = Path(os.path.normpath(here / (name + suffix)))
                    if path.is_file():
                        self._file(path, depth + 1)
                        break

    def _runner(self, words: str, name: str, folders: list[Path], file: str, line: int, depth: int) -> None:
        """A program that runs other code. Follow it, or say that it was not followed."""
        tokens = _tokens(words)
        at = next((i for i, t in enumerate(tokens) if os.path.basename(t) == name), 0)
        rest = tokens[at + 1:]
        if not rest or all(t.startswith("-") for t in rest) or "-c" in rest or rest[0] in ("-", "<<"):
            return  # a version check, or code in the script itself, which `_text` reads
        if name in _ELSEWHERE:
            if self.follow_files and (name == "ssh" or rest[0] in ("run", "exec", "compose", "start")):
                self.out.unread.append({"file": file[:256], "why": f"line {line} {_ELSEWHERE[name]}"})
            return
        before = len(self._seen), len(self.out.found)
        for folder in folders:
            for i, token in enumerate(rest):
                if token == "-m" and i + 1 < len(rest):  # noqa: S105
                    self._module(rest[i + 1], folder, depth + 1, file)
                elif re.fullmatch(r"[\w.]+:\w+", token):
                    self._module(token.split(":")[0], folder, depth + 1, file)
                elif self.follow_files and token.endswith(_SCRIPT_SUFFIXES) and (path := self._path(token, folder)):
                    if os.path.realpath(path) in self._seen:
                        return
                    self._file(path, depth + 1)
        if self.follow_files and before == (len(self._seen), len(self.out.found)):
            self.out.unread.append({"file": file[:256], "why": f"line {line} starts {name}; its code was not found"})

    def _shell(self, code: str, file: str, here: Path, depth: int, first: int) -> None:
        code = _joined(code)
        folders = list(dict.fromkeys(
            [d for m in _CD.finditer(code) if (d := self._folder(m.group(1), here))] + [here, self.cwd]))
        for m in _PY_IMPORT.finditer(code):  # Python inside a heredoc
            for part in (m.group(1) or m.group(3) or "").split(","):
                self._sdk(part.split(" as ")[0].strip(), (), file, first + code.count("\n", 0, m.start()))
        for m in _RUNNER.finditer(code):
            self._runner(m.group(1), m.group(2), folders, file, first + code.count("\n", 0, m.start(1)), depth)
        for m in _SHELL_AGENT.finditer(code):
            self.out.add("agent", COMMANDS[m.group(1)], "", file, first + code.count("\n", 0, m.start(1)))
        if m := _LOCAL_RUN.search(code):
            self.out.add("calls", m.group(1).split()[0], "local", file, first + code.count("\n", 0, m.start(1)))
        if not self.follow_files:
            return
        for m in _SCRIPT.finditer(code):
            path = next((p for f in folders if (p := self._path(m.group(0), f))), None)
            if path is not None:
                self._file(path, depth + 1)
        for m in _SH_LINE.finditer(code):
            word = m.group(1)
            if "/" not in word and not _SCRIPT.fullmatch(word) and (path := self._program(word)):
                self._file(path, depth + 1)
