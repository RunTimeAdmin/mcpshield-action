#!/usr/bin/env python3
"""
MCPShield config scanner for CI (shift-left).

Statically scans committed MCP config files (claude_desktop_config.json,
mcp.json, cline_mcp_settings.json, ...) and scores each server the same way
MCPShield's dashboard does, so risky servers get caught in a PR before they
ever reach a developer's machine.

Self-contained on purpose: standard library only, no pip install, no API key,
no network. That keeps the GitHub Action zero-friction to adopt.

The scoring here is a faithful port of backend/app/utils/risk_scorer.py and
frontend/lib/riskScorer.ts (same weights, regexes, and factor strings). Only
the config-level sections run — tool-list and CVE/KEV scoring need a live
connection to a running server, which CI doesn't have. Parity with the other
copies is pinned by test-fixtures/risk_scoring_cases.json via --self-test.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Compiled patterns — mirror risk_scorer.py / riskScorer.ts exactly
# ---------------------------------------------------------------------------

_HIGH_RISK_RE = re.compile(
    r"\b(?:execute|shell|bash|cmd|command|run|eval|script|system|process|spawn|fork|terminal)\b",
    re.IGNORECASE,
)
_FILESYSTEM_WRITE_RE = re.compile(
    r"\b(?:write|delete|remove|create|modify|edit|move|rename|copy|mkdir|rmdir|truncate)\b",
    re.IGNORECASE,
)
_NETWORK_RE = re.compile(
    r"\b(?:http|fetch|request|api|curl|socket|connect|download|upload|send|post|get)\b",
    re.IGNORECASE,
)
_SENSITIVE_ENV_RE = re.compile(
    r"(?:password|secret|key|token|credential|auth|api_key|apikey|private|access)",
    re.IGNORECASE,
)

# High-confidence hardcoded-secret patterns, matched against the command string
# so a credential embedded in an MCP config (e.g. an inline DB password) is
# flagged. Only the credential TYPE is surfaced — values are never captured.
_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "GitHub token"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{22,}"), "GitHub token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "Anthropic API key"),
    (re.compile(r"sk-(?!ant-)[A-Za-z0-9]{20,}"), "OpenAI API key"),
    # OpenAI's project, service account and admin keys carry a hyphenated prefix
    # the plain sk- pattern stops at.
    (re.compile(r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), "OpenAI API key"),
    (re.compile(r"sk-or-v1-[A-Za-z0-9]{32,}"), "OpenRouter API key"),
    (re.compile(r"gsk_[A-Za-z0-9]{40,}"), "Groq API key"),
    (re.compile(r"xai-[A-Za-z0-9]{40,}"), "xAI API key"),
    (re.compile(r"phx_[A-Za-z0-9]{30,}"), "PostHog personal API key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "Google API key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (
        re.compile(r"(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|mongodb|rediss?|amqps?|clickhouse|neo4j)(?:\+[a-z0-9]+)?://[^\s:@/]*:(?!(?:\$\{(?:(?:env|input):)?[A-Za-z_][A-Za-z0-9_.-]*\}|\{\{[A-Za-z_.-]*\}\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[A-Za-z_-]*>)@)[^\s@/]+@"),
        "inline database password",
    ),
]


# Credentials a remote MCP server carries in its URL or its request headers. A
# remote (HTTP/SSE) server has no command line, so parse_config_text renders it
# as `<url> --header "Name: value"` and it is scanned like one. A value found
# here is reported as one of these two types.
_URL_SECRET = "secret in server URL"
_HEADER_SECRET = "secret in request header"
# A credential of no known format passed as a named argument (`--api-key VALUE`,
# `--token=VALUE`) or set before the command (`API_KEY=VALUE`, `-e API_KEY=VALUE`).
_ARG_SECRET = "secret in command argument"
# A credential of no known format in the value of an environment variable.
_ENV_SECRET = "secret in environment variable"
_SECRET_LABELS = frozenset(
    [label for _, label in _SECRET_PATTERNS] + [_URL_SECRET, _HEADER_SECRET, _ARG_SECRET, _ENV_SECRET]
)

# A label never holds a bracket, so an unclosed marker fails at the next one and
# a run of them is matched in linear time.
_REDACTED_RE = re.compile(r"\[REDACTED ([^\[\]]+)\]")
_URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>]+", re.IGNORECASE)
_HEADER_ARG_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_-])(?:--header|-H)(?:\s+|=)[\"']?([A-Za-z][A-Za-z0-9_-]*)[ \t]*:[ \t]*"
    r"([^\"'\r\n]*?)(?=[\"'\r\n]|\s-{1,2}[A-Za-z]|$)"
)
_CRED_HEADER_RE = re.compile(r"auth|key|token|secret|cookie|session|passw|credential", re.IGNORECASE)
_CRED_PARAM_RE = re.compile(
    r"(?:key|token|secret|passw(?:or)?d|pwd|auth|sig(?:nature)?|session|credentials?)$",
    re.IGNORECASE,
)
_CRED_PATH_SEGMENTS = frozenset(
    ["k", "key", "keys", "apikey", "api-key", "api_key", "token", "tokens", "secret", "secrets"]
)
# A named argument or an inline assignment, also after `=` or `:` as in
# `--env=API_KEY=...` or `$env:API_KEY=...`. After a space the value never
# starts with a dash, so a flag with no value does not swallow the next flag. A
# value stops before an earlier redaction marker, so the marker stays whole.
_FLAG_ARG_RE = re.compile(
    r"(?:^|[\s\"'])--?([A-Za-z][A-Za-z0-9_-]*)(?:=[\"']?|\s+[\"']?(?!-))((?:(?!\[REDACTED )[^\s\"'])+)"
)
_ASSIGN_ARG_RE = re.compile(r"(?:^|[\s\"'=:])([A-Za-z_][A-Za-z0-9_]*)=[\"']?((?:(?!\[REDACTED )[^\s\"'])+)")
# Names are compared in snake case, so apiKey reads as api_key.
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
# A name ending in one of these always holds a credential: DB_PASSWORD,
# PGPASSWORD, client-secret, DB_PWD, --pass. Not bypass or PWD, the working
# directory.
_SECRET_ARG_NAME_RE = re.compile(r"(?:secret|passw(?:or)?d|passphrase|[-_]pwd|(?:^|[-_])pass)$")
# A name ending in one of these usually does, but can also hold a setting:
# api-key, apikey, OPENAI_API_KEY, githubToken, --auth and --credentials, but
# also --sort-key createdAt. Not max-tokens or oauth.
_KEY_ARG_NAME_RE = re.compile(
    r"(?:token|credentials?|(?:^|[-_]|api|access|secret|private|auth|client|bearer)key|(?:^|[-_])auth)$"
)
# Never a credential: a public key, a hotkey, or a flag that turns one off.
_NOT_CRED_NAME_RE = re.compile(r"(?:pub(?:lic)?|hot)[-_]?key$|^no[-_]")
# A setting such a name can hold: a word, as in created_at or createdAt.
_SETTING_RE = re.compile(r"[a-z]+(?:[_-][a-z]+|[A-Z][a-z]+)*")
# Not a secret: a path or a file name (a key file, not a key), an env reference
# or command substitution, a URL (checked as a URL), or a cloud resource name.
_NOT_ARG_SECRET_RE = re.compile(
    r"[/~.$%\\]|[A-Za-z]:[\\/]|.*://|arn:|id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$"
    r"|.*\.(?:pem|key|crt|cer|der|p12|pfx|jks|json|txt|ya?ml|env|cfg|conf|ini|toml)$",
    re.IGNORECASE,
)
_AUTH_SCHEME_RE = re.compile(r"(?:Bearer|Basic|Token|Bot|ApiKey|Key)\s+", re.IGNORECASE)
_RANDOM_SEGMENT_RE = re.compile(r"[A-Za-z0-9_-]{20,}")
_HEX_SEGMENT_RE = re.compile(r"[0-9A-Fa-f-]{32,}")
# Not a secret: an env or template reference, a placeholder, or an earlier mask.
_PLACEHOLDER_RE = re.compile(
    r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]*\}\}|<[^>]*>|%[A-Za-z_][A-Za-z0-9_]*%"
    r"|\[REDACTED[^\]]*\]?|[xX*.]+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"
)


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.fullmatch(value)) or "your" in value.lower()


def _looks_random(segment: str) -> bool:
    """A path segment that reads as a generated key: long base62 with mixed case
    and digits, or a long hex string or UUID."""
    digits = len(re.findall(r"[0-9]", segment))
    if (
        _RANDOM_SEGMENT_RE.fullmatch(segment)
        and digits
        and re.search(r"[a-z]", segment)
        and re.search(r"[A-Z]", segment)
    ):
        return True
    return bool(_HEX_SEGMENT_RE.fullmatch(segment)) and digits >= 8


def _url_secret_spans(url: str) -> list[tuple[int, int]]:
    """Where in `url` a credential sits: a userinfo password, a key-named query
    value, a path segment after a key-named one, or a segment that reads as a key."""
    spans: list[tuple[int, int]] = []
    scheme_end = url.index("://") + 3
    authority_end = scheme_end + re.match(r"[^/?#]*", url[scheme_end:]).end()
    authority = url[scheme_end:authority_end]
    at = authority.rfind("@")
    if at != -1:
        colon = authority[:at].find(":")
        if colon != -1:
            password = authority[colon + 1:at]
            if password and not _is_placeholder(password):
                spans.append((scheme_end + colon + 1, scheme_end + at))
    path_end = authority_end + re.match(r"[^?#]*", url[authority_end:]).end()
    pos = authority_end
    prev = ""
    for segment in url[authority_end:path_end].split("/"):
        after_key_name = (
            prev.lower() in _CRED_PATH_SEGMENTS
            and len(segment) >= 8
            and re.search(r"[0-9]", segment)
            and not _is_placeholder(segment)
        )
        if segment and (after_key_name or _looks_random(segment)):
            spans.append((pos, pos + len(segment)))
        prev = segment
        pos += len(segment) + 1
    if url[path_end:path_end + 1] == "?":
        query_start = path_end + 1
        query_end = query_start + re.match(r"[^#]*", url[query_start:]).end()
        pos = query_start
        for pair in url[query_start:query_end].split("&"):
            eq = pair.find("=")
            if eq > 0:
                value = pair[eq + 1:]
                if _CRED_PARAM_RE.search(pair[:eq]) and len(value) >= 8 and not _is_placeholder(value):
                    spans.append((pos + eq + 1, pos + len(pair)))
            pos += len(pair) + 1
    return spans


def _is_arg_secret(name: str, value: str) -> bool:
    name = _CAMEL_RE.sub(r"\1_\2", name).lower()
    if _NOT_CRED_NAME_RE.search(name) or len(value) < 8:
        return False
    if _is_placeholder(value) or _NOT_ARG_SECRET_RE.match(value):
        return False
    if _SECRET_ARG_NAME_RE.search(name):
        return True
    return bool(_KEY_ARG_NAME_RE.search(name)) and not _SETTING_RE.fullmatch(value)


def _find_config_secrets(text: str) -> list[tuple[int, int, str]]:
    """(start, end, type) of each credential value in a header argument, a URL or
    a credential-named argument in `text`, in order and never overlapping."""
    found: list[tuple[int, int, str]] = []
    # Which characters a span already covers, so each overlap check reads only
    # the new span and the whole search stays linear.
    covered = bytearray(len(text))

    def add(start: int, end: int, kind: str) -> None:
        if covered.find(1, start, end) == -1:
            covered[start:end] = b"\x01" * (end - start)
            found.append((start, end, kind))

    for m in _HEADER_ARG_RE.finditer(text):
        if not _CRED_HEADER_RE.search(m.group(1)):
            continue
        start, end = m.start(2), m.end(2)
        value = m.group(2)
        if text[end:end + 1] not in ("\"", "'"):
            # The value stops at a whitespace character, not before the run.
            value = value.rstrip()
            end = start + len(value)
        scheme = _AUTH_SCHEME_RE.match(value)
        if scheme:
            start += scheme.end()
            value = value[scheme.end():]
        if len(value) >= 8 and not _is_placeholder(value):
            add(start, end, _HEADER_SECRET)
    for m in _URL_RE.finditer(text):
        for s, e in _url_secret_spans(m.group(0)):
            add(m.start() + s, m.start() + e, _URL_SECRET)
    for pattern in (_FLAG_ARG_RE, _ASSIGN_ARG_RE):
        for m in pattern.finditer(text):
            if _is_arg_secret(m.group(1), m.group(2)):
                add(m.start(2), m.end(2), _ARG_SECRET)
    found.sort()
    return found


def _mask_patterns(text: str) -> str:
    for pattern, label in _SECRET_PATTERNS:
        text = pattern.sub(f"[REDACTED {label}]", text)
    return text


def _detect_secrets(text: str) -> list[str]:
    """Distinct TYPES of hardcoded secrets found in `text` (never the values).
    A `[REDACTED <type>]` marker counts as its type, as in the canonical engine."""
    found: list[str] = []
    for pattern, label in _SECRET_PATTERNS:
        if label not in found and pattern.search(text):
            found.append(label)
    for m in _REDACTED_RE.finditer(text):
        if m.group(1) in _SECRET_LABELS and m.group(1) not in found:
            found.append(m.group(1))
    for _, _, label in _find_config_secrets(_mask_patterns(text)):
        if label not in found:
            found.append(label)
    return found


# The rules below are for env values. A name like JIRA_PROJECT_KEY often holds a
# plain setting there, so a key has to read as one; a password can be plain words.
# Names beyond the argument ones: a personal access token, a recovery phrase.
_ENV_KEY_NAME_RE = re.compile(r"(?:^|[-_])(?:pat|jwt|cookie|pwd|api[-_]?hash|authorization)$")
_PHRASE_NAME_RE = re.compile(r"(?:mnemonic|(?:seed|recovery)[-_]?phrase)$")
# API_KEYS and API_KEY_2 read as API_KEY.
_NAME_TAIL_RE = re.compile(r"(key|token|secret|password)s?(?:_?[0-9]+)?$")
# Public by design: a Supabase anon key, a reCAPTCHA site key.
_PUBLIC_NAME_RE = re.compile(r"(?:^|[-_])(?:anon|publishable|site|pub(?:lic)?|hot)[-_]?(?:key|token)$")
# A sample from a README (sk-ant-..., ghp_xxxx, <password>) or a value that holds
# a reference (${X}).
_SAMPLE_RE = re.compile(
    r"\.\.\.|\u2026|\u2022{3}|\*{3}|x{4}|(?:^|[^a-z0-9])x{3}(?:[^a-z0-9]|$)|example|<[^<>]*>|\$[{(]|\{\{",
    re.IGNORECASE,
)
# The whole value points somewhere else ({env:X}, __X__, vault:path, a SOPS
# value) or is public: a publishable key, a wallet or contract address.
_REFERENCE_RE = re.compile(
    r"[{\[(<@#_]+[$A-Za-z][A-Za-z0-9_ .:/~-]*[}\])>]?[}\])>@#_]$"
    r"|(?:process\.)?env\.[A-Za-z0-9_]+$"
    r"|(?:env|file|vault|keychain|keyring|ssm|secretref)[:/]|projects/[^/]+/secrets/|ENC\["
    r"|pk_(?:test|live)_|pk\.|sb_publishable_|phc_|0x[0-9a-f]{40}$",
    re.IGNORECASE,
)
# Words that stand in for a password.
_SAMPLE_WORD_RE = re.compile(
    r"(?:change|replace|insert|enter|paste|put|see|set|not|no)(?:[-_ ].*|me|it|this|set|needed|required)$"
    r"|(?:placeholder|redacted|undefined|disabled|required|optional|keychain"
    r"|(?:my[-_ ]?|client[-_ ]?|app[-_ ]?|db[-_ ]?)*(?:password|passwd|passphrase|pass|pwd?|secret))(?:[-_ ]?(?:here|pwd?))?$",
    re.IGNORECASE,
)
# An Authorization value, also inside JSON as in Notion's OPENAPI_MCP_HEADERS.
_AUTH_VALUE_RE = re.compile(
    r"(?:^|[\"':=]\s*)(?:Bearer|Basic|Token)(?:\s|%20)+([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE
)
# The password in any URL: smtp://user:password@host.
_URL_PASSWORD_RE = re.compile(r"://[^\s:@/?#]*:([^\s@/?#]+)@")
# A named value inside the value: JSON ("X-API-Key": "..."), a header line, a
# connection string (;AccountKey=...) or a query (&password=...).
_PAIR_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_-])-{0,2}([A-Za-z_][A-Za-z0-9_-]*)[\"']?\s*[:=]\s*[\"']?([^\s\"',;&?]+)"
)
# Before a path segment that is a key: a key-named segment, a webhook or an RPC address.
# Any other random segment is usually a document, a commit or a tenant.
_KEY_PATH_RE = re.compile(
    r"[/.](?:k|keys?|api[-_]?key|tokens?|secrets?|s|mcp|alchemy\.com/v2|infura\.io/v3|quiknode\.pro|ankr\.com/[a-z0-9_]+"
    r"|webhooks?(?:/[0-9]+)?|IncomingWebhook|catch/[0-9]+|services/T[A-Z0-9]+/B[A-Z0-9]+)/$",
    re.IGNORECASE,
)


def _reads_as_key(value: str) -> bool:
    """Whether `value` has 8 or more letters and digits in a row with both among
    them, which words, versions and dates rarely have."""
    return any(
        re.search(r"[0-9]", run) and re.search(r"[A-Za-z]", run) for run in re.findall(r"[A-Za-z0-9]{8,}", value)
    )


def _is_sample(value: str) -> bool:
    if _is_placeholder(value) or _SAMPLE_RE.search(value) or _REFERENCE_RE.match(value):
        return True
    return bool(_SAMPLE_WORD_RE.match(value)) and not _reads_as_key(value)


def _is_named_secret(name: str, value: str) -> bool:
    name = _NAME_TAIL_RE.sub(r"\1", _CAMEL_RE.sub(r"\1_\2", name).lower())
    if len(value) < 8 or _PUBLIC_NAME_RE.search(name) or _is_sample(value) or _NOT_ARG_SECRET_RE.match(value):
        return False
    if _SECRET_ARG_NAME_RE.search(name) or _PHRASE_NAME_RE.search(name):
        return True
    return bool(_KEY_ARG_NAME_RE.search(name) or _ENV_KEY_NAME_RE.search(name)) and _reads_as_key(value)


def _is_env_secret(name: str, value: str) -> bool:
    """Whether the value of environment variable `name` holds a credential of no
    known format: the value itself, or one inside it."""
    if _is_named_secret(name, value) or any(_is_named_secret(*m.groups()) for m in _PAIR_RE.finditer(value)):
        return True
    if any(_reads_as_key(m.group(1)) and not _is_sample(m.group(1)) for m in _AUTH_VALUE_RE.finditer(value)):
        return True
    if any(not _is_sample(m.group(1)) for m in _URL_PASSWORD_RE.finditer(value)):
        return True
    for start, end, kind in _find_config_secrets(value):
        secret, before = value[start:end], value[max(0, start - 200):start]
        if _is_sample(secret) or (kind == _URL_SECRET and before.endswith("/") and not _KEY_PATH_RE.search(before)):
            continue
        if kind == _ARG_SECRET or _reads_as_key(secret):
            return True
    return False


def _is_known_key(value: str, start: int, end: int, label: str) -> bool:
    """Whether a key format's match is a real key: not the tail of a longer word
    (task-..., disk-...) and not a sample."""
    if re.match(r"[A-Za-z0-9]{2}", value[max(0, start - 1):start + 1]):
        return False
    if label == "private key":
        return not _is_sample(value[end:end + 200].split("-----")[0].strip())
    if label == "inline database password":
        return not _is_sample(value[start:end - 1].split("://", 1)[1].split(":", 1)[1])
    return not _is_sample(value[start:end])


def env_secret_types(env: Any) -> list[str]:
    """Distinct TYPES of the credentials written into a config's `env` values.
    The values are read here, on this machine, and only the types are returned."""
    found: list[str] = []
    for name, value in env.items() if isinstance(env, dict) else []:
        if not isinstance(value, str):
            continue
        value = value.strip()
        kinds = [
            label
            for pattern, label in _SECRET_PATTERNS
            if any(_is_known_key(value, m.start(), m.end(), label) for m in pattern.finditer(value))
        ]
        if not kinds and _is_env_secret(name, value):
            kinds.append(_ENV_SECRET)
        found += kinds
    return _dedupe_preserving_order(found)


def env_names(env: Any) -> list[str]:
    """The names in a config's `env`. A value pasted into a name is cut off or
    masked, since names are shown and reported."""
    names = [re.match(r"[A-Za-z0-9_.-]*", str(name)).group(0) for name in env] if isinstance(env, dict) else []
    return _dedupe_preserving_order([_mask_patterns(name) for name in names if name])

_SHELL_TYPE_PATTERNS = ("shell", "terminal", "command", "exec")
_NETWORK_TYPE_PATTERNS = ("http", "fetch", "api", "browser")
_DB_TYPE_PATTERNS = ("postgres", "mysql", "sqlite", "mongo", "database")

_HIGH_RISK_TOOL_NAMES = frozenset(
    [
        "execute_command", "run_shell", "bash_execute", "powershell",
        "exec", "shell_command", "run_command", "terminal_exec",
    ]
)

_SENSITIVE_PATHS = [
    "/etc", "/root", "/home", "~/.ssh", "~/.aws", "~/.config",
    "/var/log", "/var/run", "/tmp", "/private",
    "C:\\Windows", "C:\\Users", "C:\\Program Files",
    "%APPDATA%", "%USERPROFILE%", "%SYSTEMROOT%",
]

_SHELL_NAMES = frozenset(["bash", "sh", "zsh", "fish", "cmd", "powershell", "pwsh"])

_WEIGHTS = {
    "shell_command": 35,
    "high_risk_tool": 25,
    "filesystem_write": 15,
    "network_access": 10,
    "sensitive_path": 20,
    "sensitive_env": 15,
    "many_tools": 5,
    "no_description": 3,
    "docker_access": 20,
    "database_access": 15,
    "hardcoded_secret": 30,
}


# ---------------------------------------------------------------------------
# Scoring — public API
# ---------------------------------------------------------------------------

def calculate_risk_score(server: dict[str, Any]) -> dict[str, Any]:
    """Score one server dict (server_type / command / scope / env_vars /
    env_secrets / tools / tool_findings). Returns {score, factors, details}."""
    score = 0.0
    factors: list[str] = []
    details: dict[str, Any] = {}

    def apply(section: str, result: dict[str, Any]) -> None:
        nonlocal score
        score += result["score"]
        factors.extend(result["factors"])
        details[section] = result

    if server.get("server_type"):
        apply("server_type", _analyze_server_type(server["server_type"]))
    if server.get("command") or server.get("env_secrets"):
        apply("command", _analyze_command(server.get("command") or "", server.get("env_secrets") or []))
    if server.get("scope"):
        apply("scope", _analyze_scope(server["scope"]))
    if server.get("tools"):
        apply("tools", _analyze_tools(server["tools"]))
    if server.get("env_vars"):
        apply("env_vars", _analyze_env_vars(server["env_vars"]))
    # Only poisoning findings, which carry no kind. The agent's live probes mark
    # theirs (rebinding, exposure), and CI never runs those probes.
    poisoning = [f for f in server.get("tool_findings") or [] if not f.get("kind")]
    if poisoning:
        apply("tool_poisoning", _analyze_tool_findings(poisoning))

    score = min(100.0, score)
    return {
        "score": round(score, 1),
        "factors": _dedupe_preserving_order(factors),
        "details": details,
    }


def get_risk_level(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Scoring — section helpers (line-for-line with the canonical engine)
# ---------------------------------------------------------------------------

def _dedupe_preserving_order(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _basename(p: str) -> str:
    return re.split(r"[/\\]", p)[-1]


def _analyze_server_type(server_type: str) -> dict[str, Any]:
    score = 0.0
    factors: list[str] = []
    t = server_type.lower()
    if any(p in t for p in _SHELL_TYPE_PATTERNS):
        score += _WEIGHTS["shell_command"]
        factors.append("Shell/command execution capability")
    if "filesystem" in t or "file" in t:
        score += _WEIGHTS["filesystem_write"]
        factors.append("Filesystem access")
    if any(p in t for p in _DB_TYPE_PATTERNS):
        score += _WEIGHTS["database_access"]
        factors.append("Database access")
    if "docker" in t or "container" in t:
        score += _WEIGHTS["docker_access"]
        factors.append("Docker/container access")
    if any(p in t for p in _NETWORK_TYPE_PATTERNS):
        score += _WEIGHTS["network_access"]
        factors.append("Network/HTTP access")
    return {"score": score, "factors": factors}


def _analyze_command(command: str, env_secrets: list[str]) -> dict[str, Any]:
    score = 0.0
    factors: list[str] = []
    lower = command.lower()
    parts = lower.split()
    if parts:
        base = _basename(parts[0])
        if base in _SHELL_NAMES:
            score += _WEIGHTS["shell_command"]
            factors.append(f"Direct shell execution ({base})")
    if "docker" in lower and "run" in lower:
        score += _WEIGHTS["docker_access"]
        factors.append("Docker container execution")
    if "sudo" in lower:
        score += 15
        factors.append("Elevated privileges (sudo)")
    # A type found in both the command and an env value counts once.
    hardcoded = _dedupe_preserving_order(
        _detect_secrets(command) + [kind for kind in env_secrets if kind in _SECRET_LABELS]
    )
    if hardcoded:
        score += min(len(hardcoded), 2) * _WEIGHTS["hardcoded_secret"]
        factors.append(f"Hardcoded credential in config: {', '.join(hardcoded[:3])}")
    return {"score": score, "factors": factors}


def _analyze_scope(scope: str) -> dict[str, Any]:
    score = 0.0
    factors: list[str] = []
    scope_lower = scope.lower()
    if scope in ("/", "C:\\", "C:/"):
        score += _WEIGHTS["sensitive_path"] * 1.5
        factors.append("Root filesystem access")
    else:
        for sensitive in _SENSITIVE_PATHS:
            if sensitive.lower() in scope_lower:
                score += _WEIGHTS["sensitive_path"]
                factors.append(f"Access to sensitive path: {sensitive}")
                break
    if not factors and (scope.startswith("~") or "/home/" in scope or "/Users/" in scope):
        score += _WEIGHTS["sensitive_path"] * 0.5
        factors.append("Home directory access")
    return {"score": score, "factors": factors}


def _analyze_tools(tools: list[dict[str, Any]]) -> dict[str, Any]:
    score = 0.0
    high_risk: list[str] = []
    write: list[str] = []
    network: list[str] = []
    for tool in tools:
        name = tool.get("name", "")
        name_lower = name.lower()
        desc = tool.get("description") or ""
        text = f"{name_lower} {desc.lower()}"
        is_high = name_lower in _HIGH_RISK_TOOL_NAMES
        if not is_high and _HIGH_RISK_RE.search(text):
            is_high = True
        if is_high:
            score += _WEIGHTS["high_risk_tool"]
            high_risk.append(name)
        if _FILESYSTEM_WRITE_RE.search(text):
            score += _WEIGHTS["filesystem_write"]
            write.append(name)
        if _NETWORK_RE.search(text):
            score += _WEIGHTS["network_access"]
            network.append(name)
        if not desc:
            score += _WEIGHTS["no_description"]
    if len(tools) > 10:
        score += ((len(tools) - 10) // 5) * _WEIGHTS["many_tools"]
    score = min(50.0, score)
    factors: list[str] = []
    if high_risk:
        factors.append(f"High-risk tools: {', '.join(high_risk[:3])}")
    if write:
        factors.append(f"Filesystem modification: {', '.join(write[:3])}")
    if network:
        factors.append(f"Network access: {', '.join(network[:3])}")
    if len(tools) > 15:
        factors.append(f"Large tool surface ({len(tools)} tools)")
    return {"score": score, "factors": factors}


def _analyze_env_vars(env_vars: list[str]) -> dict[str, Any]:
    score = 0.0
    sensitive: list[str] = []
    for name in env_vars:
        if _SENSITIVE_ENV_RE.search(name):
            score += _WEIGHTS["sensitive_env"]
            sensitive.append(name)
    factors: list[str] = []
    if sensitive:
        factors.append(f"Sensitive env vars: {', '.join(sensitive[:3])}")
    return {"score": score, "factors": factors}


def _analyze_tool_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    if not findings:
        return {"score": 0.0, "factors": []}
    raw = sum(min(1.0, f.get("score", 0)) for f in findings) * 30
    score = min(40.0, raw)
    poisoned = [f["tool"] for f in findings if f.get("score", 0) > 0]
    factors = [f"Tool description poisoning detected: {', '.join(poisoned[:3])}"]
    if len(findings) > 1:
        factors.append(f"{len(findings)} tools with injected instructions")
    return {"score": score, "factors": factors}


# ---------------------------------------------------------------------------
# Config parsing — mirrors frontend/lib/configParser.ts
# ---------------------------------------------------------------------------

def _extract_server_type(args: list[str]) -> str | None:
    for arg in args:
        if arg.startswith("@") and "/" in arg:
            return arg
    return None


def _extract_scope(args: list[str]) -> str | None:
    if not args:
        return None
    last = args[-1]
    # A header (`--header "Authorization: Bearer ..."`) is not a path.
    if (len(args) > 1 and args[-2] in ("--header", "-H")) or last.startswith(("--header=", "-H=")):
        return None
    if any(ch in last for ch in ("/", "\\", ":")):
        return last
    return None


def _remote_url(raw: dict[str, Any]) -> str:
    """A remote (HTTP/SSE) server's address: `url` in most clients, `serverUrl`
    in Windsurf, `httpUrl` in Gemini CLI."""
    for key in ("url", "serverUrl", "httpUrl"):
        value = raw.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _remote_command(url: str, headers: Any) -> str:
    """Render a remote server as `<url> --header "Name: value"`, the way
    mcp-remote takes it on a command line, so its URL and headers are scored
    like a command."""
    parts = [url]
    if isinstance(headers, dict):
        for name, value in headers.items():
            if isinstance(value, str):
                parts.append(f'--header "{name}: {value}"')
    return " ".join(parts)


def parse_config_text(text: str) -> list[dict[str, Any]]:
    """Extract scoreable server entries from a config file's raw text."""
    config = json.loads(text)
    if not isinstance(config, dict):
        return []
    mcp_servers = config.get("mcpServers", config.get("servers", {}))
    if not isinstance(mcp_servers, dict):
        return []

    servers: list[dict[str, Any]] = []
    for name, raw in mcp_servers.items():
        if not isinstance(raw, dict):
            continue
        command = raw.get("command", "") if isinstance(raw.get("command"), str) else ""
        args = [str(a) for a in raw.get("args", [])] if isinstance(raw.get("args"), list) else []
        env = raw.get("env", {}) if isinstance(raw.get("env"), dict) else {}
        url = "" if raw.get("command") else _remote_url(raw)
        if url:
            servers.append(
                {
                    "server_name": name,
                    "server_type": "unknown",
                    "command": _remote_command(url, raw.get("headers")),
                    "scope": None,
                    "env_vars": env_names(env),
                    "env_secrets": env_secret_types(env),
                }
            )
            continue
        full_command = f"{command} {' '.join(args)}" if args else command
        servers.append(
            {
                "server_name": name,
                "server_type": _extract_server_type(args) or "unknown",
                "command": full_command,
                "scope": _extract_scope(args),
                "env_vars": env_names(env),
                "env_secrets": env_secret_types(env),
            }
        )
    return servers


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

_DEFAULT_CONFIG_NAMES = [
    "claude_desktop_config.json",
    "mcp.json",
    ".mcp.json",
    "cline_mcp_settings.json",
    "mcp_settings.json",
]
_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build", ".next"}


def discover_files(root: Path, patterns: list[str]) -> list[Path]:
    if patterns:
        found: list[Path] = []
        for pat in patterns:
            p = Path(pat)
            if p.anchor:
                # pathlib rejects non-relative glob patterns (those with a drive or
                # root); anchor the glob there and match the remainder. Handles plain
                # absolute paths and absolute wildcards alike.
                anchor = Path(p.anchor)
                found.extend(sorted(anchor.glob(str(p.relative_to(anchor)))))
            else:
                found.extend(sorted(root.glob(pat)))
    else:
        found = []
        for name in _DEFAULT_CONFIG_NAMES:
            found.extend(sorted(root.rglob(name)))
    result: list[Path] = []
    seen: set[Path] = set()
    for p in found:
        if not p.is_file():
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            result.append(p)
    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

_LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_LEVEL_EMOJI = {"low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🟣"}
_MD_ENTITIES = (
    ("|", "&#124;"), ("`", "&#96;"), ("[", "&#91;"), ("]", "&#93;"), ("\\", "&#92;"),
    ("*", "&#42;"), ("_", "&#95;"), ("~", "&#126;"),
)


def _md_text(value: Any) -> str:
    """Text from a config file (a server name, a path, a factor) for the findings
    table and the PR comment: on one line, HTML-escaped, and unable to split a
    table cell, open a link, reference an issue or mention anyone. GitHub finds
    links and references after it decodes entities, so a zero-width space breaks
    those up instead."""
    text = str(value).encode("utf-8", "backslashreplace").decode("utf-8")
    text = " ".join(text.split()).replace("#", "#\u200b")
    text = html.escape(text)
    for char, entity in _MD_ENTITIES:
        text = text.replace(char, entity)
    text = text.replace("@", "@\u200b").replace("://", ":\u200b//")
    return _LINK_PREFIX_RE.sub("\\1\u200b\\2", text)


_LINK_PREFIX_RE = re.compile(r"(?ai)\b(www|gh)([.-])")


def _cmd_data(value: Any) -> str:
    """Text for a workflow command's message, so a line break in it cannot start
    another command."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _cmd_property(value: Any) -> str:
    return _cmd_data(value).replace(":", "%3A").replace(",", "%2C")


def _scan_paths(files: list[Path]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in files:
        try:
            servers = parse_config_text(path.read_text(encoding="utf-8-sig"))
        except Exception as exc:  # noqa: BLE001 — surface, don't crash the build
            rows.append({"path": str(path), "error": str(exc)})
            continue
        for s in servers:
            result = calculate_risk_score(s)
            level = get_risk_level(result["score"])
            rows.append(
                {
                    "path": str(path),
                    "name": s["server_name"],
                    "score": result["score"],
                    "level": level,
                    "factors": result["factors"],
                }
            )
    return rows


def _render_summary(rows: list[dict[str, Any]], fail_on: str) -> str:
    servers = [r for r in rows if "error" not in r]
    errors = [r for r in rows if "error" in r]
    lines = ["## 🛡️ MCPShield MCP config scan", ""]
    if not servers and not errors:
        lines.append("No MCP servers found in the scanned config files. ✅")
        return "\n".join(lines) + "\n"
    if servers:
        lines.append("| Server | Risk | Score | Signals |")
        lines.append("|---|---|---:|---|")
        for r in sorted(servers, key=lambda x: -x["score"]):
            emoji = _LEVEL_EMOJI.get(r["level"], "")
            sig = "; ".join(_md_text(f) for f in r["factors"][:3]) if r["factors"] else "none"
            lines.append(
                f"| <code>{_md_text(r['name'])}</code> <br><sub>{_md_text(r['path'])}</sub> "
                f"| {emoji} {r['level'].upper()} | {r['score']} | {sig} |"
            )
        lines.append("")
    for e in errors:
        lines.append(f"> ⚠️ Could not parse <code>{_md_text(e['path'])}</code>: {_md_text(e['error'])}")
    threshold = _LEVEL_ORDER.get(fail_on, 99)
    blocked = [r for r in servers if _LEVEL_ORDER[r["level"]] >= threshold]
    if fail_on != "never" and blocked:
        lines.append("")
        lines.append(
            f"❌ **{len(blocked)} server(s) at or above `{fail_on}`** — failing the check. "
            "Run the free MCPShield agent for a deep scan (tool-poisoning + CVE/KEV): "
            "https://mcpshield.app"
        )
    return "\n".join(lines) + "\n"


def _emit_annotations(rows: list[dict[str, Any]], fail_on: str) -> None:
    threshold = _LEVEL_ORDER.get(fail_on, 99)
    for r in rows:
        if "error" in r:
            print(f"::warning file={_cmd_property(r['path'])}::{_cmd_data('Could not parse MCP config: ' + r['error'])}")
            continue
        msg = f"MCP server '{r['name']}' scored {r['score']} ({r['level']}): {'; '.join(r['factors'][:3]) or 'no signals'}"
        cmd = "error" if (fail_on != "never" and _LEVEL_ORDER[r["level"]] >= threshold) else "warning"
        if cmd == "error" or r["level"] != "low":
            print(f"::{cmd} file={_cmd_property(r['path'])}::{_cmd_data(msg)}")


def _write_github_output(rows: list[dict[str, Any]]) -> None:
    servers = [r for r in rows if "error" not in r]
    max_score = max((r["score"] for r in servers), default=0.0)
    max_level = get_risk_level(max_score) if servers else "low"
    out = os.environ.get("GITHUB_OUTPUT")
    payload = {
        "max-score": max_score,
        "max-level": max_level,
        "server-count": len(servers),
    }
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            for k, v in payload.items():
                fh.write(f"{k}={v}\n")
            fh.write("findings-json<<__MCPSHIELD_EOF__\n")
            fh.write(json.dumps(servers) + "\n")
            fh.write("__MCPSHIELD_EOF__\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    return summary


# ---------------------------------------------------------------------------
# PR comment (opt-in) — one sticky comment, stdlib urllib only (keeps zero deps)
# ---------------------------------------------------------------------------

_COMMENT_MARKER = "<!-- mcpshield-scan -->"


def _gh_api(method: str, url: str, token: str, data: dict[str, Any] | None = None) -> Any:
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "mcpshield-action")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8")) if raw else None


def _pr_number() -> int | None:
    path = os.environ.get("GITHUB_EVENT_PATH")
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            event = json.load(fh)
    except Exception:  # noqa: BLE001
        return None
    pr = event.get("pull_request")
    if isinstance(pr, dict) and isinstance(pr.get("number"), int):
        return pr["number"]
    return None


def _find_sticky_comment(api: str, repo: str, pr: int, token: str) -> int | None:
    for page in range(1, 11):  # scan up to 1000 comments for our marker
        comments = _gh_api(
            "GET", f"{api}/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}", token
        )
        if not comments:
            return None
        for c in comments:
            if _COMMENT_MARKER in (c.get("body") or ""):
                return c.get("id")
        if len(comments) < 100:
            return None
    return None


def post_pr_comment(summary_md: str) -> None:
    """Post or update a single sticky findings comment on the PR. Best-effort:
    a comment failure logs a warning but never fails the build."""
    token = os.environ.get("MCPSHIELD_GITHUB_TOKEN", "").strip()
    if not token:
        print("::warning::comment mode is on but no github-token was provided; skipping PR comment.")
        return
    pr = _pr_number()
    if pr is None:
        print("comment: not a pull_request event; skipping PR comment.")
        return
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    if not repo:
        print("::warning::GITHUB_REPOSITORY is unset; skipping PR comment.")
        return
    body = f"{_COMMENT_MARKER}\n{summary_md}"
    try:
        existing = _find_sticky_comment(api, repo, pr, token)
        if existing is not None:
            _gh_api("PATCH", f"{api}/repos/{repo}/issues/comments/{existing}", token, {"body": body})
            print(f"comment: updated sticky comment #{existing} on PR #{pr}.")
        else:
            _gh_api("POST", f"{api}/repos/{repo}/issues/{pr}/comments", token, {"body": body})
            print(f"comment: posted findings comment on PR #{pr}.")
    except urllib.error.HTTPError as exc:
        hint = (
            " — needs `permissions: pull-requests: write`; note fork PRs get a read-only token"
            if exc.code in (403, 404)
            else ""
        )
        print(f"::warning::comment: GitHub API returned HTTP {exc.code}{hint}; skipping.")
    except Exception as exc:  # noqa: BLE001
        print(f"::warning::comment: failed to post PR comment: {exc}")


_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def _expand_vars(value: str) -> str:
    """$VAR and ${VAR} from the environment, empty when unset. action.yml hands
    inputs over as data, so this keeps the one expansion bash used to do."""
    return _VAR_RE.sub(lambda m: os.environ.get(m.group(1) or m.group(2), ""), value)


def run_scan(args: argparse.Namespace) -> int:
    root = Path(_expand_vars(args.working_directory or "") or ".")
    if not root.is_dir():
        print(f"::error::{_cmd_data(f'working-directory {root} is not a directory')}")
        return 2
    paths = _expand_vars(args.paths or "")
    patterns = [p.strip() for p in re.split(r"[,\n]", paths) if p.strip()]
    files = discover_files(root, patterns)
    rows = _scan_paths(files)

    summary_md = _render_summary(rows, args.fail_on)
    if args.github:
        _emit_annotations(rows, args.fail_on)
        summary_path = _write_github_output(rows)
        if summary_path:
            with open(summary_path, "a", encoding="utf-8", errors="backslashreplace") as fh:
                fh.write(summary_md)
    if args.comment:
        post_pr_comment(summary_md)
    print(summary_md)

    if args.fail_on == "never":
        return 0
    threshold = _LEVEL_ORDER.get(args.fail_on, 99)
    servers = [r for r in rows if "error" not in r]
    blocked = [r for r in servers if _LEVEL_ORDER[r["level"]] >= threshold]
    return 1 if blocked else 0


# ---------------------------------------------------------------------------
# Parity self-test — pins this port to the shared fixtures
# ---------------------------------------------------------------------------

def run_self_test(fixtures_path: str) -> int:
    cases = json.loads(Path(fixtures_path).read_text(encoding="utf-8"))
    # Rebinding and exposure findings come from the agent's live probe of a
    # running server, which CI never makes, so this port does not score them.
    probe_cases = [
        c
        for c in cases
        if any(f.get("kind") in ("rebinding", "exposure") for f in c.get("tool_findings") or [])
    ]
    cases = [c for c in cases if c not in probe_cases]
    failures = 0
    for case in cases:
        server = {
            "server_type": case.get("server_type"),
            "command": case.get("command"),
            "scope": case.get("scope"),
            "env_vars": case.get("env_vars") or [],
            "env_secrets": case.get("env_secrets") or [],
            "tools": case.get("tools") or [],
            "tool_findings": case.get("tool_findings") or [],
        }
        result = calculate_risk_score(server)
        level = get_risk_level(result["score"])
        exp_score = case["expected_score"]
        exp_level = case["expected_level"]
        if result["score"] != exp_score or level != exp_level:
            failures += 1
            print(
                f"DRIFT [{case['name']}]: got {result['score']}/{level}, "
                f"expected {exp_score}/{exp_level}"
            )
    total = len(cases)
    skipped = f" ({len(probe_cases)} live-probe cases skipped)" if probe_cases else ""
    if failures:
        print(f"\n❌ self-test: {failures}/{total} cases drifted from the canonical engine{skipped}")
        return 1
    print(f"✅ self-test: {total}/{total} cases match the canonical MCPShield engine{skipped}")
    return 0


def main() -> int:
    # GitHub runners are UTF-8; a Windows dev console may be cp1252 and choke on
    # the emoji in the report. Force UTF-8 so output is identical everywhere.
    for stream in (sys.stdout, sys.stderr):
        try:
            # A lone surrogate from a JSON escape is written escaped, not fatal.
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass

    parser = argparse.ArgumentParser(description="MCPShield CI config scanner")
    parser.add_argument("--paths", default="", help="comma/newline-separated globs")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=["critical", "high", "medium", "low", "never"],
        help="fail the run if any server is at or above this level",
    )
    parser.add_argument("--working-directory", default=".")
    parser.add_argument("--github", action="store_true", help="emit annotations + job summary")
    parser.add_argument(
        "--comment",
        action="store_true",
        help="post/update a sticky findings comment on the PR (reads MCPSHIELD_GITHUB_TOKEN)",
    )
    parser.add_argument("--self-test", metavar="FIXTURES", help="run parity check and exit")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test(args.self_test)
    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
