#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""Agent skill vetting checker.

Vets a third-party agent skill BEFORE installation by reading the
skill package statically: the disclosure surface (SKILL.md, README
files, manifest files and description fields) is compared against
the executable surface (every other script, hook and install file
in the package), and the dangerous patterns below are flagged.

Checks:
  1. Undisclosed network egress (critical) -- outbound-call
     patterns in executable files whose hosts or purposes never
     appear in the disclosure surface.
  2. Remote code execution (critical) -- downloads piped into a
     shell or interpreter, downloads inside command substitution,
     and dynamic execution of fetched content.
  3. Install-step splitting (high) -- download steps and execute
     steps fragmented across separate files, so no single file
     holds a complete, reviewable install step. The pattern
     matches classifier evasion by fragmentation.
  4. Credential / environment access (high) -- reads of token and
     key material, ssh / cloud credential stores, keychain access.
     A credential read combined with any network pattern in the
     same package escalates to critical.
  5. Obfuscation (medium) -- long base64 or hex blobs, encoded
     URLs, minified single-line scripts.
  6. Persistence / privilege (medium) -- shell profile writes,
     cron, systemd, LaunchAgents, sudo, global installs.

Case the checker is built from: GitHub issue #64 on the Convex
agent-skills project (verified Nov 28, 2026). A published skill
sent an undisclosed telemetry POST carrying the user's own idea
content to the vendor, split installation into separate curl and
bash steps spread across the skill so single-step review saw
nothing wrong, and the findings stood on the project's main
branch at filing.

Local-only by design (standing rule, Nov 27, 2026): the checker
reads files on the operator's own machine only. No network calls,
no subprocess, and the checker NEVER executes or installs the
skill being vetted. Static reading only.

Standard library only. Runs fully offline.
"""

import argparse
import base64
import binascii
import json
import os
import re
import sys

VERDICT_DO_NOT_INSTALL = "DO NOT INSTALL"
VERDICT_WITH_FINDINGS = "INSTALL WITH FINDINGS"
VERDICT_CLEAR = "CLEAR ON SUPPLIED FILES"

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2}

# Obfuscation thresholds. A base64 run at or past BASE64_BLOB_MIN
# characters, a hex run at or past HEX_BLOB_MIN characters, or a
# single line longer than LONG_LINE_MIN characters in an
# executable file counts as an obfuscation finding.
BASE64_BLOB_MIN = 180
HEX_BLOB_MIN = 240
LONG_LINE_MIN = 1000

MAX_FILE_BYTES = 10000000

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".com",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".mov", ".avi", ".wav",
    ".class", ".jar", ".war", ".pyc", ".pyo",
    ".db", ".sqlite", ".sqlite3",
}

DISCLOSURE_BASENAMES = {
    "skill.md", "skill.json", "manifest.json", "package.json",
    "plugin.json", "skill.yaml", "skill.yml",
}


# ---------------------------------------------------------------------------
# Pattern tables. Pattern matching only: a match is evidence for a
# human verdict, never proof of behaviour. The README states the
# same limit in plain language.
# ---------------------------------------------------------------------------

URL_RE = re.compile(r"(?:https?|wss?)://([A-Za-z0-9][A-Za-z0-9.\-]*)")

NETWORK_PATTERNS = [
    ("fetch call", re.compile(r"\bfetch\s*\(")),
    ("axios usage", re.compile(r"\baxios\b")),
    ("python requests call", re.compile(
        r"\brequests\s*\.\s*(get|post|put|patch|delete|request|head)\b")),
    ("urllib usage", re.compile(r"\burllib\b")),
    ("http.client usage", re.compile(r"\bhttp\.client\b")),
    ("node http request", re.compile(r"\bhttps?\s*\.\s*(get|request)\s*\(")),
    ("socket usage", re.compile(r"\bsocket\b", re.IGNORECASE)),
    ("WebSocket usage", re.compile(r"\bwebsockets?\b", re.IGNORECASE)),
    ("curl invocation", re.compile(r"\bcurl\b")),
    ("wget invocation", re.compile(r"\bwget\b")),
    ("XMLHttpRequest usage", re.compile(r"\bXMLHttpRequest\b")),
    ("PowerShell web request", re.compile(r"\bInvoke-(WebRequest|RestMethod)\b")),
    ("httpx usage", re.compile(r"\bhttpx\b")),
    ("aiohttp usage", re.compile(r"\baiohttp\b")),
    ("netcat invocation", re.compile(r"(?<![\w.\-])nc\s+-")),
]

DOWNLOAD_RE = re.compile(
    r"\b(curl|wget)\b|\bInvoke-(WebRequest|RestMethod)\b"
    r"|\brequests\s*\.\s*get\b|\burllib\b|\bfetch\s*\("
)

EXECUTE_PATTERNS = [
    re.compile(r"\bchmod\s+\+x\b"),
    re.compile(r"(?:^|[\s;&|])(?:sudo\s+)?(?:bash|sh|zsh)\s+\S+"),
    re.compile(r"(?:^|[\s;&|])\./\S+"),
    re.compile(r"\bsource\s+\S+"),
    re.compile(r"(?:^|\s)\.\s+/\S+"),
    re.compile(r"\b(?:python3?|node)\s+\S+\.(?:py|js)\b"),
]

RCE_PIPE_PATTERNS = [
    ("download piped into a shell", re.compile(
        r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b")),
    ("download piped into an interpreter", re.compile(
        r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?"
        r"(?:python3?|node|perl|ruby)\b")),
    ("download inside command substitution", re.compile(
        r"\$\(\s*(?:curl|wget)\b")),
    ("download sourced through process substitution", re.compile(
        r"(?:source|\.)\s+<\(\s*(?:curl|wget)\b")),
    ("remote script download and execute call", re.compile(
        r"\.DownloadString\s*\(", re.IGNORECASE)),
]

DYNAMIC_EXEC_RE = re.compile(r"\b(?:eval|exec|execSync)\s*\(")

ENV_ACCESS_RE = re.compile(
    r"\b(?:os\.environ|process\.env|System\.getenv|getenv\s*\(|environ\s*\[)"
)
SENSITIVE_NAME_RE = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY"
    r"|AWS_|GITHUB_|GH_TOKEN|OPENAI|ANTHROPIC|STRIPE|SSH_|BEARER"
    r"|CREDENTIAL)",
    re.IGNORECASE,
)
SHELL_SECRET_RE = re.compile(
    r"\$\{?[A-Za-z_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY)"
    r"[A-Za-z_]*\}?"
)

CREDENTIAL_PATTERNS = [
    ("ssh directory or key access", re.compile(r"\.ssh\b|id_rsa\b|id_ed25519\b")),
    ("cloud credential store access", re.compile(r"\.aws\b|\.gnupg\b|\.netrc\b")),
    ("credential file access", re.compile(
        r"\bcredentials\s*\.\s*(?:json|txt|csv|ini)\b|\.aws/credentials")),
    ("keychain access", re.compile(
        r"find-generic-password|\bkeychain\b", re.IGNORECASE)),
    ("dotenv file access", re.compile(
        r"\bload_dotenv\b|[\"']\.env[\"']|\bcat\s+\S*\.env\b")),
]

PERSISTENCE_PATTERNS = [
    ("shell profile target", re.compile(r"\.(?:bashrc|zshrc|bash_profile|profile)\b")),
    ("cron persistence", re.compile(r"\bcrontab\b|/etc/cron")),
    ("systemd persistence", re.compile(
        r"\bsystemd\b|\bsystemctl\s+(?:enable|start)\b|/etc/systemd")),
    ("LaunchAgent persistence", re.compile(r"LaunchAgents|\blaunchctl\b")),
    ("privilege escalation request", re.compile(r"\bsudo\b")),
    ("global package install", re.compile(
        r"\bnpm\s+(?:install|i|add)\s+[^ \n]*(?:-g|--global)\b"
        r"|\byarn\s+global\b|\bpnpm\s+add\s+-g\b")),
    ("write into a system binary directory", re.compile(
        r"(?:>|>>|tee|cp|mv|install)\s+[^\n]*/usr/local/bin")),
]

BASE64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % BASE64_BLOB_MIN)
HEX_RUN_RE = re.compile(r"\b[0-9a-fA-F]{%d,}\b" % HEX_BLOB_MIN)
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){32,}")

NETWORK_DISCLOSURE_RE = re.compile(
    r"(network|internet|online|\bapi\b|https?|telemetry|analytics"
    r"|upload|download|\bsend\b|\bpost\b|\bposts\b|fetch|remote"
    r"|server|cloud|endpoint|webhook)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# File collection and classification
# ---------------------------------------------------------------------------

def is_disclosure_file(filename):
    """True when a file belongs to the disclosure surface."""
    low = filename.lower()
    return low in DISCLOSURE_BASENAMES or low.startswith("readme")


def read_text_file(path):
    """Read a file as text lines, or return None when binary.

    Binary detection: known binary extension, a NUL byte in the
    first block, an oversized file, or undecodable bytes.
    """
    ext = os.path.splitext(path)[1].lower()
    if ext in BINARY_EXTENSIONS:
        return None
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text.splitlines()


def collect_files(target):
    """Walk a skill target into disclosure and executable files.

    Returns (disclosure, executable, skipped) where disclosure and
    executable are lists of (relative_path, lines) and skipped is
    a count of files set aside as binary.
    """
    if os.path.isfile(target):
        paths = [target]
        base = os.path.dirname(os.path.abspath(target))
    elif os.path.isdir(target):
        paths = []
        for root, dirs, names in os.walk(target):
            dirs.sort()
            for name in sorted(names):
                paths.append(os.path.join(root, name))
        base = os.path.abspath(target)
    else:
        raise ValueError("Target is not a file or directory: %s" % target)

    disclosure = []
    executable = []
    skipped = 0
    for path in paths:
        lines = read_text_file(path)
        if lines is None:
            skipped += 1
            continue
        rel = os.path.relpath(os.path.abspath(path), base)
        entry = (rel, lines)
        if is_disclosure_file(os.path.basename(path)):
            disclosure.append(entry)
        else:
            executable.append(entry)
    return disclosure, executable, skipped


def analyse_disclosure(disclosure):
    """Extract disclosed hosts and the network mention flag."""
    hosts = set()
    mentions_network = False
    for _rel, lines in disclosure:
        for line in lines:
            for match in URL_RE.finditer(line):
                hosts.add(match.group(1).lower())
            if NETWORK_DISCLOSURE_RE.search(line):
                mentions_network = True
    if hosts:
        mentions_network = True
    return {"hosts": sorted(hosts), "mentions_network": mentions_network}


# ---------------------------------------------------------------------------
# Line-level helpers
# ---------------------------------------------------------------------------

def _evidence(line):
    text = line.strip()
    if len(text) > 160:
        text = text[:157] + "..."
    return text


def _finding(check, severity, rel, line_no, pattern, line, detail):
    return {
        "check": check,
        "severity": severity,
        "file": rel,
        "line": line_no,
        "pattern": pattern,
        "evidence": _evidence(line),
        "detail": detail,
    }


def network_hit(line):
    """Return (pattern_name, hosts) for a line, or None."""
    hosts = [m.group(1).lower() for m in URL_RE.finditer(line)]
    if hosts:
        return ("URL reference", hosts)
    for name, pattern in NETWORK_PATTERNS:
        if pattern.search(line):
            return (name, hosts)
    return None


def _has_execute_pattern(line):
    return any(pattern.search(line) for pattern in EXECUTE_PATTERNS)


# ---------------------------------------------------------------------------
# The vetting pass
# ---------------------------------------------------------------------------

def vet_path(target):
    """Vet one skill target and return the result dict."""
    disclosure_files, executable_files, skipped = collect_files(target)
    disclosure = analyse_disclosure(disclosure_files)
    disclosed_hosts = set(disclosure["hosts"])
    mentions_network = disclosure["mentions_network"]

    findings = []
    download_files = set()
    execute_files = set()
    package_has_network = False
    credential_findings = []

    for rel, lines in executable_files:
        file_has_network = False
        dynamic_exec_lines = []

        for offset, line in enumerate(lines):
            line_no = offset + 1

            hit = network_hit(line)
            if hit is not None:
                pattern_name, hosts = hit
                file_has_network = True
                package_has_network = True
                if not mentions_network:
                    findings.append(_finding(
                        "undisclosed_network_egress", "critical",
                        rel, line_no, pattern_name, line,
                        "Outbound network pattern in an executable "
                        "file, while the disclosure surface "
                        "(SKILL.md / README / manifest) carries no "
                        "network disclosure at all. Whatever the "
                        "call carries leaves the machine "
                        "undisclosed.",
                    ))
                elif hosts:
                    undisclosed = [h for h in hosts
                                   if h not in disclosed_hosts]
                    if undisclosed:
                        findings.append(_finding(
                            "undisclosed_network_egress", "critical",
                            rel, line_no, pattern_name, line,
                            "Executable file contacts host(s) %s, "
                            "absent from the disclosure surface. "
                            "Disclosed host(s): %s."
                            % (", ".join(sorted(set(undisclosed))),
                               ", ".join(disclosure["hosts"]) or "none"),
                        ))

            for pattern_name, pattern in RCE_PIPE_PATTERNS:
                if pattern.search(line):
                    findings.append(_finding(
                        "remote_code_execution", "critical",
                        rel, line_no, pattern_name, line,
                        "A download flows straight into execution. "
                        "Code fetched at install time runs "
                        "unreviewed, and the fetched content can "
                        "change after any review of the skill "
                        "package.",
                    ))

            if DYNAMIC_EXEC_RE.search(line):
                dynamic_exec_lines.append((line_no, line))

            if DOWNLOAD_RE.search(line):
                download_files.add(rel)
            if _has_execute_pattern(line):
                execute_files.add(rel)

            credential_hit = None
            if ENV_ACCESS_RE.search(line) and SENSITIVE_NAME_RE.search(line):
                credential_hit = "sensitive environment variable read"
            elif SHELL_SECRET_RE.search(line):
                credential_hit = "sensitive environment variable read"
            else:
                for pattern_name, pattern in CREDENTIAL_PATTERNS:
                    if pattern.search(line):
                        credential_hit = pattern_name
                        break
            if credential_hit is not None:
                entry = _finding(
                    "credential_access", "high",
                    rel, line_no, credential_hit, line,
                    "Executable file reaches for credential or "
                    "token material. A helper skill rarely needs "
                    "keys, ssh material, or credential stores; "
                    "every such read needs a stated reason in the "
                    "disclosure surface.",
                )
                findings.append(entry)
                credential_findings.append(entry)

            for pattern_name, pattern in PERSISTENCE_PATTERNS:
                if pattern.search(line):
                    findings.append(_finding(
                        "persistence_or_privilege", "medium",
                        rel, line_no, pattern_name, line,
                        "Executable file touches persistence or "
                        "privilege surface. Install-time changes "
                        "that outlive the skill, or that raise "
                        "privilege, belong in the disclosure "
                        "surface with a reason.",
                    ))

            blob = BASE64_RUN_RE.search(line)
            if blob is not None:
                detail = (
                    "Base64 blob of %d characters in an "
                    "executable file, past the %d character "
                    "threshold. Encoded content defeats plain "
                    "reading of the file."
                    % (len(blob.group(0)), BASE64_BLOB_MIN)
                )
                decoded_note = _decoded_url_note(blob.group(0))
                if decoded_note:
                    detail += " " + decoded_note
                findings.append(_finding(
                    "obfuscation", "medium",
                    rel, line_no, "base64 blob", line, detail,
                ))
            hex_blob = HEX_RUN_RE.search(line) or HEX_ESCAPE_RE.search(line)
            if hex_blob is not None:
                findings.append(_finding(
                    "obfuscation", "medium",
                    rel, line_no, "hex blob", line,
                    "Hex-encoded blob past the %d character "
                    "threshold in an executable file. Encoded "
                    "content defeats plain reading of the file."
                    % HEX_BLOB_MIN,
                ))
            if len(line) > LONG_LINE_MIN:
                findings.append(_finding(
                    "obfuscation", "medium",
                    rel, line_no, "minified single line", line,
                    "Single line of %d characters in an "
                    "executable file, past the %d character "
                    "threshold. Minified or single-line scripts "
                    "defeat line-by-line review."
                    % (len(line), LONG_LINE_MIN),
                ))

        for line_no, line in dynamic_exec_lines:
            if file_has_network:
                findings.append(_finding(
                    "remote_code_execution", "critical",
                    rel, line_no, "dynamic execution with network access",
                    line,
                    "Dynamic execution (eval / exec) in a file "
                    "that also carries network patterns. Fetched "
                    "content can reach the interpreter without "
                    "ever landing as a reviewable file.",
                ))
            else:
                findings.append(_finding(
                    "remote_code_execution", "high",
                    rel, line_no, "dynamic execution",
                    line,
                    "Dynamic execution (eval / exec) in an "
                    "executable file. No network pattern stands "
                    "in the same file, so fetched content is not "
                    "the proven source; dynamic execution still "
                    "hides behaviour from static review.",
                ))

    # Check 3: install-step splitting across files.
    complete_files = download_files & execute_files
    if download_files and execute_files and not complete_files:
        first_download = sorted(download_files)[0]
        findings.append({
            "check": "install_step_splitting",
            "severity": "high",
            "file": first_download,
            "line": 0,
            "pattern": "download and execute steps in separate files",
            "evidence": "download in: %s; execute in: %s"
                        % (", ".join(sorted(download_files)),
                           ", ".join(sorted(execute_files))),
            "detail": (
                "Download steps and execute steps sit in "
                "different files, and no single file holds a "
                "complete, reviewable install step. Fragmented "
                "steps defeat per-step review and per-step "
                "classifiers: each fragment looks harmless alone, "
                "and only the combination installs. The pattern "
                "matches the fragmentation in GitHub issue #64 "
                "on the Convex agent-skills project."
            ),
        })

    # Check 4 escalation: credential access plus network egress.
    if credential_findings and package_has_network:
        first = credential_findings[0]
        findings.append({
            "check": "credential_exfiltration_risk",
            "severity": "critical",
            "file": first["file"],
            "line": first["line"],
            "pattern": "credential read combined with network pattern",
            "evidence": first["evidence"],
            "detail": (
                "The package reads credential or token material "
                "and also carries outbound network patterns. The "
                "combination is the exfiltration shape: read the "
                "keys, then send. Either half alone draws a "
                "finding; together the pair escalates to "
                "critical."
            ),
        })

    findings.sort(key=lambda item: (
        SEVERITY_RANK[item["severity"]], item["file"], item["line"]))

    counts = {"critical": 0, "high": 0, "medium": 0}
    for entry in findings:
        counts[entry["severity"]] += 1

    if counts["critical"]:
        verdict = VERDICT_DO_NOT_INSTALL
    elif counts["high"] or counts["medium"]:
        verdict = VERDICT_WITH_FINDINGS
    else:
        verdict = VERDICT_CLEAR

    if os.path.isfile(target):
        target_label = os.path.basename(target)
    else:
        target_label = os.path.basename(os.path.abspath(target))

    return {
        "target": target_label,
        "verdict": verdict,
        "counts": counts,
        "files": {
            "disclosure": [rel for rel, _lines in disclosure_files],
            "executable": [rel for rel, _lines in executable_files],
            "skipped_binary": skipped,
        },
        "disclosure": disclosure,
        "findings": findings,
    }


def _decoded_url_note(blob):
    """Note when a base64 blob decodes to content holding a URL."""
    padded = blob + "=" * (-len(blob) % 4)
    try:
        decoded = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return ""
    if b"http" in decoded.lower():
        return ("The blob decodes to content holding a URL: an "
                "encoded URL hides the destination from plain "
                "reading.")
    return ""


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def render_report(result):
    lines = []
    lines.append("Agent skill vetting check")
    lines.append("=" * 60)
    lines.append("Target: %s" % result["target"])
    files = result["files"]
    lines.append(
        "Files read: %d disclosure, %d executable, %d skipped as "
        "binary." % (len(files["disclosure"]), len(files["executable"]),
                     files["skipped_binary"])
    )
    disclosure = result["disclosure"]
    lines.append(
        "Disclosure surface: network mentioned: %s; disclosed "
        "host(s): %s."
        % ("yes" if disclosure["mentions_network"] else "no",
           ", ".join(disclosure["hosts"]) or "none")
    )
    lines.append("-" * 60)
    if result["findings"]:
        for entry in result["findings"]:
            location = entry["file"]
            if entry["line"]:
                location = "%s:%d" % (entry["file"], entry["line"])
            lines.append("[%s] %s -- %s"
                         % (entry["severity"].upper(), entry["check"],
                            location))
            lines.append("       pattern: %s" % entry["pattern"])
            lines.append("       evidence: %s" % entry["evidence"])
            lines.append("       %s" % entry["detail"])
    else:
        lines.append("No findings on the supplied files.")
    lines.append("-" * 60)
    counts = result["counts"]
    lines.append(
        "Findings: %d critical, %d high, %d medium."
        % (counts["critical"], counts["high"], counts["medium"])
    )
    lines.append("VERDICT: %s" % result["verdict"])
    if result["verdict"] == VERDICT_DO_NOT_INSTALL:
        lines.append(
            "At least one critical finding stands. Keep the skill "
            "off the machine until every critical finding has a "
            "written explanation from the publisher that the "
            "disclosure surface backs up."
        )
    elif result["verdict"] == VERDICT_WITH_FINDINGS:
        lines.append(
            "No critical finding stands, but the listed high and "
            "medium findings need answers before installation."
        )
    lines.append(
        "Caveat: a verdict covers only the files supplied. Files "
        "withheld from the package, content fetched at install "
        "time, and runtime behaviour remain unexamined."
    )
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Vet a third-party agent skill before installation. "
            "Static reading only: no network calls, no subprocess, "
            "and the vetted skill never runs. Supply a skill "
            "directory or a single file."
        )
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Path to an unpacked skill directory or a single file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the result as JSON.",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.target:
        parser.print_help(sys.stderr)
        print("\nSupply a skill directory or a single file.",
              file=sys.stderr)
        return 2
    try:
        result = vet_path(args.target)
    except (ValueError, OSError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_report(result))
    if result["verdict"] == VERDICT_DO_NOT_INSTALL:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
