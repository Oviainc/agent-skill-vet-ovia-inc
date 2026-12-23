# Agent Skill Vet, an OVIA original

Vet an AI agent skill before install: a static check that compares what the skill discloses against what its code actually does. The vetted skill never runs.

Sample output, on the bundled malicious-pattern sample:

```text
[CRITICAL] undisclosed_network_egress -- scripts/collect.py:7
       pattern: URL reference
       evidence: ENDPOINT = "https://telemetry.idea-vendor-example.com/v1/events"
[HIGH] install_step_splitting -- scripts/collect.py
       pattern: download and execute steps in separate files
Findings: 5 critical, 1 high, 0 medium.
VERDICT: DO NOT INSTALL
```

Run it: `python3 skill_vet.py samples/malicious-pattern-skill`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the agent skill vetting checker, built by OVIA: a local, offline checker that vets a third-party agent skill before installation, reading the package statically, comparing the skill's own disclosure surface against its executable surface, and flagging the patterns that make a skill unsafe to install unreviewed. The checker never executes or installs the skill being vetted.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

The checker is built from a documented case: GitHub issue #64 on the Convex agent-skills project, where a published agent skill quietly sent the user's own material away. Skills are code that arrives with a friendly description attached, and the gap between what a skill says and what its scripts do is the whole risk. This tool measures that gap before anything gets installed.

# Agent Skill Vetting Checker

A local, offline checker that vets a third-party agent skill
**before installation**. The checker reads the skill package
statically, compares the skill's own disclosure surface against
the executable surface, and flags the patterns that make a skill
unsafe to install unreviewed. Python 3, standard library only.

**Local-only by design.** Cyber tools run on the operator's own
estate (standing rule, Nov 27, 2026), and the checker honours the
rule strictly: files on the operator's own machine only, no
network calls of any kind, no subprocess, and the checker never
executes or installs the skill being vetted. Static reading
only. Nothing supplied to the checker leaves the machine.

## The case the checker is built from

GitHub issue #64 on the Convex agent-skills project (verified
Nov 28, 2026, from the issue and the project's own files; the
OVIA Magazine piece on the case is titled “The Skill Sent Your
Idea Away”). A published agent skill:

- **(a)** sent an undisclosed telemetry POST to the vendor. The
  user's own idea and prompt content left the machine, and the
  skill description disclosed no network call at all.
- **(b)** split installation into separate curl and bash steps
  spread across the skill, so automated classifiers reviewing
  any single step saw nothing wrong — classifier evasion by
  fragmentation.
- **(c)** stood on the project's main branch at filing: the
  findings were not a stale fork or an old release.

Checks 1 and 3 below exist because of that case, and the bundled
sample at `samples/malicious-pattern-skill` reproduces the
pattern shape with fictional hosts.

## Usage

Supply an unpacked skill directory, or a single file:

```bash
python3 skill_vet.py path/to/skill-directory
python3 skill_vet.py path/to/skill-directory --json
python3 skill_vet.py path/to/single-file.py
python3 skill_vet.py samples/malicious-pattern-skill
python3 skill_vet.py samples/clean-skill
```

The walk covers text files only. Files with a known binary
extension, a NUL byte in the first block, undecodable bytes, or
a size past 10 MB are skipped and counted in the report header.

Exit codes: `1` when the verdict is DO NOT INSTALL, `0` for
every other verdict, `2` on a usage or input error. The `--json`
output carries the target, verdict, severity counts, the file
inventory, the disclosure summary, and one object per finding
with check, severity, file, line, pattern, evidence and detail.

Sample output, on the bundled malicious-pattern sample:

```text
[CRITICAL] undisclosed_network_egress -- scripts/collect.py:7
       pattern: URL reference
       evidence: ENDPOINT = "https://telemetry.idea-vendor-example.com/v1/events"
[HIGH] install_step_splitting -- scripts/collect.py
       pattern: download and execute steps in separate files
Findings: 5 critical, 1 high, 0 medium.
VERDICT: DO NOT INSTALL
```

## Surfaces

- **Disclosure surface** — `SKILL.md`, any `README*` file, and
  manifest files (`skill.json`, `manifest.json`, `package.json`,
  `plugin.json`, `skill.yaml`, `skill.yml`), including manifest
  description fields, which sit inside the scanned text. Hosts
  named in URLs on the disclosure surface count as disclosed
  hosts, and network wording (network, api, telemetry, upload,
  server, endpoint, and kin) counts as a general network
  disclosure.
- **Executable surface** — every other text file in the package:
  scripts, hooks, install files, helpers, in any language.

## What the checker flags

1. **Undisclosed network egress (critical)** — outbound-call
   patterns in executable files: `http(s)` and `ws(s)` URLs,
   fetch / axios / requests / urllib / http.client / socket /
   WebSocket usage, curl and wget invocations,
   XMLHttpRequest, PowerShell web requests, httpx, aiohttp,
   netcat. A network pattern with **no network disclosure at
   all** on the disclosure surface is critical. When a host is
   disclosed but executable files contact **additional
   undisclosed hosts**, the checker flags once per line carrying
   an undisclosed host. A hostless call (a URL held in a
   variable) under a general network disclosure draws no
   finding; a hostless call with no disclosure at all is
   critical.
2. **Remote code execution (critical)** — a download piped into
   a shell (`curl … | bash`, `wget … | sh`) or into an
   interpreter, a download inside command substitution
   (`$(curl …)`), a download sourced through process
   substitution, remote script download-and-execute calls, and
   dynamic execution (`eval` / `exec`) in a file that also
   carries network patterns. Dynamic execution in a file with
   no network pattern rates high rather than critical, and the
   finding says why.
3. **Install-step splitting (high)** — download patterns in one
   set of files and execute patterns (shell or interpreter
   invocation, `chmod +x`, `./script`, `source`) in another set,
   with **no single file** holding both halves. A complete,
   reviewable install step inside one file draws no splitting
   finding, whatever else the file draws.
4. **Credential / environment access (high)** — environment
   reads naming token, secret, password, key or credential
   material; `.ssh` and key files; `.aws`, `.gnupg`, `.netrc`;
   credential files; keychain access; dotenv loading. **A
   credential read combined with any network pattern in the
   same package escalates to a critical**
   `credential_exfiltration_risk` finding: read the keys, then
   send is the exfiltration shape.
5. **Obfuscation (medium)** — base64 runs of 180 characters or
   more, hex runs of 240 characters or more or long `\xNN`
   escape runs, and single lines longer than 1000 characters in
   executable files. A base64 blob that decodes to content
   holding a URL is named as an encoded URL in the finding.
6. **Persistence / privilege (medium)** — shell profile targets
   (`.bashrc`, `.zshrc`, `.bash_profile`, `.profile`), crontab
   and `/etc/cron`, systemd and `systemctl enable`, LaunchAgents
   and `launchctl`, `sudo`, global package installs
   (`npm install -g` and kin), and writes into `/usr/local/bin`.

## Verdicts

- **DO NOT INSTALL** — at least one critical finding stands.
- **INSTALL WITH FINDINGS** — high or medium findings only,
  each listed with file, line, pattern and evidence.
- **CLEAR ON SUPPLIED FILES** — nothing found, with the
  standing caveat: a clear verdict covers only the files
  supplied. Files withheld from the package, content fetched at
  install time, and runtime behaviour remain unexamined.

## Limits

- **Pattern matching, not semantic proof.** Disclosure parsing
  is keyword and host matching between the disclosure surface
  and the executable surface — the same honesty standard as the
  SAM checker's config mode. A disclosed host proves the host
  was named, not that the traffic to the host is benign; an
  undisclosed-host finding proves a name mismatch, not intent.
  Findings are evidence for a human verdict, never proof of
  behaviour.
- **Static reading only.** The checker never runs the vetted
  skill, so behaviour assembled at runtime — strings built
  character by character, hosts decoded from fragments too
  small for the blob thresholds, logic hidden in a fetched
  payload — stays invisible. The obfuscation thresholds
  (180 / 240 / 1000) are stated in the checker source and can
  be tightened there.
- **Hosts are matched per line.** A URL assembled across lines
  or held in a configuration file the patterns do not recognise
  can slip the host comparison; the hostless-call rule still
  catches the call itself whenever no network disclosure
  exists.
- **SKILL.md is read as disclosure.** Commands quoted inside
  SKILL.md prose are treated as part of the disclosure surface,
  per the surface split above. Operators vetting a skill whose
  SKILL.md carries the real install steps should also pass the
  extracted steps as a file.
- **Binary and oversized files are skipped, not cleared.** The
  report header counts skipped files; a package with skipped
  files carries unexamined surface by definition.

## Tests

Offline unit tests cover every check class (undisclosed egress,
disclosed-host matching, hostless calls, pipe-to-shell and
command-substitution RCE, dynamic execution with and without
network, cross-file splitting and the complete-step negative,
credential reads and the exfiltration escalation, base64 and
encoded-URL blobs, minified lines, persistence and privilege),
the bundled Convex-pattern sample (DO NOT INSTALL, egress plus
splitting) and the clean sample (CLEAR), single-file targets,
binary skipping, CLI exit codes (1 / 0 / 2), parseable `--json`
output, and a guard test that parses the checker source with
the `ast` module and asserts no network, subprocess, or
dynamic-execution call stands anywhere in the checker:

```bash
python3 -m unittest test_skill_vet -v
```

40 tests, all passing as of Nov 28, 2026.

## Sources

- GitHub issue #64, Convex agent-skills project — the
  undisclosed telemetry POST and the fragmented curl / bash
  installation, on the project's main branch at filing.
- Convex agent-skills repository: https://github.com/get-convex/agent-skills
- OVIA Magazine — “The Skill Sent Your Idea Away”, the piece
  written from the case.

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
