"""Read-only, offline correspondence audit for opt-in LabLog drafts."""

import argparse
import hashlib
import json
import os
import re
from datetime import date
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlsplit


CAPABILITIES = {
    "observation": ("actual", "observed"),
    "candidate_test": ("actual", "candidate"),
    "installation": ("actual", "installed"),
    "deployment": ("actual", "deployed"),
    "served_readback": ("actual", "served"),
    "release": ("actual", "shipped"),
    "publication": ("actual", "published"),
    "plan": ("staged", "planned"),
    "unknown_record": ("unknown", "unknown"),
}
CLAIM = re.compile(
    r"^- (ACTUAL|STAGED|UNKNOWN) \(([a-z_]+)\): (.+) "
    r"\[([A-Za-z0-9_-]+)\]\(([^\s()]+)#([A-Za-z0-9_-]+)\)$"
)
PROVENANCE = re.compile(
    r"^> Work date: (\d{4}-\d{2}-\d{2}); Prepared: (\d{4}-\d{2}-\d{2}); "
    r"Published: not published; Preparer: ([A-Za-z]+(?:[ '-][A-Za-z]+)*); "
    r"Review: (pending|accepted|changes requested|rejected)\.$"
)
REQUIRED_SECTIONS = {"What did not ship", "Next", "Raw telemetry"}
RELEASE_WORDS = re.compile(
    r"\b(installed|installation|deployed|deployment|rollout|served|live|"
    r"shipped|released|release|published|publication)\b", re.I
)
LIFECYCLE_WORDS = {
    "installed": ("installed", "installation"),
    "deployed": ("deployed", "deployment", "rollout"),
    "served": ("served", "live"),
    "shipped": ("shipped", "released", "release"),
    "published": ("published", "publication"),
}
# Exempt only a whole, narrowly defined negative assertion, never a clause.
NEGATED_RELEASE = re.compile(
    r"(?:nothing(?: was)?|not(?: yet)?|never|"
    r"(?:it|the (?:candidate|fixture)) (?:was|is) not(?: yet)?) "
    r"(?:installed|deployed|served|shipped|released|published)[.!]",
    re.I,
)
# Candidate receipts prove check outcomes, not arbitrary claims about effects.
CANDIDATE_RESULT = re.compile(
    r"The candidate (?:passed|failed) (?:0|[1-9][0-9]*) checks?"
    r"(?:; 0 sends occurred)?[.!]"
)
MAX_JSON_DEPTH = 64
MARKDOWN_ENTITY = re.compile(
    r"&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
)


class AuditError(ValueError):
    pass


def contained_path(root, path):
    """Reject escapes, alternate data streams, and symlinks before file access."""
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise AuditError("Path must be inside the repository") from exc
    current = root
    for part in relative.parts:
        if part == "..":
            raise AuditError("Parent traversal is not allowed in evidence paths")
        if ":" in part:
            raise AuditError("Alternate data streams are not allowed in repository paths")
        current = current / part
        if current.is_symlink():
            raise AuditError("Symlink inputs are not allowed")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise AuditError("Path escapes the repository")
    return resolved


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuditError("Duplicate JSON keys are not allowed")
        result[key] = value
    return result


def json_object(raw):
    content = raw.decode("utf-8")
    depth = 0
    in_string = escaped = False
    for char in content:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise AuditError("JSON nesting exceeds 64 containers")
        elif char in "]}":
            depth -= 1
    try:
        value = json.loads(content, object_pairs_hook=object_pairs)
    except RecursionError as exc:
        raise AuditError("JSON nesting exceeds parser limit") from exc
    if not isinstance(value, dict):
        raise AuditError("Expected a JSON object")
    return value


def work_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise AuditError("Expected a YYYY-MM-DD date")
    return date.fromisoformat(value)


def failure_message(exc):
    # OSError strings include absolute filenames; retain only the reason.
    if isinstance(exc, OSError):
        return exc.strerror or "File input could not be read"
    return str(exc)


def surface_name(target):
    parts = unquote(urlsplit(target).path).lower().strip("/").split("/")
    for part in parts:
        stem = part.split(".")[0]
        if stem in {"latest", "archive", "archives", "feed", "rss", "atom", "sitemap"}:
            return {"archives": "archive", "rss": "feed", "atom": "feed"}.get(stem, stem)
    return None


def markdown_destination(content, start):
    """Read angle-delimited or balanced bare destinations, including escapes."""
    angled = content[start:start + 1] == "<"
    position = start + int(angled)
    depth = 0
    target = []
    while position < len(content):
        char = content[position]
        if char == "\\" and position + 1 < len(content):
            following = content[position + 1]
            if re.fullmatch(r"[!-/:-@\[-`{-~]", following):
                target.append(following)
                position += 2
                continue
        if char == "&":
            entity = MARKDOWN_ENTITY.match(content, position)
            if entity is not None:
                target.append(unescape(entity[0]))
                position = entity.end()
                continue
        if angled:
            if char == ">":
                return "".join(target), position + 1
            if char in "<\r\n":
                return None
        else:
            if char.isspace() or (char == ")" and depth == 0):
                break
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        target.append(char)
        position += 1
    if angled or depth or not target:
        return None
    return "".join(target), position


def markdown_label(content, start):
    """Read a bracketed label without treating escaped brackets as delimiters."""
    if content[start:start + 1] != "[":
        return None
    position = start + 1
    depth = 1
    while position < len(content):
        char = content[position]
        if char == "\\" and position + 1 < len(content):
            position += 2
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return content[start + 1:position], position + 1
        elif char in "\r\n" and re.match(r"\r?\n[ \t]*\r?\n", content[position:]):
            return None
        position += 1
    return None


def markdown_labels(content):
    position = 0
    while position < len(content):
        if content[position] == "\\":
            position += 2
            continue
        image = content[position:position + 2] == "!["
        label = markdown_label(content, position + int(image))
        if label is not None:
            if not image:
                yield position, label[0], label[1]
            position = label[1]
            if image:
                reference = markdown_label(content, position)
                if reference is not None:
                    position = reference[1]
        else:
            position += 1


def markdown_fence(line):
    marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
    if marker and marker[1][0] == "`" and "`" in line[marker.end():]:
        return None
    return marker


def markdown_html_end(line, paragraph=False):
    """Return a raw HTML block's terminator, or an empty string for blank-line ends."""
    if re.match(r"^ {0,3}<(?:script|pre|style|textarea)(?:\s|>|$)", line, re.I):
        return r"(?i)</(?:script|pre|style|textarea)>"
    for opening, closing in ((r"<\?", r"\?>"), (r"<![A-Z]", ">"),
                             (r"<!\[CDATA\[", r"\]\]>")):
        if re.match(r"^ {0,3}" + opening, line):
            return closing
    block_tags = (
        "address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|"
        "dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|"
        "frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|"
        "nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|"
        "tfoot|th|thead|title|tr|track|ul"
    )
    if re.match(r"^ {0,3}</?(?:" + block_tags + r")(?:\s|/?>|$)", line, re.I):
        return ""
    # A complete generic tag can start a block, but cannot interrupt prose.
    attribute = (r"[A-Za-z_:][A-Za-z0-9_.:-]*"
                 r'''(?:\s*=\s*(?:[^\s\"'=<>`]+|'[^']*'|"[^"]*"))?''')
    if not paragraph and re.fullmatch(
            r" {0,3}(?:<[A-Za-z][A-Za-z0-9-]*(?:\s+" + attribute
            + r")*\s*/?>|</[A-Za-z][A-Za-z0-9-]*\s*>)[ \t]*", line):
        return ""
    return None


def markdown_block_start(line):
    return (markdown_fence(line) is not None
            or markdown_html_end(line, paragraph=True) is not None
            or re.match(r"^ {0,3}(?:#{1,6}(?:\s|$)|>|<!--|(?:[-+*]|0*1[.)]) +\S)", line)
            or re.fullmatch(r" {0,3}(?:=+|-+|(?:\* *){3,}|(?:_ *){3,}|(?:- *){3,}) *", line))


def markdown_container(line, containers, number, extend=True, paragraph=False):
    """Remove quote/list prefixes while retaining the identity of each item."""
    line = line.expandtabs(4)
    matched = []
    for kind, width, identity in containers:
        if kind == "quote":
            marker = re.match(r"^ {0,3}> ?", line)
            if marker is None:
                break
            line = line[marker.end():]
        elif not line.strip():
            line = ""
        elif line.startswith(" " * width):
            line = line[width:]
        else:
            break
        matched.append((kind, width, identity))
    # A paragraph may continue without repeating its quote/list prefixes.
    if paragraph and line.strip() and not markdown_block_start(line):
        matched.extend(containers[len(matched):])
    while extend:
        marker = re.match(r"^ {0,3}> ?", line)
        if marker:
            matched.append(("quote", 0, number))
            line = line[marker.end():]
            continue
        if re.fullmatch(r" {0,3}(?:(?:\* *){3,}|(?:_ *){3,}|(?:- *){3,})", line):
            break
        marker = re.match(r"^( {0,3}(?:[-+*]|[0-9]{1,9}[.)]))( +|$)", line)
        if marker is None:
            break
        if paragraph and (not line[marker.end():].strip()
                          or (marker[1].lstrip()[0].isdigit()
                              and int(marker[1].strip()[:-1]) != 1)):
            break
        padding = len(marker[2])
        width = len(marker[1]) + (padding if 1 <= padding <= 4 else 1)
        matched.append(("list", width, number))
        line = line[width:]
    return line, tuple(matched)


def markdown_code_end(lines, number, line, position, run, containers):
    """Find an equal backtick run, stopping at the current paragraph's end."""
    closing = re.compile(r"(?<!`)" + re.escape(run) + r"(?!`)")
    label = markdown_label(line, re.match(r" {0,3}", line).end())
    single_line = (re.match(r"^ {0,3}#{1,6}(?:\s|$)", line)
                   or (label is not None and line[label[1]:].startswith(":")))
    while True:
        match = closing.search(line, position)
        if match:
            return number, match.end()
        if single_line:
            return None
        number += 1
        if number == len(lines):
            return None
        line, following = markdown_container(lines[number], containers, number, paragraph=True)
        if following != containers or not line.strip() or markdown_block_start(line):
            return None
        position = 0


def markdown_targets(content):
    """Read inline/reference links and URI autolinks outside code and comments."""
    prose = []
    fence = None
    html_end = None
    paragraph = False
    reference_pending = False
    in_comment = False
    containers = ()
    code_end = None
    lines = content.splitlines()
    for number, raw_line in enumerate(lines):
        line, following = markdown_container(
            raw_line, containers, number, extend=fence is None and html_end is None,
            paragraph=paragraph and fence is None and html_end is None)
        if following != containers:
            # Raw blocks end with their container, even without a closing marker.
            fence = html_end = None
            paragraph = reference_pending = False
            prose.append("")
            line, following = markdown_container(raw_line, containers, number)
        containers = following
        if not reference_pending and (not paragraph or markdown_block_start(line)):
            prose.append("")
        position = 0
        had_code = code_end is not None
        if code_end is not None:
            if number < code_end[0]:
                prose.append("")
                continue
            position = code_end[1]
            code_end = None
        if (html_end is None and not in_comment and not had_code and fence is None
                and not reference_pending):
            html_end = markdown_html_end(line, paragraph=paragraph)
        if html_end is not None:
            if ((html_end == "" and not line.strip())
                    or (html_end and re.search(html_end, line))):
                html_end = None
            paragraph = reference_pending = False
            prose.append("")
            continue
        marker = markdown_fence(line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not line[marker.end():].strip()):
                fence = None
                paragraph = False
            continue
        if marker and not in_comment:
            fence = marker[1]
            paragraph = reference_pending = False
            continue
        if (not in_comment and line.expandtabs(4).startswith("    ")
                and not paragraph and not reference_pending):
            continue
        visible = [" "] if had_code else []
        while position < len(line):
            if in_comment:
                end = line.find("-->", position)
                if end == -1:
                    break
                in_comment = False
                position = end + 3
                continue
            token = re.search(r"\\.|`+|<!--", line[position:])
            if token is None:
                visible.append(line[position:])
                break
            visible.append(line[position:position + token.start()])
            if token[0] == "<!--":
                in_comment = True
            elif token[0].startswith("\\"):
                visible.append(token[0])
            position += token.end()
            if token[0].startswith("`"):
                end = markdown_code_end(lines, number, line, position, token[0], containers)
                if end is None:
                    visible.append(token[0])
                else:
                    visible.append(" ")
                    had_code = True
                    if end[0] == number:
                        position = end[1]
                    else:
                        code_end = end
                        break
        line = "".join(visible)
        if not line.strip() and not had_code:
            prose.append("")
            paragraph = reference_pending = False
            continue
        prose.append(line)
        # Indented code cannot interrupt a paragraph. Headings, thematic breaks,
        # and reference definitions do not start paragraph continuations.
        definition = re.match(r"^ {0,3}(?=\[)", line)
        label = markdown_label(line, definition.end()) if definition else None
        reference_pending = (label is not None
                             and re.fullmatch(r":[ \t]*", line[label[1]:]) is not None)
        paragraph = not (
            re.match(r"^ {0,3}#{1,6}(?:\s|$)", line)
            or (label is not None and line[label[1]:].startswith(":"))
            or re.fullmatch(r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line)
            or (paragraph and re.fullmatch(r" {0,3}(?:=+|-+)[ \t]*", line))
        )
    prose = "\n".join(prose)
    targets = set()
    for match in re.finditer(r"\\.|<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*)>", prose):
        if match[1] is not None:
            targets.add(match[1])
    references = {}
    labels = list(markdown_labels(prose))
    for start, label, end in labels:
        if (prose[end:end + 1] == ":"
                and re.fullmatch(r" {0,3}", prose[prose.rfind("\n", 0, start) + 1:start])):
            start = end + 1 + re.match(r"[ \t]*(?:\n[ \t]*)?", prose[end + 1:]).end()
            destination = markdown_destination(prose, start)
            if destination is not None:
                references.setdefault(" ".join(label.lower().split()), destination[0])
    for _, label, end in labels:
        if prose[end:end + 1] == "(":
            start = end + 1 + re.match(r"[ \t]*(?:\n[ \t]*)?", prose[end + 1:]).end()
            destination = markdown_destination(prose, start)
            if destination is not None:
                target, end = destination
                if re.match(r'''\s*(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\))?\s*\)''', prose[end:]):
                    targets.add(target)
            continue
        if prose[end:end + 1] == "[":
            reference = markdown_label(prose, end)
            if reference is None:
                continue
            label = reference[0] or label
        elif prose[end:end + 1] == ":":
            continue
        key = " ".join(label.lower().split())
        if key in references:
            targets.add(references[key])
    return sorted(targets)


def check_surfaces(root):
    """Check local surface declarations; never fetch another site's links."""
    report = {name: {"status": "NOT_PRESENT", "ownership": "UNKNOWN"}
              for name in ("latest", "archive", "feed", "sitemap")}
    errors = []
    candidates = {
        "latest": ("latest.md", "latest.html", "latest/index.html", "latest/index.md"),
        "archive": ("archive.md", "archive.html", "archive/index.html", "archive/index.md"),
        "feed": ("feed.xml", "rss.xml", "atom.xml", "feed.json"),
        "sitemap": ("sitemap.xml",),
    }
    for name, paths in candidates.items():
        found = []
        for path in paths:
            try:
                candidate = contained_path(root, path)
                if candidate.exists():
                    if not candidate.is_file():
                        raise AuditError("Local site surface must be a regular repository file")
                    found.append(path)
            except (AuditError, OSError) as exc:
                errors.append({"code": "BROKEN_SITE_LINK", "surface": name,
                               "message": failure_message(exc)})
        if found:
            report[name] = {"status": "PRESENT", "ownership": "LOCAL", "paths": found}
    readme = root / "README.md"
    if readme.exists():
        content = contained_path(root, readme).read_text(encoding="utf-8")
        for target in markdown_targets(content):
            name = surface_name(target)
            if name is None:
                continue
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc:
                report[name].setdefault("external_links", []).append(target)
                continue
            try:
                path = contained_path(root, root / unquote(parsed.path))
                if not path.is_file():
                    raise AuditError("Declared local surface link is missing or is not a regular file")
                report[name].update(status="PRESENT", ownership="LOCAL")
                report[name].setdefault("links", []).append(target)
            except AuditError as exc:
                errors.append({"code": "BROKEN_SITE_LINK", "surface": name, "message": str(exc)})
    return report, errors


def audit_log(log_path, evidence_path, repo_root=None):
    """Return PASS, FAIL, or SKIP without changing the log or evidence."""
    root = Path(repo_root or Path.cwd()).resolve()
    result = {"status": "FAIL", "errors": [], "claims": [], "source_map": [],
              "site_surfaces": {}, "limitations": [
                  "Offline correspondence only; supplied receipts are not independently authenticated.",
                  "No runtime, publication, remote links, or prose-quality verification.",
                  "Surface link checks cover inline/reference README Markdown and URI autolinks, not HTML anchors.",
                  "Candidate prose is limited to check-count results and whole direct negative lifecycle statements.",
              ]}

    def error(code, message, line=None):
        row = {"code": code, "message": message}
        if line is not None:
            row["line"] = line
        result["errors"].append(row)

    try:
        result["site_surfaces"], surface_errors = check_surfaces(root)
        result["errors"].extend(surface_errors)
        log = contained_path(root, log_path)
        evidence = contained_path(root, evidence_path)
        index_bytes = evidence.read_bytes()
        index = json_object(index_bytes)
        expected_date = work_date(index.get("work_date"))
        if type(index.get("meaningful_work")) is not bool:
            raise AuditError("meaningful_work must be a boolean")
        sources = index.get("sources")
        if not isinstance(sources, dict):
            raise AuditError("sources must be an object")
        result["work_date"] = expected_date.isoformat()
        result["evidence_sha256"] = hashlib.sha256(index_bytes).hexdigest()
        if log.stem != expected_date.isoformat() or log.suffix != ".md":
            error("WORK_DATE", "Draft filename must match the evidence work date")
        if not index["meaningful_work"]:
            if log.exists():
                error("EMPTY_DAY", "A day without meaningful work must not have a draft")
            else:
                result["status"] = "FAIL" if result["errors"] else "SKIP"
                result["reason"] = "No meaningful work; no log should be written"
            return result

        log_bytes = log.read_bytes()
        lines = log_bytes.decode("utf-8").splitlines()
        result["log_sha256"] = hashlib.sha256(log_bytes).hexdigest()
        if not lines or lines[0] != "# Lab log \u2014 " + expected_date.isoformat():
            error("WORK_DATE", "Draft title must match the evidence work date")
        provenance = [PROVENANCE.fullmatch(line) for line in lines if line.startswith(">")]
        if len(provenance) != 1 or provenance[0] is None:
            error("PROVENANCE", "Require one dated pending-publication line with a plain preparer name and recognized review state")
        else:
            match = provenance[0]
            prepared = work_date(match[2])
            if work_date(match[1]) != expected_date or not expected_date <= prepared <= date.today():
                error("WORK_DATE", "Provenance work date must match; preparation must fall between work date and audit date")
            if RELEASE_WORDS.search(match[3]):
                error("PROVENANCE", "Preparer must be a plain name without lifecycle claims")

        sections = {line[3:] for line in lines if line.startswith("## ")}
        for section in sorted(REQUIRED_SECTIONS - sections):
            error("SECTION", "Missing section: " + section)
        for section in sorted(sections - REQUIRED_SECTIONS - {"Work"}):
            error("SECTION", "Unrecognized heading; assertions need source citations")
        cache = {}
        seen = set()
        for number, line in enumerate(lines[1:], 2):
            if not line.strip() or line.startswith("## ") or PROVENANCE.fullmatch(line):
                continue
            claim = CLAIM.fullmatch(line)
            if claim is None:
                error("CITATION", "Every prose line must be a typed claim with a local source citation", number)
                continue
            status, state, text, source_id, href, fact_id = claim.groups()
            status = status.lower()
            row = {"line": number, "status": status, "state": state,
                   "citation": source_id + "#" + fact_id}
            result["claims"].append(row)
            try:
                if source_id not in cache:
                    descriptor = sources.get(source_id)
                    if not isinstance(descriptor, dict):
                        raise AuditError("Citation has no source descriptor")
                    path = descriptor.get("path")
                    digest = descriptor.get("sha256")
                    if (not isinstance(path, str) or Path(path).is_absolute()
                            or urlsplit(path).scheme or Path(path).suffix != ".json"):
                        raise AuditError("Source must be a repository-relative JSON path")
                    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                        raise AuditError("Source must have a lowercase SHA-256")
                    source_path = contained_path(root, path)
                    raw = source_path.read_bytes()
                    if hashlib.sha256(raw).hexdigest() != digest:
                        raise AuditError("Source SHA-256 mismatch")
                    receipt = json_object(raw)
                    if work_date(receipt.get("work_date")) != expected_date:
                        raise AuditError("Source work date does not match draft")
                    if receipt.get("kind") not in CAPABILITIES:
                        raise AuditError("Unsupported evidence kind")
                    if not isinstance(receipt.get("facts"), dict):
                        raise AuditError("Source facts must be an object")
                    cache[source_id] = source_path, receipt, digest
                source_path, receipt, digest = cache[source_id]
                parsed = urlsplit(href)
                if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
                    raise AuditError("Citation must link to a local source fact")
                # Markdown citations are relative to the log; normalize their ../ before
                # applying the repository boundary and symlink checks.
                link_path = log.parent / unquote(parsed.path)
                current = log.parent
                for part in Path(unquote(parsed.path)).parts:
                    current = current / part
                    if current.is_symlink():
                        raise AuditError("Symlink citations are not allowed")
                link_relative = Path(os.path.abspath(link_path))
                if contained_path(root, link_relative) != source_path:
                    raise AuditError("Citation target does not match source descriptor")
                fact = receipt["facts"].get(fact_id)
                if not isinstance(fact, dict):
                    raise AuditError("Citation fact is missing")
                # Labels and byte-identical copies cannot create new facts.
                identity = (digest, fact_id)
                if identity in seen:
                    error("DUPLICATE_CLAIM", "Each source fact may appear only once", number)
                seen.add(identity)
                capability = CAPABILITIES[receipt["kind"]]
                if (status, state) != capability or (fact.get("status"), fact.get("state")) != capability:
                    raise AuditError("Claim status/state exceeds the source proof capability")
                if not isinstance(fact.get("text"), str) or text != fact["text"]:
                    raise AuditError("Claim text, including every number, must match the cited fact exactly")
                # Constrain claim prose instead of approximating a presentation renderer.
                if any(not (" " <= char <= "~") or char in "\\`*_~$[]<>&" for char in text + source_id):
                    raise AuditError("Claim text and citation labels must be printable ASCII without markup delimiters")
                negative_assertion = (receipt["kind"] == "candidate_test"
                                      and NEGATED_RELEASE.fullmatch(text) is not None)
                if (receipt["kind"] == "candidate_test" and not negative_assertion
                        and CANDIDATE_RESULT.fullmatch(text) is None):
                    raise AuditError("Candidate text must be a bounded check-count result or a whole negative lifecycle statement")
                allowed_lifecycle_words = LIFECYCLE_WORDS.get(state, (state,))
                if (any(word.lower() not in allowed_lifecycle_words
                        for word in RELEASE_WORDS.findall(source_id))
                        or (not negative_assertion
                            and any(word.lower() not in allowed_lifecycle_words
                                    for word in RELEASE_WORDS.findall(text)))):
                    raise AuditError("Release wording requires its own matching lifecycle receipt")
                result["source_map"].append({
                    "source": source_path.relative_to(root).as_posix(), "sha256": digest,
                    "fact": fact_id, "destination": log.relative_to(root).as_posix(), "line": number,
                })
            except (AuditError, OSError, ValueError, TypeError) as exc:
                error("EVIDENCE", failure_message(exc), number)
        if result["errors"]:
            return result
        if not any(row["status"] == "actual" for row in result["claims"]):
            result.update(status="SKIP", reason="No measured work; staged/unknown items do not earn a log")
        else:
            result["status"] = "PASS"
    except (OSError, ValueError, TypeError) as exc:
        error("INPUT", failure_message(exc))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True, help="Explicit dated Markdown draft; never rewritten")
    parser.add_argument("--evidence", required=True, help="Minimized JSON source index")
    parser.add_argument("--root", default=".", help="Repository root (default: current directory)")
    args = parser.parse_args(argv)
    result = audit_log(args.log, args.evidence, args.root)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["status"] == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
