"""Read-only, offline correspondence audit for opt-in LabLog drafts."""

import argparse
import hashlib
import html
import json
import os
import re
from datetime import date
from html.entities import html5 as HTML5_CHARACTER_REFERENCES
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
RELEASE_WORDS = re.compile(r"\b(installed|deployed|served|shipped|published)\b", re.I)
# Exempt only a whole, narrowly defined negative assertion, never a clause.
NEGATED_RELEASE = re.compile(
    r"(?:nothing(?: was)?|not(?: yet)?|never|"
    r"(?:it|the (?:candidate|fixture)) (?:was|is) not(?: yet)?) "
    r"(?:installed|deployed|served|shipped|published)[.!]",
    re.I,
)
MAX_JSON_DEPTH = 64
CHARACTER_REFERENCE = re.compile(
    r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
)


class AuditError(ValueError):
    pass


def contained_path(root, path):
    """Reject escapes and symlinks before opening an explicitly named file."""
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


def decode_character_reference(value):
    """Decode one exact CommonMark character reference."""
    if value.startswith("&#"):
        return html.unescape(value)
    return HTML5_CHARACTER_REFERENCES.get(value[1:], value)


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
        reference = CHARACTER_REFERENCE.match(content, position)
        if reference is not None:
            target.append(decode_character_reference(reference.group()))
            position = reference.end()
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
        elif char in "\r\n":
            following = position + 1
            if char == "\r" and content[following:following + 1] == "\n":
                following += 1
            if re.match(r"[ \t]*(?:\r?\n|$)", content[following:]):
                return None
        position += 1
    return None


def markdown_labels(content):
    position = 0
    while position < len(content):
        if content[position] == "\\":
            position += 2
            continue
        label = markdown_label(content, position)
        if label is not None:
            yield position, label[0], label[1]
            position += 1
        else:
            position += 1


def markdown_without_code_spans(content):
    """Mask CommonMark backtick spans while retaining line structure."""
    masked = list(content)
    protected = {}
    position = 0
    while position < len(content):
        if position in protected:
            position = protected[position]
            continue
        if content[position] == "\\" and position + 1 < len(content):
            if re.fullmatch(r"[!-/:-@\[-`{-~]", content[position + 1]):
                position += 2
                continue
        if content[position] == "[":
            label = markdown_label(content, position)
            if label is not None and content[label[1]:label[1] + 1] == "(":
                start = markdown_link_space(content, label[1] + 1)
                destination = markdown_destination(content, start)
                if destination is not None:
                    link_end = markdown_inline_link_end(content, destination[1])
                    if link_end is not None:
                        protected[start] = link_end
            elif (label is not None and content[label[1]:label[1] + 1] == ":"
                  and re.fullmatch(
                      r" {0,3}", content[content.rfind("\n", 0, position) + 1:position]
                  )):
                start = label[1] + 1
                while content[start:start + 1] in (" ", "\t"):
                    start += 1
                if content[start:start + 1] == "\n":
                    start += 1
                    while content[start:start + 1] in (" ", "\t"):
                        start += 1
                destination = markdown_reference_destination(content, start)
                if destination is not None:
                    protected[start] = destination[2]
        if content[position] != "`":
            position += 1
            continue
        opener = position
        while position < len(content) and content[position] == "`":
            position += 1
        width = position - opener
        candidate = position
        closer = None
        while candidate < len(content):
            if content[candidate] == "\n" and re.match(r"\n[ \t]*\n", content[candidate:]):
                break
            if content[candidate] != "`":
                candidate += 1
                continue
            end = candidate
            while end < len(content) and content[end] == "`":
                end += 1
            if end - candidate == width:
                closer = end
                break
            candidate = end
        if closer is None:
            continue
        for index in range(opener, closer):
            if masked[index] not in "\r\n":
                masked[index] = " "
        position = closer
    return "".join(masked)


def markdown_link_space(content, start):
    """Skip spaces and at most one line ending around a link destination."""
    position = start
    while content[position:position + 1] in (" ", "\t"):
        position += 1
    if content[position:position + 2] == "\r\n":
        position += 2
    elif content[position:position + 1] in ("\r", "\n"):
        position += 1
    while content[position:position + 1] in (" ", "\t"):
        position += 1
    return position


def markdown_nonblank_space(content, start):
    """Skip link whitespace, rejecting a blank line."""
    position = start
    line_endings = 0
    while position < len(content):
        if content[position] in " \t":
            position += 1
            continue
        if content[position:position + 2] == "\r\n":
            position += 2
        elif content[position] in "\r\n":
            position += 1
        else:
            break
        line_endings += 1
        if line_endings > 1:
            return None
    return position


def markdown_title(content, start):
    """Return the end of a valid quoted or parenthesized link title."""
    opener = content[start:start + 1]
    closer = {'"': '"', "'": "'", "(": ")"}.get(opener)
    if closer is None:
        return None
    position = start + 1
    while position < len(content):
        char = content[position]
        if char == "\\" and position + 1 < len(content):
            if re.fullmatch(r"[!-/:-@\[-`{-~]", content[position + 1]):
                position += 2
                continue
        if char == closer:
            return position + 1
        if opener == "(" and char == "(":
            return None
        if char in "\r\n":
            following = position + 1
            if char == "\r" and content[following:following + 1] == "\n":
                following += 1
            if re.match(r"[ \t]*(?:\r\n|[\r\n])", content[following:]):
                return None
            position = following
            continue
        position += 1
    return None


def markdown_inline_link_end(content, destination_end):
    """Return the end of a valid inline-link suffix."""
    position = markdown_nonblank_space(content, destination_end)
    if position is None:
        return None
    if content[position:position + 1] in ('"', "'", "("):
        if position == destination_end:
            return None
        position = markdown_title(content, position)
        if position is None:
            return None
        position = markdown_nonblank_space(content, position)
        if position is None:
            return None
    if content[position:position + 1] != ")":
        return None
    return position + 1


def markdown_line_remainder_is_space(content, start):
    """Check that only spaces remain before the current line ending."""
    line_end = len(content)
    for ending in ("\r", "\n"):
        candidate = content.find(ending, start)
        if candidate != -1:
            line_end = min(line_end, candidate)
    return not content[start:line_end].strip()


def markdown_reference_destination(content, start):
    """Read a definition destination only when its line has a valid remainder."""
    destination = markdown_destination(content, start)
    if destination is None:
        return None
    target, end = destination
    position = end
    while content[position:position + 1] in (" ", "\t"):
        position += 1
    separated = position > end
    if content[position:position + 2] == "\r\n":
        next_line = position + 2
    elif content[position:position + 1] in ("\r", "\n"):
        next_line = position + 1
    else:
        next_line = None
    title_on_next_line = next_line is not None
    if next_line is not None:
        position = next_line
        while content[position:position + 1] in (" ", "\t"):
            position += 1
        if content[position:position + 1] not in ('"', "'", "("):
            return target, end, end
        separated = True
    elif position == len(content):
        return target, end, end
    if not separated or content[position:position + 1] not in ('"', "'", "("):
        return None
    title_end = markdown_title(content, position)
    if title_end is None or not markdown_line_remainder_is_space(content, title_end):
        if title_on_next_line:
            return target, end, end
        return None
    return target, end, title_end


def markdown_container_content(line):
    """Remove blockquote container markers before scanning their Markdown."""
    while True:
        marker = re.match(r"^ {0,3}>[ \t]?", line)
        if marker is None:
            return line
        line = line[marker.end():]


def markdown_list_content(line, active_indent):
    """Remove an active list item's content indent, retaining nested code indent."""
    if re.fullmatch(
            r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line):
        return line, 0, False
    marker = re.match(r"^ {0,3}(?:[*+-]|\d{1,9}[.)])(?:[ \t]+|$)", line)
    if marker is not None:
        indent = len(marker.group().expandtabs(4))
        return line[marker.end():], indent, True
    if not line.strip() or not active_indent:
        return line, active_indent, False
    leading = re.match(r"[ \t]*", line).group()
    if len(leading.expandtabs(4)) < active_indent:
        return line, 0, False
    columns = 0
    position = 0
    while position < len(leading) and columns < active_indent:
        if leading[position] == "\t":
            columns += 4 - (columns % 4)
        else:
            columns += 1
        position += 1
    return line[position:], active_indent, False


def markdown_reference_title_continuation(line, label_end):
    """Return an unclosed reference-title delimiter that continues next line."""
    position = label_end + 1
    while line[position:position + 1] in (" ", "\t"):
        position += 1
    destination = markdown_destination(line, position)
    if destination is None:
        return None
    position = destination[1]
    before_space = position
    while line[position:position + 1] in (" ", "\t"):
        position += 1
    opener = line[position:position + 1]
    if position == before_space or opener not in ('"', "'", "("):
        return None
    if markdown_title(line, position) is None:
        return opener
    return None


def markdown_title_closes_line(line, opener):
    """Check a continuation line for an unescaped title closer."""
    closer = {'"': '"', "'": "'", "(": ")"}[opener]
    position = 0
    while position < len(line):
        if line[position] == "\\" and position + 1 < len(line):
            if re.fullmatch(r"[!-/:-@\[-`{-~]", line[position + 1]):
                position += 2
                continue
        if line[position] == closer:
            return True
        position += 1
    return False


def markdown_targets(content):
    """Read inline/reference links outside fenced, indented, and inline code."""
    prose = []
    fence = None
    paragraph = False
    definition_continuation = False
    title_continuation = None
    list_indent = 0
    for source_line in content.splitlines():
        line = markdown_container_content(source_line)
        line, list_indent, list_start = markdown_list_content(line, list_indent)
        continuation = definition_continuation or title_continuation is not None
        definition_continuation = False
        if title_continuation is not None:
            if not line.strip():
                prose.append("")
                title_continuation = None
            else:
                prose.append(line)
                if markdown_title_closes_line(line, title_continuation):
                    title_continuation = None
                    prose.append("")
            paragraph = False
            continue
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not line[marker.end():].strip()):
                fence = None
                paragraph = False
            continue
        if marker:
            prose.append("")
            fence = marker[1]
            continue
        if not line.strip():
            prose.append("")
            paragraph = False
            continue
        if line.expandtabs(4).startswith("    ") and not (paragraph or continuation):
            continue
        heading = re.match(r"^ {0,3}#{1,6}(?:\s|$)", line)
        if (heading or list_start) and paragraph:
            prose.append("")
            paragraph = False
        prose.append(line)
        # Indented code cannot interrupt a paragraph. Headings, thematic breaks,
        # and reference definitions do not start paragraph continuations.
        definition = re.match(r"^ {0,3}(?=\[)", line)
        label = markdown_label(line, definition.end()) if definition else None
        # A destination may follow the colon on one indented continuation line.
        definition_continuation = (
            label is not None and re.fullmatch(r":[ \t]*", line[label[1]:]) is not None
        )
        if label is not None and line[label[1]:label[1] + 1] == ":":
            title_continuation = markdown_reference_title_continuation(line, label[1])
        paragraph = not (
            continuation
            or heading
            or (label is not None and line[label[1]:].startswith(":"))
            or re.fullmatch(r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line)
            or (paragraph and re.fullmatch(r" {0,3}(?:=+|-+)[ \t]*", line))
        )
        if not paragraph and not definition_continuation and title_continuation is None:
            prose.append("")
    prose = markdown_without_code_spans("\n".join(prose))
    targets = set()
    references = {}
    labels = list(markdown_labels(prose))
    for start, label, end in labels:
        if (prose[end:end + 1] == ":"
                and re.fullmatch(r" {0,3}", prose[prose.rfind("\n", 0, start) + 1:start])):
            start = end + 1
            while prose[start:start + 1] in (" ", "\t"):
                start += 1
            if prose[start:start + 1] == "\n":
                start += 1
                while prose[start:start + 1] in (" ", "\t"):
                    start += 1
            destination = markdown_reference_destination(prose, start)
            if destination is not None:
                references.setdefault(" ".join(label.lower().split()), destination[0])
    linked_labels = []
    for label_start, label, end in sorted(labels, key=lambda item: item[2]):
        if any(label_start < inner_start and inner_end <= end
               for inner_start, inner_end in linked_labels):
            continue
        target = None
        if prose[end:end + 1] == "(":
            start = markdown_link_space(prose, end + 1)
            destination = markdown_destination(prose, start)
            if destination is not None:
                candidate, destination_end = destination
                if markdown_inline_link_end(prose, destination_end) is not None:
                    target = candidate
        elif prose[end:end + 1] == "[":
            reference = markdown_label(prose, end)
            if reference is None:
                continue
            label = reference[0] or label
        elif prose[end:end + 1] == ":":
            continue
        if target is None:
            key = " ".join(label.lower().split())
            target = references.get(key)
        if target is not None:
            targets.add(target)
            linked_labels.append((label_start, end))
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
        found = [path for path in paths if (root / path).exists()]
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
                if not path.exists():
                    raise AuditError("Declared local surface link is missing")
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
                  "Surface link checks cover inline/reference README Markdown, not HTML anchors.",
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
                if (any(word.lower() != state for word in RELEASE_WORDS.findall(source_id))
                        or (not negative_assertion
                            and any(word.lower() != state for word in RELEASE_WORDS.findall(text)))):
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
