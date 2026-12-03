"""Read-only, offline correspondence audit for opt-in LabLog drafts."""

import argparse
import hashlib
import html
import json
import os
import re
from datetime import date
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
HTML_CHARACTER_REFERENCE = re.compile(
    r"&(?:#[xX][0-9A-Fa-f]{1,6}|#[0-9]{1,7}|[A-Za-z][A-Za-z0-9]{1,31});"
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
        if angled:
            if char == ">":
                return html_character_references("".join(target)), position + 1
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
    return html_character_references("".join(target)), position


def markdown_link_whitespace(content, start):
    """Skip inline-link whitespace, including at most one line ending."""
    position = start
    while content[position:position + 1] in (" ", "\t"):
        position += 1
    line_ending = re.match(r"\r\n?|\n", content[position:])
    if line_ending is not None:
        position += line_ending.end()
        while content[position:position + 1] in (" ", "\t"):
            position += 1
    return position


def html_character_references(value):
    """Decode the semicolon-terminated character references CommonMark accepts."""
    return HTML_CHARACTER_REFERENCE.sub(lambda match: html.unescape(match[0]), value)


def markdown_label(content, start):
    """Read a bracketed label, including line endings but not blank lines."""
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
        elif char in "\r\n" and re.match(
                r"(?:\r\n?|\n)[ \t]*(?:\r\n?|\n|$)", content[position:]):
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
            position = label[1]
        else:
            position += 1


def markdown_without_code_spans(content):
    """Remove matched backtick code spans while preserving their line endings."""
    prose = []
    position = 0
    while position < len(content):
        opening = content.find("`", position)
        if opening == -1:
            prose.append(content[position:])
            break
        opening_end = opening
        while content[opening_end:opening_end + 1] == "`":
            opening_end += 1
        slash_count = 0
        before = opening - 1
        while before >= 0 and content[before] == "\\":
            slash_count += 1
            before -= 1
        if slash_count % 2:
            prose.append(content[position:opening_end])
            position = opening_end
            continue
        run_length = opening_end - opening
        search = opening_end
        closing_end = None
        while search < len(content):
            closing = content.find("`", search)
            if closing == -1:
                break
            candidate_end = closing
            while content[candidate_end:candidate_end + 1] == "`":
                candidate_end += 1
            if candidate_end - closing == run_length:
                closing_end = candidate_end
                break
            search = candidate_end
        if closing_end is None:
            prose.append(content[position:opening_end])
            position = opening_end
            continue
        prose.append(content[position:opening])
        prose.append("".join(
            char for char in content[opening:closing_end] if char in "\r\n"))
        position = closing_end
    return "".join(prose)


def markdown_container_prefix(prefix):
    """Return the consumed CommonMark container prefix and quote depth."""
    position = 0
    quote_depth = 0
    while position < len(prefix):
        remainder = prefix[position:]
        marker = re.match(r" {0,3}>[ \t]?", remainder)
        if marker is not None:
            quote_depth += 1
        if marker is None:
            marker = re.match(
                r" {0,3}(?:[*+-]|\d{1,9}[.)])[ \t]{1,4}", remainder)
        if marker is None:
            break
        position += marker.end()
    return position, quote_depth


def markdown_definition_prefix(prefix):
    """Accept up to three spaces after CommonMark quote/list containers."""
    position, _ = markdown_container_prefix(prefix)
    return re.fullmatch(r" {0,3}", prefix[position:]) is not None


def markdown_fence(line):
    """Find a fenced-code marker at the start of CommonMark container content."""
    for marker in re.finditer(r"(`{3,}|~{3,})", line):
        if not markdown_definition_prefix(line[:marker.start()]):
            continue
        if marker[1][0] == "`" and "`" in line[marker.end():]:
            continue
        return marker
    return None


def markdown_list_item(line):
    """Return a list marker's indentation and logical content."""
    marker = re.match(r"^( {0,3})(?:[*+-]|\d{1,9}[.)])", line)
    if marker is None:
        return None
    if marker.end() == len(line):
        return len(marker[1]), marker.end() + 1, ""
    if line[marker.end()] != " ":
        return None
    space_end = marker.end()
    while line[space_end:space_end + 1] == " ":
        space_end += 1
    padding = space_end - marker.end()
    content_start = marker.end() + (padding if padding <= 4 else 1)
    return len(marker[1]), content_start, line[content_start:]


def markdown_nested_list_indent(prefix):
    """Return indentation contributed by list containers in a fence prefix."""
    position = 0
    indentation = 0
    while position < len(prefix):
        remainder = prefix[position:]
        quote = re.match(r" {0,3}>[ \t]?", remainder)
        if quote is not None:
            position += quote.end()
            continue
        item = re.match(
            r" {0,3}(?:[*+-]|\d{1,9}[.)])[ \t]{1,4}", remainder)
        if item is None:
            break
        indentation += item.end()
        position += item.end()
    return indentation


def markdown_blockquote_prefix(line, depth):
    """Consume exactly the quote containers inherited by a continuation line."""
    position = 0
    for _ in range(depth):
        marker = re.match(r" {0,3}>[ \t]?", line[position:])
        if marker is None:
            return None
        position += marker.end()
    return position


def markdown_blockquote_content(line):
    """Remove leading quote containers so nested blocks keep their indentation."""
    position = 0
    depth = 0
    while True:
        marker = re.match(r" {0,3}>[ \t]?", line[position:])
        if marker is None:
            break
        position += marker.end()
        depth += 1
    return line[position:], depth


def markdown_targets(content):
    """Read inline/reference links outside fenced, indented, and inline code."""
    prose = []
    fence = None
    fence_quote_depth = 0
    fence_list_indent = 0
    paragraph = False
    previous_quote_depth = 0
    definition_continuation = False
    list_indents = []
    for raw_line in content.splitlines():
        continuation = definition_continuation
        definition_continuation = False
        line = raw_line.expandtabs(4)
        line, quote_depth = markdown_blockquote_content(line)
        if quote_depth > previous_quote_depth:
            paragraph = False
        previous_quote_depth = quote_depth
        while list_indents and list_indents[-1][1] > quote_depth:
            list_indents.pop()
        indentation = len(line) - len(line.lstrip(" "))
        if (fence is not None and line.strip()
                and (quote_depth < fence_quote_depth
                     or indentation < fence_list_indent)):
            fence = None
            paragraph = False
        thematic_break = re.fullmatch(
            r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line)
        item = markdown_list_item(line) if line.strip() and not thematic_break else None
        if item is not None:
            marker_indent, content_indent, item_content = item
            while (list_indents and list_indents[-1][1] == quote_depth
                   and marker_indent < list_indents[-1][0]):
                list_indents.pop()
            list_indents.append((content_indent, quote_depth))
            if not continuation:
                paragraph = False
                line = item_content
        elif line.strip():
            indentation = len(line) - len(line.lstrip(" "))
            while (list_indents and list_indents[-1][1] == quote_depth
                   and indentation < list_indents[-1][0]):
                list_indents.pop()
            if list_indents and list_indents[-1][1] == quote_depth:
                line = line[list_indents[-1][0]:]
        marker = markdown_fence(line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not line[marker.end():].strip()):
                fence = None
                paragraph = False
            continue
        if marker:
            prose.append("")
            fence = marker[1]
            fence_quote_depth = quote_depth
            fence_list_indent = markdown_nested_list_indent(line[:marker.start()]) + (
                list_indents[-1][0]
                if list_indents and list_indents[-1][1] == quote_depth
                else 0
            )
            continue
        if not line.strip():
            prose.append("")
            paragraph = False
            continue
        if line.expandtabs(4).startswith("    ") and not (paragraph or continuation):
            continue
        prose.append(line)
        # Indented code cannot interrupt a paragraph. Headings, thematic breaks,
        # and reference definitions do not start paragraph continuations.
        definition = next(
            (item for item in markdown_labels(line)
             if markdown_definition_prefix(line[:item[0]])),
            None,
        )
        label_end = definition[2] if definition else None
        # A destination may follow the colon on one indented continuation line.
        definition_continuation = (
            definition is not None
            and re.fullmatch(r":[ \t]*", line[label_end:]) is not None
        )
        paragraph = not (
            continuation
            or re.match(r"^ {0,3}#{1,6}(?:\s|$)", line)
            or (definition is not None and line[label_end:].startswith(":"))
            or re.fullmatch(r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line)
            or (paragraph and re.fullmatch(r" {0,3}(?:=+|-+)[ \t]*", line))
        )
    prose = markdown_without_code_spans("\n".join(prose))
    targets = set()
    references = {}
    labels = list(markdown_labels(prose))
    for start, label, end in labels:
        if (prose[end:end + 1] == ":"
                and markdown_definition_prefix(
                    prose[prose.rfind("\n", 0, start) + 1:start])):
            prefix = prose[prose.rfind("\n", 0, start) + 1:start]
            start = end + 1
            while prose[start:start + 1] in (" ", "\t"):
                start += 1
            if prose[start:start + 1] == "\n":
                start += 1
                line_end = prose.find("\n", start)
                if line_end == -1:
                    line_end = len(prose)
                _, quote_depth = markdown_container_prefix(prefix)
                if quote_depth:
                    quote_end = markdown_blockquote_prefix(
                        prose[start:line_end], quote_depth)
                    if quote_end is not None:
                        start += quote_end
                while prose[start:start + 1] in (" ", "\t"):
                    start += 1
            destination = markdown_destination(prose, start)
            if destination is not None:
                references.setdefault(" ".join(label.lower().split()), destination[0])
    consumed_until = 0
    for label_start, label, end in labels:
        if label_start < consumed_until:
            continue
        if prose[end:end + 1] == "(":
            start = markdown_link_whitespace(prose, end + 1)
            destination = markdown_destination(prose, start)
            if destination is not None:
                target, destination_end = destination
                closing = re.match(
                    r'''\s*(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\))?\s*\)''',
                    prose[destination_end:],
                )
                if closing is not None:
                    targets.add(target)
                    consumed_until = destination_end + closing.end()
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
            candidate = root / path
            if not candidate.exists() and not candidate.is_symlink():
                continue
            try:
                local_path = contained_path(root, candidate)
            except AuditError as exc:
                errors.append({"code": "BROKEN_SITE_LINK", "surface": name,
                               "message": str(exc)})
                continue
            if local_path.exists():
                found.append(path)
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
