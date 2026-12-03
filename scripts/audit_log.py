"""Read-only, offline correspondence audit for opt-in LabLog drafts."""

import argparse
import hashlib
import html
import json
import os
import re
from datetime import date
from pathlib import Path, PureWindowsPath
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
LIFECYCLE_FORMS = {
    "installed": ("install", "installs", "installed", "installing",
                  "installation", "installations"),
    "deployed": ("deploy", "deploys", "deployed", "deploying",
                 "deployment", "deployments", "redeploy", "redeploys",
                 "redeployed", "redeploying", "redeployment", "redeployments",
                 "roll out", "rolls out", "rolled out", "rolling out", "rollout",
                 "go to production", "goes to production", "went to production",
                 "gone to production", "going to production",
                 "is in production", "was in production", "entered production",
                 "promoted to production"),
    "served": ("serve", "serves", "served", "serving", "live"),
    "shipped": ("ship", "ships", "shipped", "shipping",
                "release", "releases", "released", "releasing",
                "launch", "launches", "launched", "launching", "available to users",
                "generally available", "general availability"),
    "published": ("publish", "publishes", "published", "publishing",
                  "publication", "publications", "republish", "republishes",
                  "republished", "republishing"),
}
LIFECYCLE_ALIASES = {
    word: state for state, words in LIFECYCLE_FORMS.items() for word in words
}
LIFECYCLE_PATTERN = "|".join(
    r"\s+".join(re.escape(part) for part in word.split())
    for word in sorted(LIFECYCLE_ALIASES, key=len, reverse=True)
)
RELEASE_WORDS = re.compile(rf"\b({LIFECYCLE_PATTERN})\b", re.I)
# Exempt only a whole, narrowly defined negative assertion, never a clause.
NEGATED_RELEASE = re.compile(
    r"(?:nothing(?: was)?|not(?: yet)?|never|"
    r"(?:it|the (?:candidate|fixture)) (?:was|is) not(?: yet)?) "
    rf"(?:{LIFECYCLE_PATTERN})[.!]",
    re.I,
)
MAX_JSON_DEPTH = 64
MARKDOWN_TITLE = r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))'''
HTML_BLOCK_TAGS = (
    "address|article|aside|base|basefont|blockquote|body|caption|center|col|"
    "colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|"
    "form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|"
    "menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|"
    "table|tbody|td|tfoot|th|thead|title|tr|track|ul"
)
HTML_TAG = (
    r"(?:</[A-Za-z][A-Za-z0-9-]*\s*>|<[A-Za-z][A-Za-z0-9-]*"
    r'''(?:\s+[A-Za-z_:][A-Za-z0-9_.:-]*(?:\s*=\s*(?:[^\s"'=<>`]+|'[^']*'|"[^"]*"))?)*\s*/?>)'''
)
AUTOLINK = re.compile(r"<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^<>\x00-\x20]*)>")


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
                return html.unescape("".join(target)), position + 1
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
    return html.unescape("".join(target)), position


def markdown_label(content, start):
    """Read a bracketed label without treating escaped brackets as delimiters."""
    if content[start:start + 1] != "[":
        return None
    position = start + 1
    depth = 1
    while position < len(content):
        char = content[position]
        if (char == "\\" and position + 1 < len(content)
                and content[position + 1] not in "\r\n"):
            position += 2
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return content[start + 1:position], position + 1
        elif char in "\r\n":
            next_position = position + 1
            if char == "\r" and content[next_position:next_position + 1] == "\n":
                next_position += 1
            if re.match(r"[ \t]*(?:\r\n|\r|\n)", content[next_position:]):
                return None
            position = next_position
            continue
        position += 1
    return None


def markdown_labels(content, include_nested=False):
    position = 0
    while position < len(content):
        if content[position] == "\\":
            position += 2
            continue
        label = markdown_label(content, position)
        if label is not None:
            yield position, label[0], label[1]
            position = position + 1 if include_nested else label[1]
        else:
            position += 1


def markdown_without_code_spans(content):
    """Hide complete backtick code spans while retaining their line breaks."""
    visible = list(content)
    position = 0
    while position < len(content):
        if content[position] == "\\":
            position += 2
            continue
        if content[position] != "`":
            position += 1
            continue
        run_end = position
        while content[run_end:run_end + 1] == "`":
            run_end += 1
        delimiter = content[position:run_end]
        closing = run_end
        while True:
            closing = content.find(delimiter, closing)
            if closing < 0:
                position = run_end
                break
            if (content[closing - 1:closing] != "`"
                    and content[closing + len(delimiter):closing + len(delimiter) + 1] != "`"):
                end = closing + len(delimiter)
                for index in range(position, end):
                    if visible[index] != "\n":
                        visible[index] = " "
                position = end
                break
            closing += len(delimiter)
    return "".join(visible)


def markdown_definition_prefix(content, start):
    """Recognize a reference definition at block or list-item indentation."""
    prefix = content[content.rfind("\n", 0, start) + 1:start]
    return re.fullmatch(r" {0,3}(?:(?:[-+*]|\d{1,9}[.)])[ \t]+)?", prefix) is not None


def markdown_definition_tail(content, start):
    """Require only an optional valid same-line title after a destination."""
    end = content.find("\n", start)
    if end < 0:
        end = len(content)
    return re.fullmatch(
        rf"[ \t]*(?:{MARKDOWN_TITLE})?[ \t]*",
        content[start:end],
    ) is not None


def markdown_inline_link(content, start):
    """Read an inline link's destination and closing offset after its label."""
    if content[start:start + 1] != "(":
        return None
    start += 1
    while content[start:start + 1] in (" ", "\t"):
        start += 1
    if content[start:start + 1] == "\n":
        start += 1
        while content[start:start + 1] in (" ", "\t"):
            start += 1
    if content[start:start + 1] == ")":
        return "", start + 1
    destination = markdown_destination(content, start)
    if destination is not None:
        target, end = destination
        tail = re.match(rf"\s*(?:{MARKDOWN_TITLE})?\s*\)", content[end:])
        if tail and not re.search(r"\n[ \t]*\n", content[end:end + tail.end()]):
            return target, end + tail.end()
    return None


def markdown_reference_target(content, label, end, references):
    """Resolve full, collapsed, or shortcut references after a bracketed label."""
    if content[end:end + 1] == "(" and markdown_inline_link(content, end) is not None:
        return None
    if content[end:end + 1] == "[":
        reference = markdown_label(content, end)
        # A malformed following label is literal text after a shortcut reference.
        if reference is not None:
            following = reference[0]
            if len(following) <= 999:
                if following and (not following.strip() or not re.fullmatch(
                        r"(?:\\.|[^\[\]\\])*", following, re.S)):
                    return None
                label = following or label
    elif content[end:end + 1] == ":":
        return None
    return references.get(" ".join(label.casefold().split()))


def markdown_html_block_end(line, paragraph):
    """Return an HTML block's terminator, or an empty pattern for a blank line."""
    for opening, closing in (
        (r"(?i:<(?:script|pre|style|textarea)(?=[\s>]|$))", r"</(?:script|pre|style|textarea)>"),
        (r"<!--", r"-->"),
        (r"<\?", r"\?>"),
        (r"<![A-Z]", r">"),
        (r"<!\[CDATA\[", r"\]\]>"),
    ):
        if re.match(r"^ {0,3}" + opening, line):
            return closing
    if re.match(rf"^ {{0,3}}</?(?:{HTML_BLOCK_TAGS})(?=[\s/>]|$)", line, re.I):
        return ""
    # A complete other tag cannot interrupt an existing paragraph.
    if not paragraph and re.fullmatch(rf" {{0,3}}{HTML_TAG}[ \t]*", line):
        return ""
    return None


def markdown_image_label(content, start):
    prefix = content[:start]
    return prefix.endswith("!") and (
        (len(prefix[:-1]) - len(prefix[:-1].rstrip("\\"))) % 2 == 0
    )


def markdown_has_inner_link(content, references):
    """Images are allowed inside links; an actual nested link prevents one."""
    image_end = 0
    for start, label, end in markdown_labels(content, include_nested=True):
        if start < image_end:
            continue
        inline = markdown_inline_link(content, end)
        reference = markdown_reference_target(content, label, end, references)
        if inline is None and reference is None:
            continue
        if not markdown_image_label(content, start):
            return True
        image_end = inline[1] if inline is not None else end
        if reference is not None and content[end:end + 1] == "[":
            image_end = markdown_label(content, end)[1]
    return False


def markdown_targets(content):
    """Read inline/reference links and autolinks outside code and HTML blocks."""
    prose = []
    definition_lines = set()
    fence = None
    paragraph = False
    definition_continuation = False
    list_indents = []
    html_end = None
    for line in content.splitlines():
        quote = re.match(r"^ {0,3}>[ \t]?", line)
        while quote is not None:
            line = line[quote.end():]
            quote = re.match(r"^ {0,3}>[ \t]?", line)
        if line.strip():
            text = line.lstrip(" \t")
            indentation = len(line[:len(line) - len(text)].expandtabs(4))
            sibling_delimiter = None
            if fence is None:
                while list_indents and indentation < list_indents[-1][0]:
                    _, sibling_delimiter = list_indents.pop()
            container_indent = list_indents[-1][0] if list_indents else 0
            if indentation >= container_indent:
                line = " " * (indentation - container_indent) + text
            # Strip only established list containers, retaining four extra
            # columns as code indentation rather than widening definition syntax.
            interrupting = paragraph
            while fence is None:
                if re.fullmatch(r" {0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,})", line):
                    break
                item = re.match(r"^ {0,3}([-+*]|\d{1,9}[.)])([ \t]+)(?=\S)", line)
                if item is None:
                    break
                # Only an ordered marker numbered 1 may interrupt a paragraph;
                # other numbers can continue an existing list with that delimiter.
                marker = item[1]
                if (interrupting and marker[0].isdigit() and marker[:-1] != "1"
                        and sibling_delimiter != marker[-1]):
                    break
                width = len((" " * container_indent + line[:item.end()]).expandtabs(4))
                padding = width - container_indent - item.start(2)
                extra = padding - 1 if padding > 4 else 0
                container_indent = width - extra
                list_indents.append((container_indent, marker[-1]))
                line = " " * extra + line[item.end():]
                prose.append("")
                paragraph = False
                interrupting = False
                sibling_delimiter = None
        continuation = definition_continuation
        definition_continuation = False
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not line[marker.end():].strip()):
                fence = None
                paragraph = False
            continue
        if html_end is not None:
            if (not html_end and not line.strip()) or (html_end and re.search(html_end, line, re.I)):
                html_end = None
            prose.append("")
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
        html_end = markdown_html_block_end(line, paragraph)
        if html_end is not None:
            if html_end and re.search(html_end, line, re.I):
                html_end = None
            prose.append("")
            paragraph = False
            continue
        block_boundary = (
            re.match(r"^ {0,3}#{1,6}(?:\s|$)", line)
            or re.fullmatch(r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line)
            or (paragraph and re.fullmatch(r" {0,3}(?:=+|-+)[ \t]*", line))
        )
        if block_boundary:
            prose.append("")
        if not paragraph or block_boundary:
            definition_lines.add(len(prose))
        prose.append(line)
        # Indented code cannot interrupt a paragraph. Headings, thematic breaks,
        # and reference definitions do not start paragraph continuations.
        definition = re.match(r"^ {0,3}(?=\[)", line)
        label = markdown_label(line, definition.end()) if definition else None
        # A destination may follow the colon on one indented continuation line.
        definition_continuation = (
            not paragraph and label is not None
            and re.fullmatch(r":[ \t]*", line[label[1]:]) is not None
        )
        paragraph = not (
            continuation
            or block_boundary
            or (not paragraph and label is not None and line[label[1]:].startswith(":"))
        )
        if block_boundary:
            prose.append("")
    prose = markdown_without_code_spans("\n".join(prose))
    targets = set()
    references = {}
    visible = list(prose)
    labels = list(markdown_labels(prose))
    for label_start, label, end in labels:
        if (visible[label_start] == "[" and prose[end:end + 1] == ":"
                and prose.count("\n", 0, label_start) in definition_lines
                and markdown_definition_prefix(prose, label_start)):
            start = end + 1
            while prose[start:start + 1] in (" ", "\t"):
                start += 1
            if prose[start:start + 1] == "\n":
                start += 1
                while prose[start:start + 1] in (" ", "\t"):
                    start += 1
            destination = markdown_destination(prose, start)
            if destination is not None and markdown_definition_tail(prose, destination[1]):
                references.setdefault(" ".join(label.casefold().split()), destination[0])
                definition_end = prose.find("\n", destination[1])
                if definition_end < 0:
                    definition_end = len(prose)
                # Definition titles and destinations contain no rendered links.
                for index in range(label_start, definition_end):
                    if visible[index] != "\n":
                        visible[index] = " "
    prose = "".join(visible)
    inline_labels = set()
    for label_start, label, label_end in markdown_labels(prose, include_nested=True):
        if visible[label_start] != "[":
            continue
        image = markdown_image_label(prose, label_start)
        link = markdown_inline_link(prose, label_end)
        if link is None:
            # Hide reference images before visiting links in their alt text.
            if image and markdown_reference_target(prose, label, label_end, references) is not None:
                following = markdown_label(prose, label_end)
                image_end = (following[1] if following is not None and len(following[0]) <= 999
                             else label_end)
                for index in range(label_start, image_end):
                    if visible[index] != "\n":
                        visible[index] = " "
            continue
        label_text = prose[label_start + 1:label_end - 1]
        # A rendered inner link prevents the outer link (and its title) forming.
        if not image and markdown_has_inner_link(label_text, references):
            continue
        target, end = link
        if image:
            # An image's alt text and destination render no anchors.
            for index in range(label_start, label_end):
                if visible[index] != "\n":
                    visible[index] = " "
        else:
            targets.add(target)
        inline_labels.add(label_start)
        # Hide inline destinations and titles from the remaining link scans.
        for index in range(label_end + 1, end):
            if visible[index] != "\n":
                visible[index] = " "
    prose = "".join(visible)
    # An unresolved outer label can contain a rendered reference link.
    for start, label, end in markdown_labels(prose, include_nested=True):
        if visible[start] != "[" or start in inline_labels:
            continue
        target = markdown_reference_target(prose, label, end, references)
        if target is not None:
            targets.add(target)
    prose = "".join(visible)
    position = 0
    while position < len(prose):
        if prose[position] == "\\":
            position += 2
            continue
        autolink = AUTOLINK.match(prose, position)
        if autolink is not None:
            targets.add(autolink[1])
            position = autolink.end()
        else:
            position += 1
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
                if contained_path(root, path).exists():
                    found.append(path)
            except AuditError as exc:
                errors.append({"code": "BROKEN_SITE_LINK", "surface": name, "message": str(exc)})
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
                  "Surface link checks cover inline/reference README Markdown and autolinks, not HTML anchors.",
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
                decoded_path = unquote(parsed.path)
                if Path(decoded_path).anchor or PureWindowsPath(decoded_path).anchor:
                    raise AuditError("Citation must use a repository-relative path")
                link_path = log.parent / decoded_path
                link_relative = Path(os.path.abspath(link_path))
                if not link_relative.is_relative_to(root):
                    raise AuditError("Path must be inside the repository")
                current = log.parent
                for part in Path(decoded_path).parts:
                    current = current / part
                    if not Path(os.path.abspath(current)).is_relative_to(root):
                        raise AuditError("Path must be inside the repository")
                    if current.is_symlink():
                        raise AuditError("Symlink citations are not allowed")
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
                if (any(LIFECYCLE_ALIASES[" ".join(word.lower().split())] != state
                        for word in RELEASE_WORDS.findall(source_id))
                        or (not negative_assertion
                            and any(LIFECYCLE_ALIASES[" ".join(word.lower().split())] != state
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
