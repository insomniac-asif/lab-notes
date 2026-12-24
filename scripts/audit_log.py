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
LIFECYCLE_FORMS = {
    "installed": ("install", "installs", "installed", "installing",
                  "installation", "installations"),
    "deployed": ("deploy", "deploys", "deployed", "deploying",
                 "deployment", "deployments", "rollout", "rollouts"),
    "served": ("serve", "serves", "served", "serving"),
    "shipped": ("ship", "ships", "shipped", "shipping", "shipment", "shipments",
                "release", "releases", "released", "releasing",
                "launch", "launches", "launched", "launching"),
    "published": ("publish", "publishes", "published", "publishing",
                  "publication", "publications"),
}
# Include concatenated re-/pre- forms of both verbs and nominalizations.
# Prefixing serve would instead match unrelated words such as reserve/preserve.
LIFECYCLE_ALIASES = {
    prefix + word: state
    for state, words in LIFECYCLE_FORMS.items()
    for prefix in (("",) if state == "served" else ("", "re", "pre"))
    for word in words
}
# State assertions share modifiers, persistence verbs, and aspect constructions.
LIFECYCLE_STATE_ADVERBS = r"(?:(?:now|currently|already|still|officially|successfully|directly) +)*"
LIFECYCLE_PERSISTENCE_VERBS = r"(?:remain(?:s|ed|ing)?|stay(?:s|ed|ing)?|continu(?:e|es|ed|ing))"
LIFECYCLE_STATE_VERBS = (
    rf"(?:is|are|was|were|be|been|being|{LIFECYCLE_PERSISTENCE_VERBS})"
)
LIFECYCLE_PRODUCTION_VERBS = r"(?:runs?|ran|running|operat(?:e|es|ed|ing))"
LIFECYCLE_STATE_ASPECT = (
    r"(?:(?:start(?:s|ed|ing)?|begin(?:s|ning)?|began|begun"
    r"|continu(?:e|es|ed|ing)|keep(?:s|ing)?|kept) +"
    + LIFECYCLE_STATE_ADVERBS + r"(?:to +)?)?"
)
NEGATIVE_AUXILIARY = (
    rf"(?:(?:is|are|was|were|did|does|do|has|have|had) +{LIFECYCLE_STATE_ADVERBS}"
    r"(?:not(?: +yet)?|never)"
    r"|(?:is|are|was|were|did|does|do|has|have|had)n't(?: +yet)?)"
    rf"(?: +{LIFECYCLE_STATE_ADVERBS}been)?"
)
NEGATIVE_DEPLOYMENT_PREDICATE = (
    rf"{LIFECYCLE_STATE_VERBS} +{LIFECYCLE_STATE_ADVERBS}"
    rf"(?:not(?: +yet)?|never) +{LIFECYCLE_STATE_ADVERBS}"
    rf"(?:live|(?:{LIFECYCLE_PRODUCTION_VERBS} +{LIFECYCLE_STATE_ADVERBS})?in +production)"
)
NEGATIVE_AVAILABLE_PREDICATE = (
    rf"{LIFECYCLE_STATE_VERBS} +{LIFECYCLE_STATE_ADVERBS}"
    rf"(?:not(?: +yet)?|never) +{LIFECYCLE_STATE_ADVERBS}generally +available"
)
NEGATIVE_AVAILABILITY_PREDICATE = (
    rf"general +availability +{LIFECYCLE_STATE_ADVERBS}{NEGATIVE_AUXILIARY} +"
    rf"{LIFECYCLE_STATE_ADVERBS}(?:reached|achieved|attained|hit|{LIFECYCLE_PERSISTENCE_VERBS})"
)
LIFECYCLE_PATTERNS = {
    state: "|".join(re.escape(word) for word in
                    sorted(LIFECYCLE_ALIASES, key=len, reverse=True)
                    if LIFECYCLE_ALIASES[word] == state)
    for state in LIFECYCLE_FORMS
}
# Multiword assertions carry the same deployment capability as direct verbs.
LIFECYCLE_PATTERNS["deployed"] += (
    rf"|(?:go(?:es|ing)?|went|gone) +{LIFECYCLE_STATE_ADVERBS}live"
    rf"|(?:becom(?:e|es|ing)|became|made) +{LIFECYCLE_STATE_ADVERBS}live"
    rf"|{LIFECYCLE_STATE_ASPECT}{LIFECYCLE_STATE_VERBS} +{LIFECYCLE_STATE_ADVERBS}live"
    r"|(?:re|pre)?roll(?:s|ed|ing)?[ -]+out"
    rf"|enter(?:s|ed|ing)? +{LIFECYCLE_STATE_ADVERBS}production"
    rf"|promot(?:e|es|ed|ing) +{LIFECYCLE_STATE_ADVERBS}(?:to|into) +production"
    r"|(?:promotions? +(?:to|into)|entr(?:y|ies) +into) +production"
    rf"|push(?:es|ed|ing)? +{LIFECYCLE_STATE_ADVERBS}(?:to|into) +production"
    rf"|put(?:s|ting)? +{LIFECYCLE_STATE_ADVERBS}(?:in|into) +production"
    rf"|mov(?:e|es|ed|ing) +{LIFECYCLE_STATE_ADVERBS}(?:to|into) +production"
    rf"|(?:go(?:es|ing)?|went|gone) +{LIFECYCLE_STATE_ADVERBS}(?:to|into) +production"
    rf"|{LIFECYCLE_STATE_ASPECT}{LIFECYCLE_STATE_VERBS} +{LIFECYCLE_STATE_ADVERBS}"
    rf"(?:{LIFECYCLE_PRODUCTION_VERBS} +{LIFECYCLE_STATE_ADVERBS})?in +production"
    rf"|{LIFECYCLE_STATE_ASPECT}{LIFECYCLE_PRODUCTION_VERBS} +{LIFECYCLE_STATE_ADVERBS}in +production"
    + "|" + NEGATIVE_DEPLOYMENT_PREDICATE
)
LIFECYCLE_PATTERNS["shipped"] += (
    r"|(?:reach(?:es|ed|ing)?|hit(?:s|ting)?|achiev(?:e|es|ed|ing)|attain(?:s|ed|ing)?"
    rf"|becom(?:e|es|ing)|became|enter(?:s|ed|ing)?|graduat(?:e|es|ed|ing) +to) +{LIFECYCLE_STATE_ADVERBS}general +availability"
    r"|(?:graduations? +(?:to|into)|(?:attainments?|achievements?) +of) +general +availability"
    rf"|general +availability +{LIFECYCLE_STATE_ADVERBS}"
    rf"(?:(?:has|have|had) +{LIFECYCLE_STATE_ADVERBS})?"
    rf"(?:is|was|be|been) +{LIFECYCLE_STATE_ADVERBS}(?:reached|achieved|attained|hit)"
    rf"|general +availability +{LIFECYCLE_STATE_ADVERBS}"
    rf"(?:(?:has|have|had) +{LIFECYCLE_STATE_ADVERBS})?{LIFECYCLE_PERSISTENCE_VERBS}"
    r"|generally +available +(?:candidate|fixture|build|service|system|application|version)"
    rf"|{LIFECYCLE_STATE_ASPECT}(?:{LIFECYCLE_STATE_VERBS}|becom(?:e|es|ing)|became|made) +"
    rf"{LIFECYCLE_STATE_ADVERBS}generally +available"
    + "|" + NEGATIVE_AVAILABLE_PREDICATE
    + "|" + NEGATIVE_AVAILABILITY_PREDICATE
)
LIFECYCLE_PATTERN = "|".join(LIFECYCLE_PATTERNS.values())
RELEASE_WORDS = re.compile(
    r"\b(?:" + "|".join(rf"(?P<{state}>{pattern})"
                        for state, pattern in LIFECYCLE_PATTERNS.items()) + r")\b",
    re.I,
)
LIFECYCLE_OUTCOME = r"(?:occur(?:s|red)?|happen(?:s|ed)?|complet(?:e|es|ed)|succeed(?:s|ed)?)"
NEGATIVE_OUTCOME = (
    r"(?:(?:(?:did|does|do|has|have|had|is|are|was|were) +)?"
    r"(?:not(?: +yet)?|never)|(?:did|does|do|has|have|had|is|are|was|were)n't) "
    + LIFECYCLE_OUTCOME
)
NEGATED_OUTCOME_ASSERTION = (
    rf"(?:no (?:{LIFECYCLE_PATTERN}) {LIFECYCLE_OUTCOME}"
    rf"|(?:the )?(?:{LIFECYCLE_PATTERN}) {NEGATIVE_OUTCOME})"
)
# Negating an un-* state can assert a lifecycle effect; require direct wording.
NEGATED_UNLIFECYCLE = re.compile(
    rf"\b(?:not(?: +yet)?|never|no +longer|{NEGATIVE_AUXILIARY}) +{LIFECYCLE_STATE_ADVERBS}"
    r"un(?:installed|deployed|released|published)\b",
    re.I,
)
# Exempt only a whole, narrowly defined negative assertion, never a clause.
NEGATED_RELEASE = re.compile(
    r"(?:(?:nothing(?: was)?|not(?: yet)?|never|"
    rf"(?:it|the (?:candidate|fixture)) (?:{NEGATIVE_AUXILIARY}|never)) "
    rf"{LIFECYCLE_STATE_ADVERBS}(?:{LIFECYCLE_PATTERN})|{NEGATED_OUTCOME_ASSERTION}"
    rf"|(?:it|the (?:candidate|fixture)) (?:{NEGATIVE_DEPLOYMENT_PREDICATE}|{NEGATIVE_AVAILABLE_PREDICATE})"
    rf"|{NEGATIVE_AVAILABILITY_PREDICATE})[.!]",
    re.I,
)
# Detect direct negative clauses even when they are not the whole claim.
NEGATIVE_LIFECYCLE = re.compile(
    rf"\b(?:(?:nothing(?: was)?|no|not(?: yet)?|never|{NEGATIVE_AUXILIARY}) +{LIFECYCLE_STATE_ADVERBS}"
    rf"(?:{LIFECYCLE_PATTERN})|(?:{LIFECYCLE_PATTERN}) {NEGATIVE_OUTCOME}"
    rf"|{NEGATIVE_DEPLOYMENT_PREDICATE}|{NEGATIVE_AVAILABILITY_PREDICATE}"
    rf"|{NEGATIVE_AVAILABLE_PREDICATE}"
    rf"|unreleased|uninstalled|undeployed|unpublished)\b",
    re.I,
)
MAX_JSON_DEPTH = 64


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


def markdown_without_inline_code_and_comments(content):
    """Hide code spans and complete HTML comments, retaining their line breaks."""
    visible = list(content)
    label_ends = {end: start for start, _, end in markdown_labels(content, include_nested=True)}
    position = 0
    while position < len(content):
        if content[position] == "\\":
            position += 2
            continue
        # Destinations and titles are literal even if they contain comment markers.
        if position in label_ends and (content[position] == "(" or (
                content[position] == ":" and markdown_definition_prefix(content, label_ends[position]))):
            start = position + 1
            start += re.match(r"[ \t]*(?:\n[ \t]*)?", content[start:]).end()
            destination = markdown_destination(content, start)
            if destination is not None:
                end = destination[1]
                if content[position] == ":" and markdown_definition_tail(content, end):
                    position = content.find("\n", end)
                    if position < 0:
                        position = len(content)
                    continue
                tail = re.match(r'''\s*(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\))?\s*\)''', content[end:])
                if content[position] == "(" and tail is not None:
                    position = end + tail.end()
                    continue
        if content.startswith("<!--", position):
            closing = content.find("-->", position + 4)
            if closing >= 0:
                end = closing + 3
                for index in range(position, end):
                    if visible[index] != "\n":
                        visible[index] = " "
                position = end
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
        r'''[ \t]*(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\))?[ \t]*''',
        content[start:end],
    ) is not None


def markdown_html_block_end(line, paragraph):
    """Return the CommonMark raw HTML block's terminator, if it starts here."""
    raw = re.match(r" {0,3}<(script|pre|style|textarea)(?=[ \t>]|$)", line, re.I)
    if raw is not None:
        return rf"</{raw[1]}>"
    for start, end in (
        (r" {0,3}<!--", r"-->"),
        (r" {0,3}<\?", r"\?>"),
        (r" {0,3}<![A-Z]", r">"),
        (r" {0,3}<!\[CDATA\[", r"\]\]>"),
    ):
        if re.match(start, line):
            return end
    block_tags = (
        "address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|"
        "dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|"
        "frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|"
        "nav|noframes|ol|optgroup|option|p|param|search|section|source|summary|table|"
        "tbody|td|tfoot|th|thead|title|tr|track|ul"
    )
    if re.match(rf" {{0,3}}</?(?:{block_tags})(?=[ \t/>]|$)", line, re.I):
        return r"^\s*$"
    # Other complete tags form blocks only when they do not interrupt prose.
    tag = r"[A-Za-z][A-Za-z0-9-]*"
    opening = rf"<(?!(?i:script|pre|style|textarea)(?=[ \t/>])){tag}"
    value = r'''(?:[^\s"'=<>`]+|'[^']*'|"[^"]*")'''
    attribute = rf"[ \t]+[A-Za-z_:][A-Za-z0-9_.:-]*(?:[ \t]*=[ \t]*{value})?"
    if not paragraph and re.fullmatch(
            rf" {{0,3}}(?:{opening}(?:{attribute})*[ \t]*/?>|</{tag}[ \t]*>)[ \t]*", line):
        return r"^\s*$"
    return None


def markdown_targets(content):
    """Read inline/reference links outside code and raw HTML blocks."""
    prose = []
    fence = None
    fence_indent = 0
    paragraph = False
    definition_continuation = False
    list_indents = []
    previous_quote_depth = 0
    html_end = None
    html_indent = html_quote_depth = 0
    for line in content.splitlines():
        quote_depth = 0
        quote = re.match(r"^ {0,3}>[ \t]?", line)
        while quote is not None:
            quote_depth += 1
            line = line[quote.end():]
            quote = re.match(r"^ {0,3}>[ \t]?", line)
        if quote_depth != previous_quote_depth:
            list_indents.clear()
        previous_quote_depth = quote_depth
        line = line.expandtabs(4)
        if line.strip():
            indentation = len(line) - len(line.lstrip(" "))
            while list_indents and indentation < list_indents[-1]:
                list_indents.pop()
        container_indent = list_indents[-1] if list_indents else 0
        if html_end is not None and (container_indent < html_indent or quote_depth < html_quote_depth):
            html_end = None
        if fence is not None and container_indent < fence_indent:
            fence = None
            paragraph = False
        line = line[container_indent:]
        # Code indentation is relative to the list item's content column.
        # Keep that column across blank lines and account for nested items.
        item = re.match(r"^ {0,3}(?:[-+*]|\d{1,9}[.)])( +)(?=\S)", line)
        thematic = re.fullmatch(
            r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line)
        if fence is None and html_end is None and item is not None and thematic is None:
            padding = len(item[1])
            content_start = item.end() - padding + (padding if padding <= 4 else 1)
            list_indents.append(container_indent + content_start)
            line = line[content_start:]
            paragraph = False
        continuation = definition_continuation
        definition_continuation = False
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not line[marker.end():].strip()):
                fence = None
                paragraph = False
            continue
        # Raw HTML consumes its closing line and cannot start in code.
        if html_end is None:
            html_end = markdown_html_block_end(line, paragraph)
            if html_end is not None:
                html_indent = list_indents[-1] if list_indents else 0
                html_quote_depth = quote_depth
        if html_end is not None:
            if re.search(html_end, line, re.I):
                html_end = None
            prose.append("")
            paragraph = False
            continue
        if marker:
            prose.append("")
            fence = marker[1]
            fence_indent = list_indents[-1] if list_indents else 0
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
        definition = re.match(r"^ {0,3}(?=\[)", line)
        label = markdown_label(line, definition.end()) if definition else None
        # A destination may follow the colon on one indented continuation line.
        definition_continuation = (
            label is not None and re.fullmatch(r":[ \t]*", line[label[1]:]) is not None
        )
        paragraph = not (
            continuation
            or re.match(r"^ {0,3}#{1,6}(?:\s|$)", line)
            or (label is not None and line[label[1]:].startswith(":"))
            or re.fullmatch(r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line)
            or (paragraph and re.fullmatch(r" {0,3}(?:=+|-+)[ \t]*", line))
        )
    prose = markdown_without_inline_code_and_comments("\n".join(prose))
    targets = set()
    references = {}
    labels = list(markdown_labels(prose))
    for start, label, end in labels:
        if prose[end:end + 1] == ":" and markdown_definition_prefix(prose, start):
            start = end + 1
            while prose[start:start + 1] in (" ", "\t"):
                start += 1
            if prose[start:start + 1] == "\n":
                start += 1
                while prose[start:start + 1] in (" ", "\t"):
                    start += 1
            destination = markdown_destination(prose, start)
            if destination is not None and markdown_definition_tail(prose, destination[1]):
                references.setdefault(" ".join(label.lower().split()), destination[0])
    for _, _, end in markdown_labels(prose, include_nested=True):
        if prose[end:end + 1] != "(":
            continue
        start = end + 1
        while prose[start:start + 1] in (" ", "\t"):
            start += 1
        if prose[start:start + 1] == "\n":
            start += 1
            while prose[start:start + 1] in (" ", "\t"):
                start += 1
        destination = markdown_destination(prose, start)
        if destination is not None:
            target, end = destination
            if re.match(r'''\s*(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\))?\s*\)''', prose[end:]):
                targets.add(target)
    for _, label, end in labels:
        if prose[end:end + 1] == "(":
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
                if NEGATED_UNLIFECYCLE.search(text):
                    raise AuditError("Negated un-* lifecycle wording requires a direct lifecycle assertion")
                if state in LIFECYCLE_FORMS and NEGATIVE_LIFECYCLE.search(text):
                    raise AuditError("Negative lifecycle wording contradicts the declared lifecycle state")
                negative_assertion = (receipt["kind"] == "candidate_test"
                                      and NEGATED_RELEASE.fullmatch(text) is not None)
                if (any(match.lastgroup != state
                        for match in RELEASE_WORDS.finditer(source_id))
                        or (not negative_assertion
                            and any(match.lastgroup != state
                                    for match in RELEASE_WORDS.finditer(text)))):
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
