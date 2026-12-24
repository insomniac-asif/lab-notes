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
LIFECYCLE_PATTERNS = {
    "installed": r"install(?:s|ed|ing|ations?)?|set(?:s|ting)?[ -]*up",
    "deployed": r"deploy(?:s|ed|ing|ments?)?|roll(?:s|ed|ing)?[ -]*outs?|prod(?:uction)?",
    "served": (r"serv(?:e[ds]?|ing)|live|online|operational|"
               r"access(?:es|ed|ing|ib(?:le|ility))?|availab(?:le|ility)|"
               r"(?:users?|customers?|clients?) +can +use|"
               r"(?:return(?:s|ed|ing)?|respond(?:s|ed|ing)?)(?: +with)? +HTTP +[1-5][0-9]{2}"),
    "shipped": r"ship(?:s|ped|ping)?|releas(?:e[ds]?|ing)|launch(?:es|ed|ing)?",
    "published": (r"publish(?:es|ed|ing)?|public(?:ations?|ly)?|"
                  r"post(?:s|ed|ing)? +to +(?:the +)?(?:web)?site"),
}
# Inflections and phrases retain their capability; detection is case insensitive.
RELEASE_WORDS = re.compile(
    r"\b(?:" + "|".join(LIFECYCLE_PATTERNS.values()) + r")\b",
    re.I,
)
MARKDOWN_ENTITY = re.compile(
    r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
)
LINK_WHITESPACE = r"[ \t]*(?:\n[ \t]*)?"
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


class AuditError(ValueError):
    pass


def lifecycle_states(content, identifier=False):
    # Labels reserve lifecycle fragments even inside compound identifiers.
    boundary = "" if identifier else r"\b"
    return {state for state, pattern in LIFECYCLE_PATTERNS.items()
            if re.search(boundary + "(?:" + pattern + ")" + boundary, content, re.I)}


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
                # Decode once after escape handling, without reinterpreting syntax.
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
    """Read a bracketed label across nonblank lines, honoring escaped brackets."""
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
                label = content[start + 1:position]
                if re.search(r"\n[ \t]*\n", label):
                    return None
                return label, position + 1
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


def markdown_code_end(lines, number, start, delimiter):
    """Find an equal-length closing backtick run before a paragraph boundary."""
    closing = re.compile(r"(?<!`)" + delimiter + r"(?!`)")
    for current in range(number, len(lines)):
        line = lines[current]
        if current != number and (
            not line.strip()
            or re.match(r"^ {0,3}(?:`{3,}|~{3,}|#{1,6}(?:\s|$)|>|<!--|(?:[-+*]|1[.)])\s)", line)
            or re.fullmatch(r" {0,3}(?:=+|-+|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|"
                            r"(?:-[ \t]*){3,})[ \t]*", line)
        ):
            return None
        match = closing.search(line, start if current == number else 0)
        if match is not None:
            return current, match.end()
    return None


def markdown_container_line(line):
    """Return content and its container continuation pattern, preserving code."""
    continuation = ""
    while True:
        # A thematic break takes precedence over a list marker.
        if re.fullmatch(r" {0,3}(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})", line):
            return line, continuation
        marker = re.match(
            r"^ {0,3}(?:>[ \t]?|(?:[-+*]|[0-9]{1,9}[.)])"
            r"(?:[ \t]{1,4}(?![ \t])|[ \t]))", line)
        if marker is None:
            return line, continuation
        if ">" in marker[0]:
            continuation += r" {0,3}>[ \t]?"
        else:
            continuation += " {" + str(len(marker[0].expandtabs(4))) + "}"
        line = line[marker.end():]


def markdown_targets(content):
    """Read inline/reference links and URI autolinks outside code and comments."""
    prose = []
    fence = None
    paragraph = False
    reference_pending = False
    in_comment = False
    code_end = None
    code_prefix = []
    lines = content.splitlines()
    for number, line in enumerate(lines):
        if code_end is not None and number < code_end[0]:
            continue
        block_line, container = markdown_container_line(line)
        if fence is not None:
            continuation = re.match(fence[1], line.expandtabs(4))
            if continuation is not None:
                fenced_line = line.expandtabs(4)[continuation.end():]
                closing = re.fullmatch(r" {0,3}(`{3,}|~{3,})[ \t]*", fenced_line)
                if (closing and closing[1][0] == fence[0][0]
                        and len(closing[1]) >= len(fence[0])):
                    fence = None
                    paragraph = False
                continue
            if not line.strip() and ">" not in fence[1]:
                continue
            # A fence ends when its containing quote or list ends.
            fence = None
            paragraph = False
        marker = None if code_end is not None else re.match(r"^ {0,3}(`{3,}|~{3,})", block_line)
        # Backtick fence info strings cannot contain backticks; tilde info can.
        if (marker and not in_comment
                and (marker[1][0] != "`" or "`" not in block_line[marker.end():])):
            fence = marker[1], container
            reference_pending = False
            prose.append("")
            continue
        if (code_end is None and not in_comment and block_line.expandtabs(4).startswith("    ")
                and not paragraph and not reference_pending):
            prose.append("")
            continue
        visible = []
        position = 0
        if code_end is not None:
            visible = code_prefix
            position = code_end[1]
            code_end = None
            code_prefix = []
        while position < len(line):
            if in_comment:
                end = line.find("-->", position)
                if end == -1:
                    break
                in_comment = False
                position = end + 3
                continue
            # Code spans open and close with whole backtick runs of equal length.
            token = re.search(r"\\.|(?<!`)(`+)(?!`)|<!--", line[position:])
            if token is None:
                visible.append(line[position:])
                break
            visible.append(line[position:position + token.start()])
            if token[0] == "<!--":
                prefix, _ = markdown_container_line(line[:position + token.start()])
                block_comment = re.fullmatch(r" {0,3}", prefix) is not None
                # These openers are invalid inline, but still start HTML blocks.
                if not block_comment and line[position + token.end():].startswith((">", "->")):
                    visible.append(token[0])
                else:
                    in_comment = True
            elif token[0].startswith("\\"):
                visible.append(token[0])
            else:
                end = markdown_code_end(lines, number, position + token.end(), token[1])
                if end is None:
                    visible.append(token[0])
                else:
                    # Keep code in its paragraph without exposing Markdown tokens.
                    visible.append("\0")
                    if end[0] == number:
                        position = end[1]
                        continue
                    code_end, code_prefix = end, visible
                    break
            position += token.end()
        if code_end is not None:
            continue
        line, _ = markdown_container_line("".join(visible))
        if not line.strip():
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
            start = end + 1 + re.match(LINK_WHITESPACE, prose[end + 1:]).end()
            destination = markdown_destination(prose, start)
            if destination is not None:
                references.setdefault(" ".join(label.lower().split()), destination[0])
    for _, label, end in labels:
        if prose[end:end + 1] == "(":
            start = end + 1 + re.match(LINK_WHITESPACE, prose[end + 1:]).end()
            destination = markdown_destination(prose, start)
            if destination is not None:
                target, end = destination
                if re.match(LINK_WHITESPACE
                            + r'''(?:(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\))'''
                            + LINK_WHITESPACE + r")?\)", prose[end:]):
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
                  "Lifecycle checks use conservative vocabulary and phrases, not semantic proof; citation labels reserve lifecycle fragments.",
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
                required_states = lifecycle_states(source_id, identifier=True)
                if not negative_assertion:
                    required_states.update(lifecycle_states(text))
                if required_states - {state}:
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
