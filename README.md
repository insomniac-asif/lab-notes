<div align="center">

# lab-notes

**Daily logs from Absent Born Labs — explicit provenance, human accountability, never faked.**

![provenance](https://img.shields.io/badge/provenance-explicit_per_entry-DC143C)
![reviewed](https://img.shields.io/badge/reviewed—after_publish_by_a_human-DC143C)
![empty days](https://img.shields.io/badge/empty_days-no_log-555555)

</div>

## Why this exists

I run a lab on my own hardware, and I wanted a daily record of what actually moved, broke, or surprised. The default drafter is the AI system that lives in the lab. A named agent may occasionally prepare a catch-up entry from sealed receipts; that exception is disclosed in the entry instead of being passed off as local-ABL output. Every entry keeps its provenance, and a day with nothing real in it gets no entry at all.

This repo is the disclosure as much as it is the logs. The rules below went up before the first log did — on purpose. If the process isn't stated plainly up front, the output can't be trusted later.

## How a log gets made

The default path is nightly: a pipeline on my own hardware gathers the day's real activity, and my local AI system (ABL) drafts the log. A manual catch-up entry may instead be prepared by a named agent from sealed evidence. It must state who prepared it, when the work occurred, and the real publication date. Corrections land as appended notes rather than silent rewrites.

```mermaid
flowchart TD
    GH["public GitHub events"] --> GATHER
    MEM["lab memory notes"] --> GATHER
    SVC["service state"] --> GATHER
    GATHER["nightly gather<br/>(lab hardware)"] --> Q{"anything real<br/>happen today?"}
    Q -- no --> SKIP["no log written"]
    Q -- yes --> DRAFT["ABL drafts the entry<br/>(local model)"]
    DRAFT --> REVIEW["I review and edit"]
    REVIEW --> PUB["published to logs/"]

    classDef node fill:#1c1c1e,stroke:#8b949e,color:#e6edf3;
    classDef accent fill:#1c1c1e,stroke:#DC143C,color:#e6edf3,stroke-width:2px;
    class GH,MEM,SVC,GATHER,DRAFT,SKIP node;
    class Q,REVIEW,PUB accent;
```

## The rules

- **Provenance is explicit.** Local ABL is the default drafter. Any exception names the drafting source and publication timing in the entry; it cannot silently inherit ABL's identity.
- **Human-accountable.** Entries publish machine-drafted and labeled as such; Asif reviews after publication and corrections are appended visibly. Sole human contributor: Asif Hossain.
- **Never fabricated.** If nothing real happened, no log is written. An empty stretch in this repo is the rule holding, not neglect.

## Reading the logs

Logs land in `logs/`: each file is the dated narrative exactly as published, with its provenance line. [`records/`](records/README.md) holds the full view of each day as it appears on [absentbornlabs.org/lab](https://absentbornlabs.org/lab/), the canonical copy: the evidence companion (status, evidence scope, checkpoint states, the stages, controls and where the claim stops) above the narrative. Sanitized checkpoint summaries are in `checkpoints/` and charts in `evidence/`. A day with nothing real in it still gets no entry, so gaps in the dates are the rule holding.

## Auditing a release draft

The optional [offline audit](scripts/audit_log.py) checks a **new, explicitly
selected draft** against minimized, hashed local receipts. It never rewrites a
log, fetches a citation, publishes, or treats a passing candidate test as a
release. Historical entries remain unchanged and are not retroactively certified
by this tool. Missing original receipts remain unknown; do not manufacture them.

Run from the repository root with Python 3.9 or later, without dependencies:

```sh
python3 -B scripts/audit_log.py --log logs/2026-11-28.md --evidence evidence/index.json
python3 -B -m unittest discover -s tests -p test_audit_log.py
```

The command prints JSON: `PASS` means the supplied assertions correspond;
`FAIL` means a draft or source check failed; `SKIP` means there is no measured
work to publish. Exit codes are 1 for `FAIL`, 0 for `PASS` or `SKIP`. A release
controller must inspect the status, since `SKIP` does not authorize publication.
Plans and unknowns alone do not earn a daily entry. A measured failure does.
For an empty day, set `meaningful_work` to `false` and leave the dated log absent;
any existing dated draft for that day fails, including an empty file or skeleton.

Supply an index with one work date and repository-relative receipt paths:

```json
{
  "work_date": "2026-11-28",
  "meaningful_work": true,
  "sources": {
    "checks": {
      "path": "evidence/checks.json",
      "sha256": "replace with the SHA-256 of the exact receipt bytes"
    }
  }
}
```

For example, this **synthetic** `evidence/checks.json` preserves a negative result:

```json
{
  "work_date": "2026-11-28",
  "kind": "candidate_test",
  "facts": {
    "result": {
      "status": "actual",
      "state": "candidate",
      "text": "The fixture failed 2 checks; 0 sends occurred."
    }
  }
}
```

Compute the digest after minimizing the receipt; changing its bytes invalidates
the index. Do not copy private logs or credentials into evidence files.

```sh
python3 -B -c "import hashlib,pathlib; print(hashlib.sha256(pathlib.Path('evidence/checks.json').read_bytes()).hexdigest())"
```

The draft filename, title, provenance work date, index date, and each cited
receipt's work date must agree. Preparation must be on or after the work date
and no later than the audit machine's current local date. This draft format
keeps publication pending and names the preparer and review state explicitly.
`Review` must be exactly `pending`, `accepted`, `changes requested`, or `rejected`;
these labels record the supplied state and do not authenticate a review.
`Preparer` is a name made of ASCII letter groups separated by single spaces,
apostrophes, or hyphens, such as `Example author` or `Anne-Marie O'Neil`.
Numbers, markup, other punctuation, Unicode, control characters, and the lifecycle
words `installed`, `deployed`, `served`, `shipped`, and `published` are refused in
preparer names. Put assertions in cited claims rather than provenance metadata:

```markdown
# Lab log — 2026-11-28

> Work date: 2026-11-28; Prepared: 2026-11-29; Published: not published; Preparer: Example author; Review: pending.

## Work

- ACTUAL (candidate): The fixture failed 2 checks; 0 sends occurred. [checks](../evidence/checks.json#result)
```

Complete the draft with `## What did not ship`, `## Next`, and `## Raw telemetry`.
Every nonblank prose line must use that claim format, including limitations and
next steps. Add distinct facts for distinct assertions; each cited fact appears
once, identified by receipt content digest and fact ID regardless of source labels
or byte-identical receipt copies. Each claim must exactly match the cited fact's text, status, and state,
including every number. Citation labels select an index source; their links must
resolve from the log to that same receipt and a real fact ID. Source hashes,
duplicate JSON keys, nesting beyond 64 containers, missing citations, untyped prose, and source capability
mismatches fail closed. Receipt inputs must be local JSON files within the root;
symlinks and source-path traversal are rejected.

| Receipt kind | Claim status | Claim state |
| --- | --- | --- |
| `observation` | `ACTUAL` | `observed` |
| `candidate_test` | `ACTUAL` | `candidate` |
| `installation` | `ACTUAL` | `installed` |
| `deployment` | `ACTUAL` | `deployed` |
| `served_readback` | `ACTUAL` | `served` |
| `release` | `ACTUAL` | `shipped` |
| `publication` | `ACTUAL` | `published` |
| `plan` | `STAGED` | `planned` |
| `unknown_record` | `UNKNOWN` | `unknown` |

A source kind has only its listed capability. Installation, deployment, served
readback, release, and publication require separate receipts. Positive words
such as "shipped", including words in visible citation labels, require the
matching state even when copied into a candidate receipt. Only complete negative
assertions in narrow forms such as "Nothing shipped.", "Not yet shipped.", or
"The candidate was not shipped." are exempt with `candidate_test` evidence.
The entire claim must match one such assertion ending in a period or exclamation
mark. Questions, semicolon clauses, and additional sentences are refused; put
separate measured results in separately cited claims. Lifecycle words stay in
the original text during validation, and citation labels never receive this exemption.
Plans and unknown records cannot establish
definitive negative lifecycle facts. Affirmative "No doubt it shipped." and
ambiguous wording need matching lifecycle evidence or explicit rewriting and human review.

Claim bodies and citation labels use printable ASCII plain text (U+0020 through
U+007E), excluding backslashes, backticks, asterisks, underscores, tildes, dollar
signs, square/angle brackets, and ampersands. Markdown, HTML, entities, Unicode, and control
characters are refused before checking lifecycle wording, so presentation cannot
conceal a release claim. This deliberately narrow draft format preserves exact
raw fact matching and receipt hashes; it does not normalize or render claim text.

The JSON report retains source-to-draft paths, SHA-256 digests, fact IDs, line
numbers, and actual/staged/unknown states without copying receipt bodies. This is
a correspondence check against supplied assertions, not authentication of their
origin, a general natural-language fact checker, or proof of current runtime or
publication. Human evidence and prose review remain necessary; the script checks
required section headings, not the quality or completeness of their narrative.

The report also checks inline and reference Markdown links in README to local
latest, archive, feed, and sitemap surfaces, excluding inline, fenced, and indented
code examples. Paths are URL-decoded before surface classification; balanced or
escaped parentheses and angle-delimited destinations are supported. Link labels
support balanced nested brackets and escaped closing brackets. Missing local
targets fail. HTML anchors are outside this link check. Root surface files,
when present, are reported by existence only. This source tree has none of those
surfaces; absent surfaces have unknown ownership, and external links are not
fetched. Any corresponding public-site gap needs a separate owning-repository
review.

## Limitations

- **The pipeline code isn't here.** It runs privately on the lab machine. What this repo gives you is the stated process plus the published output — you're trusting the disclosure and my review, not auditable automation.
- **"Reviewed by a human" means me, reviewing my own lab's work.** That's a weaker guarantee than independent review, and I won't pretend otherwise. The review catches fabrication and drift; it doesn't make the logs objective.
- **The drafts are model-written.** The exact drafter is named in each entry. I edit for accuracy, not to hide the seams; expect the voice to wobble as the model or evidence path changes.

---

Part of [Absent Born Labs](https://absentbornlabs.org) · more at [github.com/insomniac-asif](https://github.com/insomniac-asif)
