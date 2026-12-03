"""Offline release-audit controls using disposable, synthetic receipts only."""

import hashlib
import json
import os
from datetime import date
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from scripts.audit_log import audit_log


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "scripts" / "audit_log.py"
WORK_DATE = "2026-08-28"
RESULT_TEXT = "The candidate failed 2 checks; 0 sends occurred."
LIFECYCLE_KINDS = (
    ("installation", "installed"),
    ("deployment", "deployed"),
    ("served_readback", "served"),
    ("release", "shipped"),
    ("publication", "published"),
)


class AuditLogTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.temporary.cleanup)
        self.fixture = Path(self.temporary.name)
        self.root = self.fixture / "repo"
        (self.root / "logs").mkdir(parents=True)
        (self.root / "evidence").mkdir()
        self.log = self.root / "logs" / f"{WORK_DATE}.md"
        self.index_path = self.root / "evidence" / "index.json"
        self.receipt_path = self.root / "evidence" / "checks.json"
        self.receipt = {
            "work_date": WORK_DATE,
            "kind": "candidate_test",
            "facts": {
                "result": {
                    "status": "actual",
                    "state": "candidate",
                    "text": RESULT_TEXT,
                }
            },
        }
        self.index = {
            "work_date": WORK_DATE,
            "meaningful_work": True,
            "sources": {"checks": {"path": "evidence/checks.json"}},
        }
        self.write_receipt()
        self.write_log()

    @staticmethod
    def write_json(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")

    def write_receipt(self):
        self.write_json(self.receipt_path, self.receipt)
        self.index["sources"]["checks"]["sha256"] = hashlib.sha256(
            self.receipt_path.read_bytes()
        ).hexdigest()
        self.write_json(self.index_path, self.index)

    @staticmethod
    def row(text=RESULT_TEXT, status="ACTUAL", state="candidate", href=None, source="checks"):
        href = href or f"../evidence/{source}.json#result"
        return f"- {status} ({state}): {text} [{source}]({href})"

    def write_log(self, rows=None, title_date=WORK_DATE, prepared="2026-08-29",
                  preparer="Fixture author", review="pending"):
        if rows is None:
            rows = [self.row()]
        self.log.write_text(
            f"# Lab log — {title_date}\n\n"
            f"> Work date: {WORK_DATE}; Prepared: {prepared}; "
            f"Published: not published; Preparer: {preparer}; Review: {review}.\n\n"
            "## Work\n\n"
            + "\n".join(rows)
            + "\n\n## What did not ship\n\n## Next\n\n## Raw telemetry\n",
            encoding="utf-8",
        )

    def audit(self):
        return audit_log(self.log, self.index_path, self.root)

    def assert_cli_status(self, status):
        completed = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--log", str(self.log),
             "--evidence", str(self.index_path), "--root", str(self.root)],
            cwd=PROJECT_ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(completed.stderr, "")
        result = json.loads(completed.stdout)
        self.assertEqual(result["status"], status, result)
        self.assertEqual(completed.returncode, 1 if status == "FAIL" else 0, result)
        if status == "FAIL":
            self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]], result)
        else:
            self.assertEqual(result["errors"], [], result)
        return result

    def write_claim(self, text, kind="candidate_test", status="actual", state="candidate"):
        self.receipt["kind"] = kind
        self.receipt["facts"]["result"].update(status=status, state=state, text=text)
        self.write_receipt()
        self.write_log([self.row(text, status.upper(), state)])

    def assert_failure(self, result=None):
        result = self.audit() if result is None else result
        self.assertEqual(result["status"], "FAIL", result)
        self.assertTrue(result["errors"], result)
        self.assertTrue(all(isinstance(error, dict) and "code" in error
                            for error in result["errors"]), result)

    def test_truthful_negative_result_passes(self):
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["errors"], [], result)
        self.assertTrue(result["source_map"], result)
        self.assertEqual(result["claims"][0]["status"], "actual")
        self.assertEqual(result["claims"][0]["state"], "candidate")

    def test_later_preparation_is_not_a_work_date_mismatch(self):
        self.write_log(prepared="2026-09-01")
        self.assertEqual(self.audit()["status"], "PASS")

    def test_explicit_review_states_and_plain_preparer_names_pass(self):
        for preparer in ("Fixture author", "ABL", "Anne-Marie O'Neil"):
            for review in ("pending", "accepted", "changes requested", "rejected"):
                with self.subTest(preparer=preparer, review=review):
                    self.write_log(preparer=preparer, review=review)
                    self.assertEqual(self.audit()["status"], "PASS")

    def test_review_cannot_carry_claims_numbers_or_markup(self):
        for review in (
            "shipped 999 releases", "999 checks passed", "Everything works now",
            "pending. shipped 999 releases", "accepted by Fixture author",
            "<em>pending</em>", "**pending**", "[pending](https://example.invalid)",
            "`pending`", "pending\t", "pend\u200bing", "Pending", "",
        ):
            with self.subTest(review=review):
                self.write_log(review=review)
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("PROVENANCE", [error["code"] for error in result["errors"]])

    def test_preparer_cannot_carry_numbers_or_markup(self):
        for preparer in (
            "shipped 999 releases", "Fixture author 999", "<em>Fixture author</em>",
            "**Fixture author**", "[Fixture author](https://example.invalid)",
            "`Fixture author`", "Fixture_author", "Fixture & author",
            "Fixture.author", "Fixture\tauthor", "Fixture\x00author",
            "Fixture\u200bauthor", "Caf\u00e9 author", " Fixture author", "",
        ):
            with self.subTest(preparer=preparer):
                self.write_log(preparer=preparer)
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("PROVENANCE", [error["code"] for error in result["errors"]])

    def test_preparer_cannot_carry_plain_lifecycle_claims(self):
        for _, state in LIFECYCLE_KINDS:
            with self.subTest(state=state):
                self.write_log(preparer=f"Fixture author {state}")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("PROVENANCE", [error["code"] for error in result["errors"]])

    def test_preparation_after_audit_date_fails(self):
        with mock.patch("scripts.audit_log.date", wraps=date) as clock:
            clock.today.return_value = date(2026, 8, 30)
            for prepared in ("2026-08-31", "9999-12-31"):
                with self.subTest(prepared=prepared):
                    self.write_log(prepared=prepared)
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertIn("WORK_DATE", [error["code"] for error in result["errors"]])

    def test_preparation_date_bounds_pass(self):
        with mock.patch("scripts.audit_log.date", wraps=date) as clock:
            clock.today.return_value = date(2026, 8, 30)
            for prepared in (WORK_DATE, "2026-08-29", "2026-08-30"):
                with self.subTest(prepared=prepared):
                    self.write_log(prepared=prepared)
                    self.assertEqual(self.audit()["status"], "PASS")
            self.write_log(prepared="2026-08-27")
            result = self.audit()
            self.assert_failure(result)
            self.assertIn("WORK_DATE", [error["code"] for error in result["errors"]])

    def test_supported_lifecycle_states_pass(self):
        for kind, state in [
            ("observation", "observed"),
            ("installation", "installed"),
            ("deployment", "deployed"),
            ("served_readback", "served"),
            ("release", "shipped"),
            ("publication", "published"),
        ]:
            with self.subTest(state=state):
                text = f"The fixture was {state}."
                self.receipt["kind"] = kind
                self.receipt["facts"]["result"].update(state=state, text=text)
                self.write_receipt()
                self.write_log([self.row(text, state=state)])
                self.assertEqual(self.audit()["status"], "PASS")

    def test_candidate_cannot_claim_shipped_even_if_receipt_repeats_wording(self):
        text = "The candidate shipped."
        self.receipt["facts"]["result"]["text"] = text
        self.write_receipt()
        self.write_log([self.row(text)])
        self.assert_failure()

    def test_candidate_cannot_claim_released_even_if_receipt_repeats_wording(self):
        text = "The candidate was released."
        self.receipt["facts"]["result"]["text"] = text
        self.write_receipt()
        self.write_log([self.row(text)])
        self.assert_failure()

    def test_candidate_cannot_claim_release_even_if_receipt_repeats_wording(self):
        self.write_claim("We did release the candidate to users.")
        self.assert_cli_status("FAIL")

    def test_candidate_cannot_claim_affirmative_lifecycle_verb_forms(self):
        for text in (
            "We did ship the candidate to users.",
            "We did deploy the candidate to production.",
            "The candidate releases to users today.",
            "The candidate was redeployed.",
            "The candidate was republished.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("FAIL")

    def test_candidate_cannot_claim_other_lifecycle_effects(self):
        for state in ("installed", "deployed", "served", "published"):
            with self.subTest(state=state):
                text = f"The candidate was {state}."
                self.receipt["facts"]["result"]["text"] = text
                self.write_receipt()
                self.write_log([self.row(text)])
                self.assert_failure()

    def test_cli_launch_and_live_claims_require_matching_lifecycle_receipts(self):
        for kind, state, text in (
            ("release", "shipped", "The candidate launched to users."),
            ("release", "shipped", "We did launch the candidate to users."),
            ("release", "shipped", "The candidate launches today."),
            ("release", "shipped", "We are launching the candidate to users."),
            ("served_readback", "served", "The candidate is live in production."),
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("FAIL")
                self.write_claim(text, kind=kind, state=state)
                self.assert_cli_status("PASS")

    def test_cli_lifecycle_phrases_require_matching_receipts(self):
        for kind, state, text in (
            ("deployment", "deployed", "The candidate was rolled out to production."),
            ("deployment", "deployed", "The candidate went to production."),
            ("release", "shipped", "The candidate is now available to users."),
            ("deployment", "deployed", "The candidate was ROLLED  OUT to production."),
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("FAIL")
                self.write_claim(text, kind=kind, state=state)
                self.assert_cli_status("PASS")

    def test_cli_production_and_general_availability_require_matching_receipts(self):
        for kind, state, text in (
            ("deployment", "deployed", "The candidate is in production."),
            ("deployment", "deployed", "The candidate entered production."),
            ("deployment", "deployed", "The candidate was promoted to production."),
            ("release", "shipped", "The candidate is generally available."),
            ("release", "shipped", "The candidate reached general availability."),
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("FAIL")
                self.write_claim(text, kind=kind, state=state)
                self.assert_cli_status("PASS")

    def test_candidate_negative_lifecycle_phrases_pass_only_as_whole_assertions(self):
        for text in (
            "The candidate was not rolled out.",
            "Nothing went to production.",
            "It is not yet available to users.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assertEqual(self.audit()["status"], "PASS")
                self.write_claim(text + " Actually it was.")
                self.assert_failure()

    def test_cli_lifecycle_nouns_require_matching_receipts(self):
        for kind, state, noun in (
            ("installation", "installed", "installation"),
            ("installation", "installed", "installations"),
            ("deployment", "deployed", "deployment"),
            ("deployment", "deployed", "deployments"),
            ("deployment", "deployed", "redeployment"),
            ("deployment", "deployed", "redeployments"),
            ("publication", "published", "publication"),
            ("publication", "published", "publications"),
        ):
            with self.subTest(noun=noun):
                text = f"The production {noun} completed."
                self.write_claim(text)
                self.assert_cli_status("FAIL")
                self.write_claim(text, kind=kind, state=state)
                self.assert_cli_status("PASS")

    def test_cli_candidate_rejects_obscured_lifecycle_words(self):
        forms = {
            "strong": lambda word: word[:3] + "**" + word[3:] + "**",
            "emphasis": lambda word: word[:3] + "*" + word[3:] + "*",
            "html_tag": lambda word: word[:3] + "<em>" + word[3:] + "</em>",
            "html_comment": lambda word: word[:3] + "<!-- split -->" + word[3:],
            "decimal_entity": lambda word: word[:3] + f"&#{ord(word[3])};" + word[4:],
            "hex_entity": lambda word: word[:3] + f"&#x{ord(word[3]):x};" + word[4:],
            "named_entity": lambda word: word[:3] + "&shy;" + word[3:],
            "zero_width_space": lambda word: word[:3] + "\u200b" + word[3:],
            "word_joiner": lambda word: word[:3] + "\u2060" + word[3:],
        }
        for _, state in LIFECYCLE_KINDS:
            for form, obscure in forms.items():
                with self.subTest(state=state, form=form):
                    self.write_claim(f"The candidate was {obscure(state)}.")
                    self.assert_cli_status("FAIL")

    def test_cli_matching_lifecycle_receipts_pass(self):
        for kind, state in LIFECYCLE_KINDS:
            with self.subTest(state=state):
                self.write_claim(f"The fixture was {state}.", kind=kind, state=state)
                self.assert_cli_status("PASS")

    def test_cli_release_receipts_accept_direct_release_wording(self):
        for text in ("The candidate was released.",
                     "We did release the candidate to users."):
            with self.subTest(text=text):
                self.write_claim(text, kind="release", state="shipped")
                self.assert_cli_status("PASS")

    def test_cli_candidate_rejects_lifecycle_words_in_citation_labels(self):
        for label in [state for _, state in LIFECYCLE_KINDS] + ["_shipped_"]:
            with self.subTest(label=label):
                text = "The candidate"
                self.write_claim(text)
                self.index["sources"][label] = dict(self.index["sources"]["checks"])
                self.write_json(self.index_path, self.index)
                self.write_log([self.row(text, source=label, href="../evidence/checks.json#result")])
                self.assert_cli_status("FAIL")

    def test_cli_matching_lifecycle_citation_labels_pass(self):
        for kind, state in LIFECYCLE_KINDS:
            with self.subTest(state=state):
                text = "The fixture was"
                self.write_claim(text, kind=kind, state=state)
                self.index["sources"][state] = dict(self.index["sources"]["checks"])
                self.write_json(self.index_path, self.index)
                self.write_log([self.row(text, state=state, source=state,
                                         href="../evidence/checks.json#result")])
                self.assert_cli_status("PASS")

    def test_cli_candidate_rejects_math_obscured_lifecycle_words(self):
        for _, state in LIFECYCLE_KINDS:
            with self.subTest(state=state):
                word = state[:3] + "$" + state[3:] + "$"
                self.write_claim(f"The candidate was {word}.")
                self.assert_cli_status("FAIL")

    def test_cli_fact_matching_does_not_normalize_different_claim_text(self):
        self.write_claim("The fixture was shipped.", kind="release", state="shipped")
        self.write_log([self.row("The fixture was ship**ped**.", state="shipped")])
        result = self.assert_cli_status("FAIL")
        self.assertTrue(any("match the cited fact exactly" in error["message"]
                            for error in result["errors"]), result)

    def test_cli_unmeasured_sources_reject_definitive_lifecycle_negatives(self):
        for kind, status, source_state in (
            ("plan", "staged", "planned"),
            ("unknown_record", "unknown", "unknown"),
        ):
            for _, state in LIFECYCLE_KINDS:
                for text in (
                    f"Nothing {state}.",
                    f"Not yet {state}.",
                    f"The candidate was not {state}.",
                ):
                    with self.subTest(kind=kind, state=state, text=text):
                        self.write_claim(text, kind=kind, status=status, state=source_state)
                        self.assert_cli_status("FAIL")

    def test_cli_measured_candidate_negative_lifecycle_controls_pass(self):
        for _, state in LIFECYCLE_KINDS:
            with self.subTest(state=state):
                self.write_claim(f"Nothing {state}.")
                self.assert_cli_status("PASS")

    def test_cli_measured_candidate_negative_released_controls_pass(self):
        for text in ("Nothing was released.", "The candidate was not released."):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("PASS")

    def test_cli_neutral_staged_and_unknown_controls_skip(self):
        for kind, status, state, text in (
            ("plan", "staged", "planned", "Repeat the candidate checks."),
            ("unknown_record", "unknown", "unknown", "The remote state remains unknown."),
        ):
            with self.subTest(kind=kind):
                self.write_claim(text, kind=kind, status=status, state=state)
                self.assert_cli_status("SKIP")

    def test_cli_nonplain_unicode_claims_fail(self):
        for text in (
            "The candidate was ins\u115ftalled.",
            "The candidate was ser\u1160ved.",
            "The candidate was ship\u200dped.",
            "The candidate was ship\ufeffped.",
            "The candidate was \uff53\uff48\uff49\uff50\uff50\uff45\uff44.",
            "The café fixture failed its checks.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("FAIL")

    def test_direct_negative_shipment_statement_passes(self):
        text = "Nothing shipped."
        self.receipt["facts"]["result"]["text"] = text
        self.write_receipt()
        self.write_log([self.row(text)])
        self.assertEqual(self.audit()["status"], "PASS")

    def test_affirmative_and_ambiguous_negatives_cannot_hide_shipped_claims(self):
        for text in (
            "No doubt it shipped.", "No question it shipped.",
            "No doubt shipped.", "No doubt we shipped.",
            "It was not only shipped.", "It was not not shipped.",
            "Nothing shipped without checks.",
        ):
            with self.subTest(text=text):
                self.receipt["facts"]["result"]["text"] = text
                self.write_receipt()
                self.write_log([self.row(text)])
                self.assert_failure()

    def test_complete_direct_negative_lifecycle_sentences_pass(self):
        for text in (
            "Not yet shipped.", "Nothing was deployed.",
            "The candidate was not shipped.", "The fixture is not yet installed.",
            "Nothing shipped!", "Never served.", "It was not yet published.",
        ):
            with self.subTest(text=text):
                self.receipt["facts"]["result"]["text"] = text
                self.write_receipt()
                self.write_log([self.row(text)])
                self.assertEqual(self.audit()["status"], "PASS")

    def test_candidate_negative_lifecycle_questions_clauses_and_reversals_fail(self):
        for _, state in LIFECYCLE_KINDS:
            for text in (
                f"Nothing {state}?",
                f"Not yet {state}? Yes, it was.",
                f"The candidate was not {state}? It certainly was!",
                f"Nothing {state}; actually it did.",
                f"Not {state}; quite the opposite.",
                f"The checks failed; nothing {state}.",
                f"Nothing {state}. Actually it did.",
                f"Not {state}! Quite the opposite.",
                f"Nothing {state}. The candidate failed 2 checks.",
            ):
                with self.subTest(state=state, text=text):
                    self.write_claim(text)
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]])

    def test_duplicate_fact_through_receipt_aliases_fails(self):
        for path in ("evidence/checks.json", "evidence/copy.json"):
            with self.subTest(path=path):
                (self.root / path).write_bytes(self.receipt_path.read_bytes())
                self.index["sources"]["alias"] = dict(
                    self.index["sources"]["checks"], path=path)
                self.write_json(self.index_path, self.index)
                self.write_log([self.row(), self.row(source="alias", href=f"../{path}#result")])
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("DUPLICATE_CLAIM", [error["code"] for error in result["errors"]])

    def test_distinct_facts_from_same_receipt_pass(self):
        text = "The next check remains unknown."
        self.receipt["facts"]["next"] = dict(self.receipt["facts"]["result"], text=text)
        self.write_receipt()
        self.write_log([self.row(), self.row(text, href="../evidence/checks.json#next")])
        self.assertEqual(self.audit()["status"], "PASS")

    def test_unsupported_number_fails(self):
        self.write_log([self.row("The candidate failed 3 checks; 0 sends occurred.")])
        self.assert_failure()

    def test_missing_citation_fails(self):
        self.write_log([f"- ACTUAL (candidate): {RESULT_TEXT}"])
        self.assert_failure()

    def test_unannotated_paragraph_fails(self):
        self.write_log([self.row(), "Everything works now."])
        self.assert_failure()

    def test_unsupported_claim_cannot_hide_in_a_heading(self):
        with self.log.open("a", encoding="utf-8") as document:
            document.write("\n## Shipped 999 releases\n")
        self.assert_failure()

    def test_mismatched_title_date_fails(self):
        self.write_log(title_date="2026-08-27")
        self.assert_failure()

    def test_mismatched_filename_date_fails(self):
        renamed = self.log.with_name("2026-08-27.md")
        self.log.rename(renamed)
        self.log = renamed
        self.assert_failure()

    def test_mismatched_index_work_date_fails(self):
        self.index["work_date"] = "2026-08-27"
        self.write_json(self.index_path, self.index)
        self.assert_failure()

    def test_mismatched_receipt_work_date_fails_with_fresh_hash(self):
        self.receipt["work_date"] = "2026-08-27"
        self.write_receipt()
        self.assert_failure()

    def test_stale_source_hash_fails(self):
        self.receipt_path.write_bytes(self.receipt_path.read_bytes() + b"\n")
        self.assert_failure()

    def test_wrong_citation_path_or_fact_fails(self):
        for href in ("../evidence/other.json#result", "../evidence/checks.json#missing"):
            with self.subTest(href=href):
                self.write_log([self.row(href=href)])
                self.assert_failure()

    def test_draft_cannot_upgrade_plan_to_actual(self):
        self.receipt["kind"] = "plan"
        self.receipt["facts"]["result"].update(status="staged", state="planned")
        self.write_receipt()
        self.assert_failure()

    def test_staged_and_unknown_are_preserved_and_skip_release(self):
        for kind, status, state in [
            ("plan", "staged", "planned"),
            ("unknown_record", "unknown", "unknown"),
        ]:
            with self.subTest(status=status):
                self.receipt["kind"] = kind
                self.receipt["facts"]["result"].update(status=status, state=state)
                self.write_receipt()
                self.write_log([self.row(status=status.upper(), state=state)])
                result = self.audit()
                self.assertEqual(result["status"], "SKIP", result)
                self.assertEqual(result["errors"], [], result)
                self.assertEqual(result["claims"][0]["status"], status)
                self.assertEqual(result["claims"][0]["state"], state)

    def test_mixed_actual_staged_unknown_preserves_each_status(self):
        rows = [self.row()]
        for source, kind, status, state, text in [
            ("planned", "plan", "staged", "planned", "Repeat the candidate checks."),
            ("unknown", "unknown_record", "unknown", "unknown", "The remote state remains unknown."),
        ]:
            path = self.root / "evidence" / f"{source}.json"
            self.write_json(path, {
                "work_date": WORK_DATE,
                "kind": kind,
                "facts": {"result": {"status": status, "state": state, "text": text}},
            })
            self.index["sources"][source] = {
                "path": f"evidence/{source}.json",
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
            rows.append(self.row(text, status.upper(), state, source=source))
        self.write_json(self.index_path, self.index)
        self.write_log(rows)
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["errors"], [], result)
        self.assertEqual([row["status"] for row in result["claims"]],
                         ["actual", "staged", "unknown"])
        self.assertEqual([row["state"] for row in result["claims"]],
                         ["candidate", "planned", "unknown"])

    def test_empty_day_without_log_skips(self):
        self.index["meaningful_work"] = False
        self.write_json(self.index_path, self.index)
        self.log.unlink()
        result = self.audit()
        self.assertEqual(result["status"], "SKIP", result)
        self.assertEqual(result["errors"], [], result)

    def test_no_work_declaration_with_draft_rows_fails(self):
        self.index["meaningful_work"] = False
        self.write_json(self.index_path, self.index)
        self.assert_failure()

    def test_no_work_declaration_with_skeleton_or_empty_draft_fails(self):
        self.index["meaningful_work"] = False
        self.write_json(self.index_path, self.index)
        self.write_log([])
        for content in (self.log.read_text(encoding="utf-8"), ""):
            with self.subTest(skeleton=bool(content)):
                self.log.write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("EMPTY_DAY", [error["code"] for error in result["errors"]])

    def test_meaningful_day_without_log_fails(self):
        self.log.unlink()
        self.assert_failure()

    def test_malformed_index_shapes_fail_cleanly(self):
        for value in ([], None, {"work_date": WORK_DATE},
                      {"work_date": WORK_DATE, "meaningful_work": "false", "sources": []}):
            with self.subTest(value=value):
                self.write_json(self.index_path, value)
                self.assert_failure()

    def test_malformed_receipt_shapes_fail_cleanly(self):
        for value in ([], None, {"work_date": WORK_DATE, "kind": "candidate_test", "facts": []},
                      {"work_date": WORK_DATE, "kind": "candidate_test", "facts": {"result": "text"}}):
            with self.subTest(value=value):
                self.receipt = value
                self.write_receipt()
                self.assert_failure()

    def test_malformed_json_fails_cleanly(self):
        self.index_path.write_text("{not json}", encoding="utf-8")
        self.assert_failure()

    def test_deep_json_index_and_receipt_produce_failure_json(self):
        for target in ("index", "receipt"):
            with self.subTest(target=target):
                self.write_receipt()
                path = self.index_path if target == "index" else self.receipt_path
                value = self.index if target == "index" else self.receipt
                raw = json.dumps(value)[:-1] + ', "nested": ' + "[" * 1000 + "0" + "]" * 1000 + "}"
                path.write_text(raw, encoding="utf-8")
                if target == "receipt":
                    self.index["sources"]["checks"]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                    self.write_json(self.index_path, self.index)
                completed = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "--log", str(self.log),
                     "--evidence", str(self.index_path), "--root", str(self.root)],
                    cwd=PROJECT_ROOT, capture_output=True, text=True, check=False,
                )
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(completed.stderr, "")
                result = json.loads(completed.stdout)
                self.assert_failure(result)
                self.assertEqual(result["errors"][0]["code"], "INPUT" if target == "index" else "EVIDENCE")

    def test_json_structure_characters_inside_strings_do_not_count_as_depth(self):
        text = 'A literal: "' + "[" * 1000 + "\\" + "]" * 1000 + '".'
        self.receipt["literal"] = text
        self.write_receipt()
        self.assertEqual(self.audit()["status"], "PASS")

    def test_json_depth_boundary_is_explicit(self):
        for depth, status in ((64, "PASS"), (65, "FAIL")):
            with self.subTest(depth=depth):
                raw = (json.dumps(self.index)[:-1] + ', "nested": '
                       + "[" * (depth - 1) + "0" + "]" * (depth - 1) + "}")
                self.index_path.write_text(raw, encoding="utf-8")
                self.assertEqual(self.audit()["status"], status)

    def test_decoder_recursion_error_becomes_a_sanitized_failure(self):
        original_loads = json.loads
        for target in ("index", "receipt"):
            with self.subTest(target=target):
                def decode(content, **kwargs):
                    if target == "index" or '"kind"' in content:
                        raise RecursionError("Internal decoder detail must not escape")
                    return original_loads(content, **kwargs)

                with mock.patch("scripts.audit_log.json.loads", side_effect=decode):
                    result = self.audit()
                self.assert_failure(result)
                self.assertEqual(result["errors"][0]["code"], "INPUT" if target == "index" else "EVIDENCE")
                self.assertEqual(result["errors"][0]["message"], "JSON nesting exceeds parser limit")

    def test_duplicate_json_keys_fail(self):
        for target in ("index", "receipt"):
            with self.subTest(target=target):
                self.write_receipt()
                path = self.index_path if target == "index" else self.receipt_path
                value = self.index if target == "index" else self.receipt
                duplicate = f'{{"work_date": "{WORK_DATE}", ' + json.dumps(value)[1:]
                path.write_text(duplicate, encoding="utf-8")
                if target == "receipt":
                    self.index["sources"]["checks"]["sha256"] = hashlib.sha256(
                        self.receipt_path.read_bytes()
                    ).hexdigest()
                    self.write_json(self.index_path, self.index)
                self.assert_failure()

    def test_missing_declared_local_site_surfaces_fail(self):
        for name, target in (("latest", "latest.md"), ("archive", "archive.md"),
                             ("feed", "feed.xml"), ("sitemap", "sitemap.xml")):
            with self.subTest(surface=name):
                (self.root / "README.md").write_text(f"[{name}]({target})\n", encoding="utf-8")
                self.assert_failure()

    def test_percent_encoded_surface_paths_are_classified_before_checking(self):
        target = "%6catest.md"
        readme = self.root / "README.md"
        for content in (f"[latest]({target})\n", f"[latest]\n\n[latest]: {target}\n"):
            with self.subTest(content=content):
                readme.write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertEqual(result["errors"][0]["code"], "BROKEN_SITE_LINK")
        (self.root / "latest.md").write_text("Synthetic surface.\n", encoding="utf-8")
        self.assertEqual(self.audit()["status"], "PASS")

    def test_balanced_and_escaped_surface_destinations_pass_when_present(self):
        directory = self.root / "latest"
        directory.mkdir()
        for target in ("latest/(draft).md", "latest/(draft(v2)).md", "latest/(draft note).md"):
            (self.root / target).write_text("Synthetic surface.\n", encoding="utf-8")
        for content in (
            "[latest](latest/(draft).md)",
            '[latest](latest/(draft(v2)).md "Read latest")',
            r"[latest](latest/\(draft\).md)",
            "[latest](<latest/(draft note).md>)",
            "[latest]\n\n[latest]: latest/(draft(v2)).md",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertTrue(result["site_surfaces"]["latest"]["links"])
        (self.root / "README.md").write_text("[latest](latest/(missing).md)", encoding="utf-8")
        self.assert_failure()

    def test_missing_reference_style_surface_targets_fail(self):
        for style, content in (
            ("full", "[Read latest][destination]\n\n[destination]: latest.md\n"),
            ("collapsed", "[latest][]\n\n[latest]: latest.md\n"),
            ("shortcut", "[latest]\n\n[latest]: latest.md\n"),
        ):
            with self.subTest(style=style):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                self.assert_failure()

    def test_shortcut_surface_reference_before_malformed_label_is_checked(self):
        target = self.root / "latest.md"
        for reference in ("[latest][", "[latest][unfinished",
                          "[latest][unfinished\n\nstill literal]"):
            for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
                with self.subTest(reference=reference, definition=definition):
                    (self.root / "README.md").write_text(
                        reference + "\n\n" + definition, encoding="utf-8")
                    for present in (False, True):
                        with self.subTest(present=present):
                            if present:
                                target.write_text("Synthetic surface.\n", encoding="utf-8")
                            try:
                                result = self.audit()
                                self.assertEqual(result["status"], "PASS" if present else "FAIL", result)
                                self.assertEqual([error["code"] for error in result["errors"]],
                                                 [] if present else ["BROKEN_SITE_LINK"])
                                if present:
                                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                                     ["latest.md"])
                            finally:
                                if present:
                                    target.unlink()

    def test_shortcut_surface_reference_before_overlong_label_is_checked(self):
        target = self.root / "latest.md"
        for label in ("x" * 1000, "x" * 1001, r"\!" * 500):
            for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
                with self.subTest(label_length=len(label), definition=definition):
                    (self.root / "README.md").write_text(
                        f"[latest][{label}]\n\n" + definition, encoding="utf-8")
                    for present in (False, True):
                        with self.subTest(present=present):
                            if present:
                                target.write_text("Synthetic surface.\n", encoding="utf-8")
                            try:
                                result = self.audit()
                                self.assertEqual(result["status"], "PASS" if present else "FAIL", result)
                                self.assertEqual([error["code"] for error in result["errors"]],
                                                 [] if present else ["BROKEN_SITE_LINK"])
                                if present:
                                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                                     ["latest.md"])
                            finally:
                                if present:
                                    target.unlink()

    def test_shortcut_surface_reference_before_backslash_blank_line_is_checked(self):
        target = self.root / "latest.md"
        for newline in ("\n", "\r\n", "\r"):
            for whitespace in ("", " \t"):
                for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
                    with self.subTest(newline=newline, whitespace=whitespace, definition=definition):
                        (self.root / "README.md").write_text(
                            f"[latest][foo\\{newline}{whitespace}{newline}bar]\n\n" + definition,
                            encoding="utf-8", newline="")
                        result = self.audit()
                        self.assert_failure(result)
                        self.assertEqual([error["code"] for error in result["errors"]],
                                         ["BROKEN_SITE_LINK"])
                        target.write_text("Synthetic surface.\n", encoding="utf-8")
                        try:
                            result = self.audit()
                            self.assertEqual(result["status"], "PASS", result)
                            self.assertEqual(result["errors"], [], result)
                            self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                             ["latest.md"])
                        finally:
                            target.unlink()

    def test_cli_shortcut_surface_reference_before_malformed_label_is_checked(self):
        target = self.root / "latest.md"
        for reference in ("[latest][",
                          "[latest](unfinished", "[latest][" + "x" * 1001 + "]",
                          "[latest][foo\\\n\nbar]"):
            with self.subTest(reference=reference):
                (self.root / "README.md").write_text(
                    reference + "\n\n[latest]: latest.md\n", encoding="utf-8")
                for present in (False, True):
                    with self.subTest(present=present):
                        if present:
                            target.write_text("Synthetic surface.\n", encoding="utf-8")
                        try:
                            completed = subprocess.run(
                                [sys.executable, "-B", str(SCRIPT), "--log", str(self.log),
                                 "--evidence", str(self.index_path), "--root", str(self.root)],
                                cwd=PROJECT_ROOT, capture_output=True, text=True, check=False,
                            )
                            self.assertEqual(completed.stderr, "")
                            self.assertEqual(completed.returncode, 0 if present else 1)
                            result = json.loads(completed.stdout)
                            self.assertEqual(result["status"], "PASS" if present else "FAIL", result)
                            self.assertEqual([error["code"] for error in result["errors"]],
                                             [] if present else ["BROKEN_SITE_LINK"])
                        finally:
                            if present:
                                target.unlink()

    def test_shortcut_surface_reference_before_malformed_inline_link_is_checked(self):
        target = self.root / "latest.md"
        for reference in (
            "[latest](unfinished", "[latest](<unfinished",
            '[latest](latest.md "unfinished)', "[latest](bad(unbalanced)",
            "[latest](latest.md extra)",
            '[latest](notes.md "title\n\ncontinued")', "[latest](notes.md\n\n)",
        ):
            for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
                with self.subTest(reference=reference, definition=definition):
                    (self.root / "README.md").write_text(
                        reference + "\n\n" + definition, encoding="utf-8")
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertEqual([error["code"] for error in result["errors"]],
                                     ["BROKEN_SITE_LINK"])
                    target.write_text("Synthetic surface.\n", encoding="utf-8")
                    try:
                        result = self.audit()
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["errors"], [], result)
                        self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                         ["latest.md"])
                    finally:
                        target.unlink()

    def test_valid_inline_link_does_not_fall_back_to_shortcut(self):
        for reference in (
            "[latest](https://example.invalid/)", "[latest](notes.md)",
            "[latest](<notes.md>)", '[latest](notes.md "title")',
            "[latest]()", "[latest]( \t )", "[latest](\n )", "[latest](<>)",
            '[latest](notes.md "title\ncontinued")',
            "[latest](notes.md 'title\ncontinued')",
            "[latest](notes.md (title\ncontinued))",
        ):
            with self.subTest(reference=reference):
                (self.root / "README.md").write_text(
                    reference + "\n\n[latest]: latest.md\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["errors"], [], result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_complete_undefined_reference_does_not_fall_back_to_shortcut(self):
        for reference in (
            "[latest][undefined]", "[latest][ \t undefined \t ]",
            r"[latest][bad\[inner\]]", r"[latest][backslash\\]",
            "[latest][" + "x" * 999 + "]",
            "[latest][" + "\u00df" * 999 + "]",
            "[latest][" + r"\!" * 499 + "x]",
            "[latest][foo\\\nbar]",
        ):
            with self.subTest(reference=reference):
                (self.root / "README.md").write_text(
                    reference + "\n\n[latest]: latest.md\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["errors"], [], result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_complete_invalid_reference_does_not_fall_back_to_shortcut(self):
        for reference in ("[latest][ ]", "[latest][ \t\n ]", "[latest][bad[inner]]"):
            for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
                with self.subTest(reference=reference, definition=definition):
                    (self.root / "README.md").write_text(
                        reference + "\n\n" + definition, encoding="utf-8")
                    result = self.assert_cli_status("PASS")
                    self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_image_destinations_are_not_surface_anchors(self):
        for content in (
            "![badge](latest.md)",
            "![badge][latest]\n\n[latest]: latest.md",
            "![latest][]\n\n[latest]: latest.md",
            "![latest]\n\n[latest]:\n  latest.md",
            "![read [latest](latest.md)](badge.svg)",
            "![read [latest]][icon]\n\n[latest]: latest.md\n[icon]: badge.svg",
            "![badge](https://example.invalid/latest/)",
            "![badge][icon]\n\n[icon]: https://example.invalid/latest/",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.assert_cli_status("PASS")
                self.assertEqual(result["site_surfaces"]["latest"],
                                 {"status": "NOT_PRESENT", "ownership": "UNKNOWN"})

    def test_escaped_image_markers_still_render_surface_anchors(self):
        for content in (
            r"\![badge](latest.md)",
            r"\![badge][latest]" + "\n\n[latest]: latest.md",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                self.assertEqual([error["code"] for error in self.audit()["errors"]],
                                 ["BROKEN_SITE_LINK"])

    def test_image_inside_link_does_not_suppress_outer_surface(self):
        for content in (
            "[![badge](badge.svg)](latest.md)",
            '[![badge](badge.svg "badge")](latest.md "mention [archive]")',
            "[![badge][icon]](latest.md)\n\n[icon]: badge.svg\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual([error["code"] for error in result["errors"]],
                                 ["BROKEN_SITE_LINK"], result)
                self.assertEqual(result["errors"][0]["surface"], "latest")
                target = self.root / "latest.md"
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     ["latest.md"])
                    self.assertEqual(result["site_surfaces"]["archive"]["status"], "NOT_PRESENT")
                finally:
                    target.unlink()

    def test_raw_html_blocks_do_not_declare_markdown_surfaces(self):
        for content in (
            "<!-- [latest](latest.md) -->",
            "<!--\n[latest](latest.md)\n\n[latest]: latest.md\n-->",
            "<script>\n[latest](latest.md)\n</script>",
            "<script>\n</script >\n[latest](latest.md)\n</script>",
            "<SCRIPT type=\"text/javascript\">\n[latest](latest.md)\n</SCRIPT>",
            "<style>\n[latest](latest.md)\n</style>",
            "<pre>\n[latest](latest.md)\n</pre>",
            "<textarea>\n[latest](latest.md)\n</textarea>",
            "<?processing\n[latest](latest.md)\n?>",
            "<!DOCTYPE html\n[latest](latest.md)>",
            "<![CDATA[\n[latest](latest.md)\n]]>",
            "<div>\n[latest](latest.md)\n</div>",
            "<custom-element>\n[latest](latest.md)\n</custom-element>",
            "> <!--\n> [latest](latest.md)\n> -->",
            "- <script>\n  [latest](latest.md)\n  </script>",
        ):
            with self.subTest(content=content):
                readme = self.root / "README.md"
                readme.write_text(content + "\n\nAfter the block.\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")
                readme.write_text(content + "\n\n[archive](archive.md)\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual([(error["code"], error.get("surface"))
                                  for error in result["errors"]],
                                 [("BROKEN_SITE_LINK", "archive")], result)

    def test_raw_html_and_code_blocks_do_not_interrupt_each_other(self):
        for content in (
            "```html\n<!--\n```\n[latest](latest.md)",
            "<script>\n```\n</script>\n[latest](latest.md)",
            "`<script>`\n[latest](latest.md)",
            "Paragraph\n<custom-element>\n[latest](latest.md)",
            "<![cdata[\n[latest](latest.md)\n]]>",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual([error["code"] for error in result["errors"]],
                                 ["BROKEN_SITE_LINK"], result)

    def test_rendered_surface_link_forms_are_checked(self):
        readme = self.root / "README.md"
        target = self.root / "latest.md"
        for style, content in (
            ("multiline_inline", "[latest](\n latest.md)\n"),
            ("nested_inline", "[[latest](latest.md)]\n"),
            ("list_reference", "[latest]\n\n- [latest]: latest.md\n"),
        ):
            with self.subTest(style=style):
                readme.write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "FAIL", result)
                self.assertIn("BROKEN_SITE_LINK",
                              [error["code"] for error in result["errors"]])
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     ["latest.md"])
                finally:
                    target.unlink()

    def test_nested_list_reference_definitions_are_checked(self):
        target = self.root / "latest.md"
        for container, indent in (
            ("- outer\n  - inner", "    "),
            ("10. outer\n    - inner", "      "),
            ("- outer\n  - inner\n    - deepest", "      "),
            ("- outer\n  1. first\n  2. second", "     "),
            ("- outer\n\n  10. inner", "      "),
        ):
            for definition in ("[latest]: latest.md", "[latest]:\n  latest.md"):
                with self.subTest(container=container, definition=definition):
                    nested = "\n".join(indent + line for line in definition.splitlines())
                    (self.root / "README.md").write_text(
                        "[latest]\n\n" + container + "\n\n" + nested + "\n",
                        encoding="utf-8")
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertEqual([error["code"] for error in result["errors"]],
                                     ["BROKEN_SITE_LINK"])
                    target.write_text("Synthetic surface.\n", encoding="utf-8")
                    try:
                        result = self.audit()
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                         ["latest.md"])
                    finally:
                        target.unlink()

    def test_nested_list_code_and_outdented_code_are_not_definitions(self):
        for content in (
            "[latest]\n\n- outer\n  - inner\n\n        [latest]: latest.md\n",
            "[latest]\n\n- outer\n  - inner\n    10. paragraph continuation\n\n"
            "        [latest]: latest.md\n",
            "[latest]\n\n- outer\n  - inner\n\n    ```markdown\n"
            "    [latest]: latest.md\n    ```\n",
            "[latest]\n\n- outer\n  - inner\n\nOutside.\n\n    [latest]: latest.md\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_unicode_reference_labels_use_case_folding(self):
        target = self.root / "latest.md"
        for label, definition_label in (("\u03a3", "\u03c2"), ("\u03c2", "\u03a3"),
                                        ("Stra\u00dfe", "STRASSE")):
            for reference in (f"[{label}]", f"[{label}][]", f"[Read latest][{label}]"):
                with self.subTest(reference=reference, definition_label=definition_label):
                    (self.root / "README.md").write_text(
                        reference + f"\n\n[{definition_label}]: latest.md\n", encoding="utf-8")
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertEqual([error["code"] for error in result["errors"]],
                                     ["BROKEN_SITE_LINK"])
                    target.write_text("Synthetic surface.\n", encoding="utf-8")
                    try:
                        result = self.audit()
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                         ["latest.md"])
                    finally:
                        target.unlink()

    def test_case_folded_reference_definitions_keep_first_destination(self):
        (self.root / "latest.md").write_text("Synthetic surface.\n", encoding="utf-8")
        (self.root / "README.md").write_text(
            "[\u03c2]\n\n[\u03a3]: latest.md\n[\u03c2]: archive.md\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["site_surfaces"]["latest"].get("links"), ["latest.md"])
        self.assertEqual(result["site_surfaces"]["archive"]["status"], "NOT_PRESENT")

    def test_missing_multiline_reference_surface_destination_fails(self):
        (self.root / "README.md").write_text(
            "[latest]\n\n[latest]:\n  latest.md\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])

    def test_multiline_reference_surface_destinations_are_checked(self):
        readme = self.root / "README.md"
        target = self.root / "latest.md"
        for reference in ("[Read latest][latest]", "[latest][]", "[latest]"):
            for indentation in ("", "  ", "    ", "\t"):
                for destination in ("latest.md", "<latest.md>"):
                    with self.subTest(reference=reference, indentation=indentation,
                                      destination=destination):
                        readme.write_text(
                            reference + "\n\n[latest]: \t\n"
                            + indentation + destination + "\n", encoding="utf-8")
                        result = self.audit()
                        self.assertEqual(result["status"], "FAIL")
                        self.assertIn("BROKEN_SITE_LINK",
                                      [error["code"] for error in result["errors"]])
                        target.write_text("Synthetic surface.\n", encoding="utf-8")
                        try:
                            result = self.audit()
                            self.assertEqual(result["status"], "PASS", result)
                            self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                             ["latest.md"])
                        finally:
                            target.unlink()

    def test_multiline_labels_and_blockquote_definitions_are_checked(self):
        readme = self.root / "README.md"
        target = self.root / "latest.md"
        for content in (
            "[latest\nnotes]\n\n[latest notes]: latest.md\n",
            "> [latest]\n>\n> [latest]:\n>   latest.md\n",
        ):
            with self.subTest(content=content):
                readme.write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "FAIL", result)
                self.assertIn("BROKEN_SITE_LINK",
                              [error["code"] for error in result["errors"]])
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     ["latest.md"])
                finally:
                    target.unlink()

    def test_markdown_character_references_in_destinations_are_decoded(self):
        readme = self.root / "README.md"
        target = self.root / "latest.md"
        readme.write_text("[latest](latest&#46;md)\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "FAIL", result)
        self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
        target.write_text("Synthetic surface.\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["site_surfaces"]["latest"].get("links"), ["latest.md"])

    def test_multiline_reference_destinations_do_not_cross_block_boundaries(self):
        for content in (
            "[latest]\n\n[latest]:\n\n  latest.md\n",
            "[latest]\n\n[latest]: \t\n \t\n  latest.md\n",
            "[latest]\n\n[latest]:\n```\nlatest.md\n```\nlatest.md\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_definition_cannot_interrupt_a_paragraph(self):
        for definition in ("[latest]: latest.md", "[latest]:\n  latest.md"):
            with self.subTest(definition=definition):
                readme = self.root / "README.md"
                readme.write_text("[latest]\n\ntext\n" + definition, encoding="utf-8")
                result = self.assert_cli_status("PASS")
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")
                readme.write_text("[latest]\n\ntext\n\n" + definition, encoding="utf-8")
                self.assertEqual([error["code"] for error in self.audit()["errors"]],
                                 ["BROKEN_SITE_LINK"])

    def test_multiline_inline_links_cannot_continue_atx_headings(self):
        for heading in ("#", "###", "######"):
            with self.subTest(heading=heading):
                readme = self.root / "README.md"
                readme.write_text(heading + " [latest](\n latest.md)", encoding="utf-8")
                result = self.assert_cli_status("PASS")
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")
                for content in (heading + " [latest](latest.md)", "[latest](\n latest.md)"):
                    readme.write_text(content, encoding="utf-8")
                    self.assertEqual([error["code"] for error in self.audit()["errors"]],
                                     ["BROKEN_SITE_LINK"])

    def test_invalid_reference_definition_is_not_a_surface_declaration(self):
        (self.root / "README.md").write_text(
            "[latest]\n\n[latest]: latest.md extra\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_escaped_reference_titles_do_not_hide_surface_links(self):
        target = self.root / "latest.md"
        for title in (r'"title \"quoted\""', r"'title \'quoted\''",
                      r"(title \(parenthesized\))"):
            for link in (
                f"[latest](latest.md {title})",
                f"[latest]\n\n[latest]: latest.md {title}",
                f"[latest]\n\n[latest]:\n  latest.md {title}",
            ):
                with self.subTest(title=title, link=link):
                    (self.root / "README.md").write_text(
                        link + "\n", encoding="utf-8")
                    result = self.audit()
                    self.assertEqual(result["status"], "FAIL", result)
                    self.assertEqual([error["code"] for error in result["errors"]],
                                     ["BROKEN_SITE_LINK"])
                    target.write_text("Synthetic surface.\n", encoding="utf-8")
                    try:
                        result = self.audit()
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                         ["latest.md"])
                    finally:
                        target.unlink()

    def test_brackets_in_link_titles_are_not_rendered_references(self):
        for link in (
            '[outer](https://example.invalid "mention [latest]")',
            '[latest](https://example.invalid "mention [latest]")',
            "[outer](https://example.invalid 'mention [latest]')",
            "[outer](https://example.invalid (mention [latest]))",
            r'[outer](https://example.invalid "mention \"[latest]\"")',
            '[outer](https://example.invalid "mention [latest](latest.md)")',
            '[outer][destination]\n\n[destination]: https://example.invalid "[latest]"',
            '[outer][destination]\n\n[destination]:\n  https://example.invalid "[latest]"',
        ):
            with self.subTest(link=link):
                (self.root / "README.md").write_text(
                    link + "\n\n[latest]: latest.md\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["errors"], [], result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_rendered_nested_reference_survives_literal_title_brackets(self):
        (self.root / "README.md").write_text(
            '[see [latest]]\n\n'
            '[outer](https://example.invalid "mention [archive]")\n\n'
            '[latest]: latest.md\n[archive]: archive.md\n', encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "FAIL", result)
        self.assertEqual([(error["code"], error.get("surface"))
                          for error in result["errors"]], [("BROKEN_SITE_LINK", "latest")])

    def test_inner_links_prevent_outer_title_masking(self):
        for label in ("[see [latest]]", "[see [inner](latest.md)]"):
            with self.subTest(label=label):
                (self.root / "README.md").write_text(
                    label + '(https://example.invalid "mention [archive]")\n\n'
                    '[latest]: latest.md\n[archive]: archive.md\n', encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "FAIL", result)
                self.assertEqual([(error["code"], error.get("surface"))
                                  for error in result["errors"]],
                                 [("BROKEN_SITE_LINK", "archive"),
                                  ("BROKEN_SITE_LINK", "latest")])

    def test_multiline_reference_destination_does_not_start_a_paragraph(self):
        (self.root / "latest.md").write_text("Synthetic surface.\n", encoding="utf-8")
        (self.root / "README.md").write_text(
            "[latest]\n\n[latest]:\n    latest.md\n    [archive](archive.md)\n",
            encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["site_surfaces"]["latest"].get("links"), ["latest.md"])
        self.assertEqual(result["site_surfaces"]["archive"]["status"], "NOT_PRESENT")

    def test_missing_surface_targets_with_nested_or_escaped_labels_fail(self):
        for content in (
            "[Read [latest] now](latest.md)",
            r"[Read latest\] now](latest.md)",
            r"[Read [latest\]] now](latest.md)",
            "[Read [latest] now][destination]\n\n[destination]: latest.md",
            r"[Read latest\] now][destination]" + "\n\n[destination]: latest.md",
            r"[latest\]][destination\]]" + "\n\n" + r"[destination\]]: latest.md",
            r"[latest\]][]" + "\n\n" + r"[latest\]]: latest.md",
            r"[latest\]]" + "\n\n" + r"[latest\]]: latest.md",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])

    def test_nested_reference_surface_targets_are_checked(self):
        readme = self.root / "README.md"
        target = self.root / "latest.md"
        for reference in (
            "[see [latest]]",
            "[see [latest][]]",
            "[see [Read latest][latest]]",
            "[one [two [LATEST]]]",
        ):
            for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
                with self.subTest(reference=reference, definition=definition):
                    readme.write_text(reference + "\n\n" + definition, encoding="utf-8")
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertIn("BROKEN_SITE_LINK",
                                  [error["code"] for error in result["errors"]])
                    target.write_text("Synthetic surface.\n", encoding="utf-8")
                    try:
                        result = self.audit()
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["errors"], [], result)
                        self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                         ["latest.md"])
                    finally:
                        target.unlink()

    def test_cli_nested_reference_surface_targets_are_checked(self):
        target = self.root / "latest.md"
        for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
            with self.subTest(definition=definition):
                (self.root / "README.md").write_text(
                    "[see [latest]]\n\n" + definition, encoding="utf-8")
                for present in (False, True):
                    with self.subTest(present=present):
                        if present:
                            target.write_text("Synthetic surface.\n", encoding="utf-8")
                        try:
                            completed = subprocess.run(
                                [sys.executable, "-B", str(SCRIPT), "--log", str(self.log),
                                 "--evidence", str(self.index_path), "--root", str(self.root)],
                                cwd=PROJECT_ROOT, capture_output=True, text=True, check=False,
                            )
                            self.assertEqual(completed.stderr, "")
                            self.assertEqual(completed.returncode, 0 if present else 1)
                            result = json.loads(completed.stdout)
                            self.assertEqual(result["status"], "PASS" if present else "FAIL", result)
                            self.assertEqual([error["code"] for error in result["errors"]],
                                             [] if present else ["BROKEN_SITE_LINK"])
                        finally:
                            if present:
                                target.unlink()

    def test_literal_nested_references_are_not_surface_declarations(self):
        for reference in (
            r"[see \[latest\]]",
            "[see `[latest]`]",
            "```markdown\n[see [latest]]\n```",
            "    [see [latest]]",
            "[see [undefined]]",
        ):
            for definition in ("[latest]: latest.md\n", "[latest]:\n  latest.md\n"):
                with self.subTest(reference=reference, definition=definition):
                    (self.root / "README.md").write_text(
                        reference + "\n\n" + definition, encoding="utf-8")
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["errors"], [], result)
                    self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_nested_and_escaped_surface_labels_pass_when_target_exists(self):
        (self.root / "latest.md").write_text("Synthetic surface.\n", encoding="utf-8")
        for content in (
            "[Read [latest] now](latest.md)",
            r"[Read latest\] now](latest.md)",
            "[Read [latest] now][destination]\n\n[destination]: latest.md",
            r"[latest\]][]" + "\n\n" + r"[latest\]]: latest.md",
            r"[latest\]]" + "\n\n" + r"[latest\]]: latest.md",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"].get("links"), ["latest.md"])

    def test_code_only_surface_link_examples_are_ignored(self):
        for style, content in (
            ("inline", "Example: `[latest](latest.md)`\n"),
            ("multiline_inline", "`\n[latest](latest.md)\n`\n"),
            ("fenced", "```markdown\n[latest](latest.md)\n```\n"),
            ("reference", "~~~markdown\n[latest]\n\n[latest]: latest.md\n~~~\n"),
            ("multiline_reference", "~~~markdown\n[latest]\n\n[latest]:\n  latest.md\n~~~\n"),
            ("indented", "    [latest](latest.md)\n"),
            ("tab_indented", "\t[latest](latest.md)\n"),
            ("indented_reference", "    [latest]\n\n    [latest]: latest.md\n"),
            ("indented_multiline_reference", "    [latest]\n\n    [latest]:\n      latest.md\n"),
            ("after_thematic_break", "---\n    [latest](latest.md)\n"),
            ("after_spaced_thematic_break", "* * *\n    [latest](latest.md)\n"),
            ("after_setext_heading", "Example\n===\n    [latest](latest.md)\n"),
            ("after_setext_subheading", "Example\n---\n    [latest](latest.md)\n"),
        ):
            with self.subTest(style=style):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_escaped_backticks_do_not_hide_rendered_surface_links(self):
        target = self.root / "latest.md"
        for content in (
            r"\` [latest](latest.md) \`",
            r"\\\` [latest](latest.md) \\\`",
            r"\` [latest](latest.md) `",
            r"\` [latest] \`" + "\n\n[latest]: latest.md\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertEqual([error["code"] for error in result["errors"]],
                                 ["BROKEN_SITE_LINK"])
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     ["latest.md"])
                finally:
                    target.unlink()

    def test_real_code_spans_with_backslashes_do_not_declare_surfaces(self):
        for content in (
            r"\\` [latest](latest.md) \\`",
            r"` [latest](latest.md) \`",
            r"\`` [latest](latest.md) `",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

    def test_indented_paragraph_continuation_is_not_a_code_block(self):
        for paragraph in ("Read the latest work at", "===", "--"):
            with self.subTest(paragraph=paragraph):
                (self.root / "README.md").write_text(
                    paragraph + "\n    [latest](latest.md)\n", encoding="utf-8")
                self.assert_failure()

    def test_present_declared_local_site_surfaces_pass_and_are_local(self):
        for name, target in (("latest", "latest.md"), ("archive", "archive.md"),
                             ("feed", "feed.xml"), ("sitemap", "sitemap.xml")):
            with self.subTest(surface=name):
                (self.root / target).write_text("Synthetic surface fixture.\n", encoding="utf-8")
                (self.root / "README.md").write_text(f"[{name}]({target})\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"][name]["status"], "PRESENT")
                self.assertEqual(result["site_surfaces"][name]["ownership"], "LOCAL")

    def test_external_site_surface_links_are_reported_without_fetching(self):
        targets = {
            "latest": "https://example.invalid/latest/",
            "archive": "https://example.invalid/archive/",
            "feed": "https://example.invalid/feed.xml",
            "sitemap": "https://example.invalid/sitemap.xml",
        }
        (self.root / "README.md").write_text(
            "\n".join(f"[{name}]({target})" for name, target in targets.items()),
            encoding="utf-8",
        )
        with mock.patch("socket.socket", side_effect=AssertionError("Network access forbidden")) as socket_call, \
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("Fetch forbidden")) as fetch_call:
            result = self.audit()
        socket_call.assert_not_called()
        fetch_call.assert_not_called()
        self.assertEqual(result["status"], "PASS", result)
        for name, target in targets.items():
            with self.subTest(surface=name):
                self.assertEqual(result["site_surfaces"][name]["external_links"], [target])
                self.assertEqual(result["site_surfaces"][name]["status"], "NOT_PRESENT")
                self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")

    def test_absent_local_site_surfaces_remain_not_present_unknown(self):
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        for name in ("latest", "archive", "feed", "sitemap"):
            with self.subTest(surface=name):
                self.assertEqual(result["site_surfaces"][name]["status"], "NOT_PRESENT")
                self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")

    def test_external_autolink_surfaces_are_reported_without_fetching(self):
        targets = {
            "latest": "https://example.invalid/latest/",
            "archive": "https://example.invalid/archive/",
            "feed": "https://example.invalid/feed.xml",
            "sitemap": "https://example.invalid/sitemap.xml",
        }
        (self.root / "README.md").write_text(
            "\n".join(f"<{target}>" for target in targets.values()), encoding="utf-8")
        with mock.patch("socket.socket", side_effect=AssertionError("Network access forbidden")) as socket_call, \
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("Fetch forbidden")) as fetch_call:
            result = self.audit()
        socket_call.assert_not_called()
        fetch_call.assert_not_called()
        self.assertEqual(result["status"], "PASS", result)
        for name, target in targets.items():
            with self.subTest(surface=name):
                self.assertEqual(result["site_surfaces"][name].get("external_links"), [target])
                self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")

    def test_literal_or_invalid_autolinks_are_not_surface_links(self):
        target = "https://example.invalid/latest/"
        for content in (
            f"`<{target}>`", f"```\n<{target}>\n```", f"    <{target}>",
            f"<!-- <{target}> -->", f"<script>\n<{target}>\n</script>",
            f"\\<{target}>", f'<{target} "title">', "<latest.md>",
            f"![<{target}>](badge.svg)",
            f"![<{target}>][icon]\n\n[icon]: badge.svg",
            f'[outer](https://example.invalid "<{target}>")',
            f'[outer][ref]\n\n[ref]: https://example.invalid "<{target}>"',
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertNotIn("external_links", result["site_surfaces"]["latest"])

    def test_decoded_citation_escapes_are_rejected_before_filesystem_probes(self):
        original_is_symlink = Path.is_symlink
        for href in (
            "C%3A%5Cprobe-outside%5Cchecks.json#result",
            "%5C%5Creview-probe.invalid%5Cshare%5Cchecks.json#result",
            "%2F%2Freview-probe.invalid%2Fshare%2Fchecks.json#result",
            "%5Cprobe-outside%5Cchecks.json#result",
            "C%3Achecks.json#result",
            "%2Fprobe-outside%2Fchecks.json#result",
            "..%2F..%2Foutside.json#result",
        ):
            with self.subTest(href=href):
                self.write_log([self.row(href=href)])
                outside_probes = []

                def guarded_is_symlink(path):
                    if not Path(os.path.abspath(path)).is_relative_to(self.root):
                        outside_probes.append(str(path))
                        return False
                    return original_is_symlink(path)

                with mock.patch.object(type(self.root), "is_symlink", guarded_is_symlink):
                    result = self.audit()
                self.assert_failure(result)
                self.assertEqual(outside_probes, [], result)
                self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]])

    def test_source_path_cannot_escape_root(self):
        outside = self.fixture / "outside.json"
        outside.write_bytes(self.receipt_path.read_bytes())
        self.index["sources"]["checks"].update(
            path="../outside.json",
            sha256=hashlib.sha256(outside.read_bytes()).hexdigest(),
        )
        self.write_json(self.index_path, self.index)
        self.write_log([self.row(href="../../outside.json#result")])
        self.assert_failure()

    def test_log_and_index_must_remain_inside_root(self):
        outside_log = self.fixture / f"{WORK_DATE}.md"
        outside_log.write_bytes(self.log.read_bytes())
        self.assert_failure(audit_log(outside_log, self.index_path, self.root))
        outside_index = self.fixture / "index.json"
        outside_index.write_bytes(self.index_path.read_bytes())
        self.assert_failure(audit_log(self.log, outside_index, self.root))

    def test_symlink_source_is_rejected(self):
        link = self.receipt_path.with_name("linked.json")
        try:
            link.symlink_to(self.receipt_path)
        except OSError as error:
            self.skipTest(f"Symlink creation unavailable: {type(error).__name__}")
        self.index["sources"]["checks"]["path"] = "evidence/linked.json"
        self.write_json(self.index_path, self.index)
        self.write_log([self.row(href="../evidence/linked.json#result")])
        self.assert_failure()

    def test_discovered_surface_symlinks_are_not_local(self):
        outside = self.fixture / "outside"
        outside.mkdir()
        (outside / "index.md").write_text("Synthetic surface.\n", encoding="utf-8")
        for name, destination, directory in (
            ("latest.md", outside / "index.md", False),
            ("latest", outside, True),
        ):
            with self.subTest(name=name):
                link = self.root / name
                try:
                    link.symlink_to(destination, target_is_directory=directory)
                except OSError as error:
                    self.skipTest(f"Symlink creation unavailable: {type(error).__name__}")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "FAIL", result)
                    self.assertIn("BROKEN_SITE_LINK",
                                  [error["code"] for error in result["errors"]])
                    self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")
                    self.assertEqual(result["site_surfaces"]["latest"]["ownership"], "UNKNOWN")
                finally:
                    link.unlink()

    def test_audit_does_not_modify_inputs(self):
        paths = (self.log, self.index_path, self.receipt_path)
        before = {path: path.read_bytes() for path in paths}
        self.assertEqual(self.audit()["status"], "PASS")
        self.assertEqual({path: path.read_bytes() for path in paths}, before)

    def test_cli_json_and_exit_codes(self):
        for status, exit_code in (("PASS", 0), ("FAIL", 1), ("SKIP", 0)):
            with self.subTest(status=status):
                self.index["meaningful_work"] = status != "SKIP"
                self.write_json(self.index_path, self.index)
                self.write_log([self.row()] if status != "FAIL" else ["Unsupported claim."])
                if status == "SKIP":
                    self.log.unlink()
                completed = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "--log", str(self.log),
                     "--evidence", str(self.index_path), "--root", str(self.root)],
                    cwd=PROJECT_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(completed.returncode, exit_code, completed.stderr)
                self.assertEqual(json.loads(completed.stdout)["status"], status)


if __name__ == "__main__":
    unittest.main()
