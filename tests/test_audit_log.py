"""Offline release-audit controls using disposable, synthetic receipts only."""

import hashlib
import json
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

    def test_candidate_cannot_claim_other_lifecycle_effects(self):
        for state in ("installed", "deployed", "served", "published"):
            with self.subTest(state=state):
                text = f"The candidate was {state}."
                self.receipt["facts"]["result"]["text"] = text
                self.write_receipt()
                self.write_log([self.row(text)])
                self.assert_failure()

    def test_candidate_rejects_free_prose_lifecycle_nouns_and_synonyms(self):
        for text in (
            "Deployment to production succeeded.", "Installation completed.",
            "The production rollout succeeded.", "The service is now live.",
            "The release reached users.", "Publication is complete.",
            "The candidate passed 2 checks. The service is now live.",
            "The candidate passed 2 checks; production rollout succeeded.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]])
                self.assertEqual(result["source_map"], [])

    def test_candidate_bounded_check_results_pass(self):
        for text in (
            "The candidate passed 0 checks.", "The candidate passed 1 check.",
            "The candidate failed 12 checks.",
            "The candidate passed 12 checks; 0 sends occurred.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(len(result["source_map"]), 1)

    def test_candidate_cannot_claim_released_even_if_receipt_repeats_wording(self):
        for text in (
            "The candidate was released.", "The candidate RELEASED.",
            "Nothing released? Yes, it did.", "The candidate was not only released.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_failure()

    def test_released_citation_label_requires_release_receipt(self):
        self.index["sources"]["released"] = self.index["sources"].pop("checks")
        self.write_json(self.index_path, self.index)
        self.write_log([self.row(source="released", href="../evidence/checks.json#result")])
        self.assert_failure()

    def test_release_receipt_supports_released_wording_and_label(self):
        self.write_claim("The fixture was released.", kind="release", state="shipped")
        self.index["sources"]["released"] = self.index["sources"].pop("checks")
        self.write_json(self.index_path, self.index)
        self.write_log([self.row("The fixture was released.", state="shipped",
                                 source="released", href="../evidence/checks.json#result")])
        self.assertEqual(self.audit()["status"], "PASS")

    def test_direct_negative_released_statements_pass(self):
        for text in ("Nothing released.", "Not yet released.",
                     "The candidate was not released."):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assertEqual(self.audit()["status"], "PASS")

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

    def test_cli_neutral_staged_and_unknown_controls_skip(self):
        for kind, status, state, text in (
            ("plan", "staged", "planned", "Repeat the candidate checks."),
            ("unknown_record", "unknown", "unknown", "The remote state remains unknown."),
        ):
            with self.subTest(kind=kind):
                self.write_claim(text, kind=kind, status=status, state=state)
                self.assert_cli_status("SKIP")

    def test_unmeasured_lifecycle_synonyms_cannot_contribute_to_pass(self):
        for kind, status, state in (
            ("plan", "staged", "planned"),
            ("unknown_record", "unknown", "unknown"),
        ):
            for text in (
                "The production rollout succeeded.", "The service is live.",
                "Installation completed.", "Deployment to production succeeded.",
                "The release reached users.", "Publication is complete.",
                "The service is LIVE.",
                "Repeat the candidate checks; the production rollout succeeded.",
                "The service launched to users.", "The service entered production.",
                "Users can access the service.", "The service is available to users.",
                "The service is accessible to users.", "Service availability is confirmed.",
            ):
                with self.subTest(kind=kind, text=text):
                    path = self.root / "evidence" / "unmeasured.json"
                    self.write_json(path, {
                        "work_date": WORK_DATE,
                        "kind": kind,
                        "facts": {"result": {"status": status, "state": state, "text": text}},
                    })
                    self.index["sources"]["unmeasured"] = {
                        "path": "evidence/unmeasured.json",
                        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    }
                    self.write_json(self.index_path, self.index)
                    self.write_log([self.row(), self.row(text, status.upper(), state,
                                                        source="unmeasured")])
                    result = self.assert_cli_status("FAIL")
                    self.assertEqual([entry["source"] for entry in result["source_map"]],
                                     ["evidence/checks.json"])

    def test_observation_rejects_launch_production_and_availability_claims(self):
        for text in (
            "The service launched to users.",
            "The service entered production.",
            "Users can access the service.",
            "The service was shipped.",
        ):
            with self.subTest(text=text):
                self.write_claim(text, kind="observation", state="observed")
                result = self.assert_cli_status("FAIL")
                self.assertEqual(result["source_map"], [])

    def test_launch_production_and_availability_need_matching_receipts(self):
        for expected_kind, expected_state, text in (
            ("release", "shipped", "The service launch is complete."),
            ("release", "shipped", "The service launched to users."),
            ("deployment", "deployed", "The service entered production."),
            ("served_readback", "served", "Users can access the service."),
            ("served_readback", "served", "The service is accessible to users."),
            ("served_readback", "served", "The service is available to users."),
            ("served_readback", "served", "Service availability is confirmed."),
        ):
            for wording in (text, text.upper()):
                for kind, state in (("observation", "observed"),) + LIFECYCLE_KINDS:
                    with self.subTest(text=wording, kind=kind):
                        self.write_claim(wording, kind=kind, state=state)
                        result = self.audit()
                        if (kind, state) == (expected_kind, expected_state):
                            self.assertEqual(result["status"], "PASS", result)
                            self.assertEqual(result["errors"], [], result)
                            self.assertEqual(result["source_map"], [{
                                "source": "evidence/checks.json",
                                "sha256": self.index["sources"]["checks"]["sha256"],
                                "fact": "result", "destination": f"logs/{WORK_DATE}.md",
                                "line": 7,
                            }])
                        else:
                            self.assert_failure(result)
                            self.assertIn("EVIDENCE", [error["code"]
                                                      for error in result["errors"]])
                            self.assertEqual(result["source_map"], [])

    def test_launch_production_and_availability_labels_need_matching_receipts(self):
        for expected_kind, expected_state, label in (
            ("release", "shipped", "launch"),
            ("release", "shipped", "launched"),
            ("deployment", "deployed", "production"),
            ("served_readback", "served", "access"),
            ("served_readback", "served", "accessible"),
            ("served_readback", "served", "available"),
            ("served_readback", "served", "availability"),
        ):
            for kind, state in (("observation", "observed"),
                                (expected_kind, expected_state)):
                with self.subTest(label=label, kind=kind):
                    text = "The fixture was inspected."
                    self.write_claim(text, kind=kind, state=state)
                    self.index["sources"][label] = dict(self.index["sources"]["checks"])
                    self.write_json(self.index_path, self.index)
                    self.write_log([self.row(text, state=state, source=label,
                                             href="../evidence/checks.json#result")])
                    result = self.audit()
                    if kind == expected_kind:
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(len(result["source_map"]), 1)
                    else:
                        self.assert_failure(result)
                        self.assertIn("EVIDENCE", [error["code"]
                                                  for error in result["errors"]])
                        self.assertEqual(result["source_map"], [])

    def test_lifecycle_paraphrases_require_matching_capabilities(self):
        for expected_kind, expected_state, text in (
            ("deployment", "deployed", "The service rolled out to users."),
            ("deployment", "deployed", "The service was rolled-out to users."),
            ("deployment", "deployed", "The service rolled  out to users."),
            ("served_readback", "served", "Users accessed the service."),
            ("installation", "installed", "The package setup completed on the host."),
            ("installation", "installed", "The package was set up on the host."),
            ("installation", "installed", "The package was set  up on the host."),
            ("publication", "published", "The post became public."),
        ):
            for kind, state in (("observation", "observed"),) + LIFECYCLE_KINDS:
                with self.subTest(text=text, kind=kind):
                    self.write_claim(text, kind=kind, state=state)
                    result = self.audit()
                    if kind == expected_kind:
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["source_map"], [{
                            "source": "evidence/checks.json",
                            "sha256": self.index["sources"]["checks"]["sha256"],
                            "fact": "result", "destination": f"logs/{WORK_DATE}.md",
                            "line": 7,
                        }])
                    else:
                        self.assert_failure(result)
                        self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]])
                        self.assertEqual(result["source_map"], [])

    def test_compound_lifecycle_labels_require_matching_capabilities(self):
        for expected_kind, expected_state, label in (
            ("deployment", "deployed", "productionReadback"),
            ("release", "shipped", "shipped2"),
            ("served_readback", "served", "accessed2"),
            ("installation", "installed", "setupReceipt"),
            ("publication", "published", "publicReadback"),
        ):
            for kind, state in (("observation", "observed"),) + LIFECYCLE_KINDS:
                for source in (label, label.upper()):
                    with self.subTest(label=source, kind=kind):
                        text = "The fixture was inspected."
                        self.write_claim(text, kind=kind, state=state)
                        self.index["sources"][source] = dict(self.index["sources"]["checks"])
                        self.write_json(self.index_path, self.index)
                        self.write_log([self.row(text, state=state, source=source,
                                                 href="../evidence/checks.json#result")])
                        result = self.audit()
                        if kind == expected_kind:
                            self.assertEqual(result["status"], "PASS", result)
                            self.assertEqual(len(result["source_map"]), 1)
                        else:
                            self.assert_failure(result)
                            self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]])
                            self.assertEqual(result["source_map"], [])

    def test_online_prod_use_and_operational_need_matching_receipts(self):
        for expected_kind, expected_state, text in (
            ("served_readback", "served", "The service is online."),
            ("deployment", "deployed", "The build went to prod."),
            ("served_readback", "served", "Customers can use the service."),
            ("served_readback", "served", "The application became operational."),
        ):
            for wording in (text, text.upper()):
                for kind, state in (("observation", "observed"),) + LIFECYCLE_KINDS:
                    with self.subTest(text=wording, kind=kind):
                        self.write_claim(wording, kind=kind, state=state)
                        result = self.audit()
                        if kind == expected_kind:
                            self.assertEqual(result["status"], "PASS", result)
                            self.assertEqual(result["errors"], [], result)
                            self.assertEqual(result["source_map"], [{
                                "source": "evidence/checks.json",
                                "sha256": self.index["sources"]["checks"]["sha256"],
                                "fact": "result", "destination": f"logs/{WORK_DATE}.md",
                                "line": 7,
                            }])
                        else:
                            self.assert_failure(result)
                            self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]])
                            self.assertEqual(result["source_map"], [])

    def test_http_responses_and_site_posts_need_matching_receipts(self):
        for expected_kind, text in (
            ("served_readback", "The endpoint returned HTTP 200."),
            ("served_readback", "The endpoint returns HTTP 200."),
            ("served_readback", "The endpoint responded with HTTP 404."),
            ("publication", "The article was posted to the site."),
            ("publication", "The article was posted to the website."),
            ("publication", "The article posts to the site."),
        ):
            for wording in (text, text.upper()):
                for kind, state in (("observation", "observed"),) + LIFECYCLE_KINDS:
                    with self.subTest(text=wording, kind=kind):
                        self.write_claim(wording, kind=kind, state=state)
                        result = self.audit()
                        if kind == expected_kind:
                            self.assertEqual(result["status"], "PASS", result)
                            self.assertEqual(result["errors"], [], result)
                            self.assertEqual(result["source_map"], [{
                                "source": "evidence/checks.json",
                                "sha256": self.index["sources"]["checks"]["sha256"],
                                "fact": "result", "destination": f"logs/{WORK_DATE}.md",
                                "line": 7,
                            }])
                        else:
                            self.assert_failure(result)
                            self.assertIn("EVIDENCE", [error["code"]
                                                      for error in result["errors"]])
                            self.assertEqual(result["source_map"], [])

    def test_neutral_observations_are_not_lifecycle_claims(self):
        for text in ("The prototype is productive.", "The customer use case was recorded.",
                     "The offline fixture was inspected."):
            with self.subTest(text=text):
                self.write_claim(text, kind="observation", state="observed")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(len(result["source_map"]), 1)

    def test_lifecycle_synonyms_pass_only_with_matching_receipts(self):
        for kind, state, text in (
            ("installation", "installed", "Installation completed."),
            ("deployment", "deployed", "Deployment to production succeeded."),
            ("deployment", "deployed", "The production rollout succeeded."),
            ("served_readback", "served", "The service is live."),
            ("release", "shipped", "The release reached users."),
            ("publication", "published", "Publication is complete."),
        ):
            with self.subTest(kind=kind, text=text):
                self.write_claim(text, kind=kind, state=state)
                result = self.assert_cli_status("PASS")
                self.assertEqual(len(result["source_map"]), 1)
                self.write_claim(text)
                self.assert_cli_status("FAIL")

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
        text = "The candidate passed 3 checks; 0 sends occurred."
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

    def test_character_reference_surface_destinations_are_checked(self):
        for encoded, decoded, surface in (
            ("f&#101;ed.xml", "feed.xml", "feed"),
            ("f&#x65;ed.xml", "feed.xml", "feed"),
            ("feed&period;xml", "feed.xml", "feed"),
            ("archive&sol;index.md", "archive/index.md", "archive"),
        ):
            for content in (
                f"[surface]({encoded})",
                f"[surface](<{encoded}>)",
                f"[surface][target]\n\n[target]: {encoded}",
                f"[surface][target]\n\n[target]:\n  <{encoded}>",
            ):
                with self.subTest(content=content):
                    (self.root / "README.md").write_text(content, encoding="utf-8")
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                    target = self.root / decoded
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("Synthetic surface.\n", encoding="utf-8")
                    try:
                        result = self.audit()
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["site_surfaces"][surface].get("links"), [decoded])
                    finally:
                        target.unlink()

    def test_character_references_preserve_escapes_and_decode_once(self):
        for content in (
            r"[feed](f\&#101;ed.xml)",
            "[feed](f&amp;#101;ed.xml)",
            "`[feed](f&#101;ed.xml)`",
            "<!-- [feed](f&#101;ed.xml) -->",
            "<https://example.invalid/f&#101;ed.xml>",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")
                self.assertNotIn("external_links", result["site_surfaces"]["feed"])

    def test_multiline_inline_surface_destinations_are_checked(self):
        for content in (
            "[feed](\nfeed.xml\n)",
            "[feed](\n  <feed.xml>\n)",
            "[feed]( \t\n\tfeed.xml\n)",
            '[feed](\nfeed.xml\n"Synthetic title"\n)',
            "[feed](\nf&#101;ed.xml\n)",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                target = self.root / "feed.xml"
                target.write_text("Synthetic feed.\n", encoding="utf-8")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["site_surfaces"]["feed"].get("links"), ["feed.xml"])
                finally:
                    target.unlink()

    def test_inline_destinations_cannot_skip_a_blank_line(self):
        for content in ("[feed](\n\nfeed.xml)", "[feed](feed.xml\n\n)"):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")

    def test_multiline_surface_labels_are_checked(self):
        for content in (
            "[feed\nsurface](feed.xml)",
            "[Read\n[feed] now](feed.xml)",
            "[feed\nsurface][target]\n\n[target]: feed.xml",
            "[feed surface][target\nlabel]\n\n[target label]: feed.xml",
            "[feed\nsurface][]\n\n[feed surface]: feed.xml",
            "[feed\nsurface]\n\n[feed surface]: feed.xml",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                target = self.root / "feed.xml"
                target.write_text("Synthetic feed.\n", encoding="utf-8")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["site_surfaces"]["feed"].get("links"), ["feed.xml"])
                finally:
                    target.unlink()

    def test_surface_labels_cannot_cross_blank_lines_or_code_blocks(self):
        for content in (
            "[feed\n\nsurface](feed.xml)",
            "[feed\n \t\nsurface](feed.xml)",
            "[feed\n```markdown\nexample\n```\nsurface](feed.xml)",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")

    def test_missing_reference_style_surface_targets_fail(self):
        for style, content in (
            ("full", "[Read latest][destination]\n\n[destination]: latest.md\n"),
            ("collapsed", "[latest][]\n\n[latest]: latest.md\n"),
            ("shortcut", "[latest]\n\n[latest]: latest.md\n"),
        ):
            with self.subTest(style=style):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                self.assert_failure()

    def test_container_reference_definitions_check_local_surfaces(self):
        target = self.root / "feed.xml"
        for definition in (
            "> [target]: feed.xml",
            "> > [target]: feed.xml",
            "- [target]: feed.xml",
            "1. [target]: feed.xml",
            "- > [target]: feed.xml",
            "> [target]:\n>   feed.xml",
        ):
            for present in (False, True):
                with self.subTest(definition=definition, present=present):
                    target.unlink(missing_ok=True)
                    if present:
                        target.write_text("Synthetic feed.\n", encoding="utf-8")
                    (self.root / "README.md").write_text(
                        "[feed][target]\n\n" + definition + "\n", encoding="utf-8")
                    result = self.audit()
                    if present:
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["site_surfaces"]["feed"].get("links"),
                                         ["feed.xml"])
                    else:
                        self.assert_failure(result)
                        self.assertIn("BROKEN_SITE_LINK", [error["code"]
                                                          for error in result["errors"]])

    def test_container_code_and_comments_do_not_define_references(self):
        for definition in (
            "> ```markdown\n> [target]: feed.xml\n> ```",
            "- ~~~markdown\n  [target]: feed.xml\n  ~~~",
            ">     [target]: feed.xml",
            "> <!--\n> [target]: feed.xml\n> -->",
        ):
            with self.subTest(definition=definition):
                (self.root / "README.md").write_text(
                    "[feed][target]\n\n" + definition + "\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")

    def test_reference_destinations_on_next_line_check_missing_surfaces(self):
        for destination in ("  feed.xml", "    feed.xml", "\t<feed.xml>", "feed.xml"):
            with self.subTest(destination=destination):
                (self.root / "README.md").write_text(
                    "[feed][target]\n\n[target]:\n" + destination + "\n", encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])

    def test_reference_destinations_on_next_line_pass_with_regular_target(self):
        (self.root / "feed.xml").write_text("Synthetic feed.\n", encoding="utf-8")
        for destination in ("  feed.xml", "    feed.xml", "\t<feed.xml>", "feed.xml"):
            with self.subTest(destination=destination):
                (self.root / "README.md").write_text(
                    "[feed][target]\n\n[target]:\n" + destination + "\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"].get("links"), ["feed.xml"])

    def test_reference_destination_cannot_skip_a_blank_line(self):
        (self.root / "README.md").write_text(
            "[feed][target]\n\n[target]:\n\n  feed.xml\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")

    def test_surface_links_inside_html_comments_are_ignored(self):
        for content in (
            "<!-- [feed](feed.xml) -->",
            "Text <!-- [feed](feed.xml) --> continues.",
            "<!--\n[feed](feed.xml)\n-->",
            "<!-- [feed][target] -->\n\n[target]: feed.xml",
            "[feed][target]\n\n<!--\n[target]:\n  feed.xml\n-->",
            "<!--\n```markdown\n[feed](feed.xml)\n-->",
            "<!-- ` [feed](feed.xml) -->",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")

    def test_html_comments_do_not_hide_active_surface_links(self):
        for content in (
            "<!-- closed --> [feed](feed.xml)",
            "   <!-- [archive](archive.md) --> [feed](feed.xml)",
            "<!--\n[archive](archive.md)\n--> [feed](feed.xml)",
            "<!-- closed --><!-- [archive](archive.md) --> [feed][target]\n\n[target]: feed.xml",
            "<!-- closed --> `[archive](archive.md)` [feed](feed.xml)",
            "Text <!-- hidden --> [feed](feed.xml)",
            "[feed](feed.xml) <!-- hidden -->",
            "<!--\n```markdown\n-->\n[feed](feed.xml)",
            "Text <!-- ` hidden --> [feed](feed.xml) `",
            "`<!--`\n[feed](feed.xml)",
            "```markdown\n<!--\n```\n[feed](feed.xml)",
            "    <!--\n\n[feed](feed.xml)",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])

    def test_surface_links_after_closed_block_comments_pass_when_target_exists(self):
        (self.root / "feed.xml").write_text("Synthetic surface.\n", encoding="utf-8")
        for content in (
            "<!-- [archive](archive.md) --> [feed](feed.xml)",
            "<!--\n[archive](archive.md)\n--> [feed](feed.xml)",
            "<!-- closed --><!-- [archive](archive.md) --> [feed][target]\n\n[target]: feed.xml",
            "<!-- closed --> `[archive](archive.md)` [feed](feed.xml)",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"].get("links"), ["feed.xml"])
                self.assertEqual(result["site_surfaces"]["archive"]["status"], "NOT_PRESENT")

    def test_invalid_fence_and_inline_comment_openers_do_not_hide_surface_links(self):
        target = self.root / "feed.xml"
        for content in (
            "```mark`down\n[feed](feed.xml)\n```",
            "   ```mark`down\n[feed](feed.xml)",
            "Text <!--> [feed](feed.xml)",
            "Text <!---> [feed](feed.xml)",
            "> ```markdown\n> example\n\n[feed](feed.xml)",
            "- ```markdown\n  example\n\n[feed](feed.xml)",
        ):
            for present in (False, True):
                with self.subTest(content=content, present=present):
                    target.unlink(missing_ok=True)
                    if present:
                        target.write_text("Synthetic feed.\n", encoding="utf-8")
                    (self.root / "README.md").write_text(content, encoding="utf-8")
                    result = self.audit()
                    if present:
                        self.assertEqual(result["status"], "PASS", result)
                        self.assertEqual(result["site_surfaces"]["feed"].get("links"),
                                         ["feed.xml"])
                    else:
                        self.assert_failure(result)
                        self.assertIn("BROKEN_SITE_LINK", [error["code"]
                                                          for error in result["errors"]])

    def test_valid_fences_and_block_comment_openers_still_hide_examples(self):
        for content in (
            "```markdown\n[feed](feed.xml)\n```",
            "~~~mark`down\n[feed](feed.xml)\n~~~",
            "Text <!-- [feed](feed.xml) -->",
            "Text <!----> <!-- [feed](feed.xml) -->",
            "<!-->\n[feed](feed.xml)\n-->",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")

    def test_multiline_code_comments_do_not_hide_following_surface_links(self):
        for content in (
            "`literal\ncontinued <!-- token\nend`\n[feed](feed.xml)",
            "Text ``literal\ncontinued ` <!-- token\nend`` [feed](feed.xml)",
            "Text `literal <!-- token\nend`\n[feed](feed.xml)",
            "Example: `literal\n*_-\ncontinued <!-- token\nend`\n[feed](feed.xml)",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                target = self.root / "feed.xml"
                target.write_text("Synthetic feed.\n", encoding="utf-8")
                try:
                    result = self.audit()
                    self.assertEqual(result["status"], "PASS", result)
                    self.assertEqual(result["site_surfaces"]["feed"].get("links"), ["feed.xml"])
                finally:
                    target.unlink()

    def test_multiline_code_surface_examples_and_real_comments_are_ignored(self):
        for content in (
            "Example: `literal\n[feed](feed.xml)\nend`",
            "Example: ``literal\n` [feed](feed.xml)\nend``",
            "Example: `literal\nend` <!-- [feed](feed.xml) -->",
            "Example: `literal\nend` <!--\n[feed](feed.xml)\n-->",
            "Example: `unclosed <!--\n[feed](feed.xml)\n-->",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"]["status"], "NOT_PRESENT")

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
            ("double_backticks", "Example: ``[latest](latest.md)``\n"),
            ("longer_inner_run", "Example: `` ``` [latest](latest.md) ``\n"),
            ("shorter_inner_run", "Example: ``` `` [latest](latest.md) ```\n"),
            ("fenced", "```markdown\n[latest](latest.md)\n```\n"),
            ("reference", "~~~markdown\n[latest]\n\n[latest]: latest.md\n~~~\n"),
            ("indented", "    [latest](latest.md)\n"),
            ("tab_indented", "\t[latest](latest.md)\n"),
            ("indented_reference", "    [latest]\n\n    [latest]: latest.md\n"),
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

    def test_mismatched_backticks_do_not_hide_missing_surface_links(self):
        for content in (
            "`` [feed](feed.xml) ```",
            "Example: ` [feed](feed.xml) ``",
            "Example: `` [feed](feed.xml) `",
            "Example: ``` [feed](feed.xml) ``",
            "Example: `` [feed][target] ```\n\n[target]: feed.xml",
            "Example: `` <https://example.invalid/feed.xml> ``` [feed](feed.xml)",
            "Example: `literal\n\n[feed](feed.xml)\nend`",
            "Example: `literal\n```markdown\nexample\n```\n[feed](feed.xml)\nend`",
            "Example: `literal\n# Heading\n[feed](feed.xml)\nend`",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                self.assertEqual(result["site_surfaces"]["feed"]["ownership"], "UNKNOWN")

    def test_surface_links_between_mismatched_backticks_pass_when_target_exists(self):
        (self.root / "feed.xml").write_text("Synthetic surface.\n", encoding="utf-8")
        for content in (
            "`` [feed](feed.xml) ```",
            "Example: ``` [feed](feed.xml) ``",
            "Example: `` [feed][target] ```\n\n[target]: feed.xml",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["feed"].get("links"), ["feed.xml"])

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

    def test_discovered_regular_site_surfaces_pass_without_readme_links(self):
        targets = {"latest": "latest/index.md", "archive": "archive.html",
                   "feed": "feed.xml", "sitemap": "sitemap.xml"}
        for target in targets.values():
            path = self.root / target
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("Synthetic surface fixture.\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        for name, target in targets.items():
            with self.subTest(surface=name):
                self.assertEqual(result["site_surfaces"][name], {
                    "status": "PRESENT", "ownership": "LOCAL", "paths": [target],
                })

    def test_discovered_surface_directories_are_rejected(self):
        for name, target in (("latest", "latest/index.md"), ("archive", "archive.html"),
                             ("feed", "feed.xml"), ("sitemap", "sitemap.xml")):
            with self.subTest(surface=name):
                path = self.root / target
                path.mkdir(parents=True)
                try:
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                    self.assertEqual(result["site_surfaces"][name]["status"], "NOT_PRESENT")
                    self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")
                    self.assertNotIn("paths", result["site_surfaces"][name])
                finally:
                    path.rmdir()

    def test_declared_surface_directories_are_rejected(self):
        for name in ("latest", "archive", "feed", "sitemap"):
            with self.subTest(surface=name):
                target = f"{name}/synthetic-directory"
                (self.root / target).mkdir(parents=True)
                (self.root / "README.md").write_text(f"[{name}]({target})\n", encoding="utf-8")
                result = self.audit()
                self.assert_failure(result)
                self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")
                self.assertNotIn("links", result["site_surfaces"][name])

    def test_discovered_symlink_surfaces_are_rejected_without_readme_links(self):
        outside = self.fixture / "external.xml"
        outside.write_text("External synthetic surface.\n", encoding="utf-8")
        for name, target in (("latest", "latest.md"), ("archive", "archive.html"),
                             ("feed", "feed.xml"), ("sitemap", "sitemap.xml")):
            for destination in (outside, self.receipt_path, self.fixture / "missing.xml"):
                with self.subTest(surface=name, destination=destination.name):
                    link = self.root / target
                    try:
                        link.symlink_to(destination)
                    except OSError as error:
                        self.skipTest(f"Symlink creation unavailable: {type(error).__name__}")
                    try:
                        result = self.audit()
                        self.assert_failure(result)
                        self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                        self.assertEqual(result["site_surfaces"][name]["status"], "NOT_PRESENT")
                        self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")
                        self.assertNotIn("paths", result["site_surfaces"][name])
                    finally:
                        link.unlink()

    def test_discovered_surface_symlink_ancestors_are_rejected(self):
        outside = self.fixture / "external-site"
        outside.mkdir()
        (outside / "index.html").write_text("External synthetic surface.\n", encoding="utf-8")
        for name in ("latest", "archive"):
            with self.subTest(surface=name):
                link = self.root / name
                try:
                    link.symlink_to(outside, target_is_directory=True)
                except OSError as error:
                    self.skipTest(f"Symlink creation unavailable: {type(error).__name__}")
                try:
                    result = self.audit()
                    self.assert_failure(result)
                    self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
                    self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")
                    self.assertNotIn("paths", result["site_surfaces"][name])
                finally:
                    link.unlink()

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

    def test_external_site_surface_autolinks_are_reported_without_fetching(self):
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
                self.assertEqual(result["site_surfaces"][name]["status"], "NOT_PRESENT")
                self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")

    def test_code_and_escaped_surface_autolinks_are_ignored(self):
        target = "https://example.invalid/feed.xml"
        for content in (f"`<{target}>`", f"```markdown\n<{target}>\n```",
                        f"    <{target}>", f"\\<{target}>"):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertNotIn("external_links", result["site_surfaces"]["feed"])

    def test_absent_local_site_surfaces_remain_not_present_unknown(self):
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        for name in ("latest", "archive", "feed", "sitemap"):
            with self.subTest(surface=name):
                self.assertEqual(result["site_surfaces"][name]["status"], "NOT_PRESENT")
                self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")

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

    def test_alternate_data_stream_source_is_rejected(self):
        carrier = self.root / "evidence" / "carrier.txt"
        carrier.write_text("Synthetic carrier.\n", encoding="utf-8")
        stream = carrier.with_name("carrier.txt:checks.json")
        stream.write_bytes(self.receipt_path.read_bytes())
        if sys.platform == "win32":
            self.assertNotIn(stream.name, [path.name for path in carrier.parent.iterdir()])
        self.index["sources"]["checks"]["path"] = "evidence/carrier.txt:checks.json"
        self.write_json(self.index_path, self.index)
        self.write_log([self.row(href="../evidence/carrier.txt:checks.json#result")])
        result = self.audit()
        self.assert_failure(result)
        self.assertIn("EVIDENCE", [error["code"] for error in result["errors"]])
        self.assertEqual(result["source_map"], [])

    def test_percent_encoded_alternate_data_stream_surface_link_is_rejected(self):
        carrier = self.root / "feed.txt"
        carrier.write_text("Synthetic carrier.\n", encoding="utf-8")
        carrier.with_name("feed.txt:checks.json").write_text("{}", encoding="utf-8")
        (self.root / "README.md").write_text(
            "[feed](feed.txt%3Achecks.json)\n", encoding="utf-8")
        result = self.audit()
        self.assert_failure(result)
        self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
        self.assertEqual(result["site_surfaces"]["feed"]["ownership"], "UNKNOWN")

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
