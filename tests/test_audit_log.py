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
REPEATED_LIFECYCLE_CLAIMS = (
    ("installation", "installed", (
        "We did reinstall the candidate.",
        "The candidate reinstalls today.",
        "The candidate was reinstalled.",
        "We are reinstalling the candidate.",
    )),
    ("release", "shipped", (
        "We did rerelease the candidate.",
        "The candidate rereleases today.",
        "The candidate was rereleased.",
        "We are rereleasing the candidate.",
        "We did reship the candidate.",
        "The candidate reships today.",
        "The candidate was reshipped.",
        "We are reshipping the candidate.",
    )),
)
NOMINAL_AND_PREFIXED_LIFECYCLE_CLAIMS = (
    ("installation", "installed", (
        "The candidate's installation completed.",
        "The candidate's reinstallation completed.",
        "The candidate's preinstallation completed.",
        "The candidate's reinstallations completed.",
        "The candidate was preinstalled.",
    )),
    ("deployment", "deployed", (
        "The candidate's deployment completed.",
        "The candidate's redeployment completed.",
        "The candidate's predeployments completed.",
        "The candidate was predeployed.",
    )),
    ("release", "shipped", (
        "The candidate's shipment completed.",
        "The candidate's reshipment completed.",
        "The candidate's preshipments completed.",
        "The candidate's prerelease completed.",
        "The candidate's prereleases completed.",
        "The candidate was prereleased.",
        "The candidate was preshipped.",
    )),
    ("publication", "published", (
        "The candidate's publication completed.",
        "The candidate's republication completed.",
        "The candidate's prepublications completed.",
        "The candidate was prepublished.",
    )),
)
LIFECYCLE_SYNONYM_CLAIMS = (
    ("deployment", "deployed", (
        "The candidate went live in production.",
        "The candidate has gone live in production.",
        "The candidate is now live in production.",
        "The candidate became live in production.",
        "The candidate was made live in production.",
        "The candidate rollout completed.",
        "The candidate was rolled out to users.",
        "We are rolling out the candidate.",
        "The candidate entered production.",
        "We did enter production.",
        "The candidate enters production today.",
        "The candidate is entering production.",
        "The candidate was promoted to production.",
        "We promote to production.",
        "The pipeline promotes to production.",
        "We are promoting to production.",
        "The candidate was pushed to production.",
        "The candidate was put into production.",
        "The candidate moved into production.",
        "The candidate is now in production.",
        "The candidate is currently in production.",
        "The candidate is already in production.",
        "The candidate is still in production.",
        "The candidate remains in production.",
        "The candidate has remained in production.",
        "The candidate is remaining in production.",
        "The candidate stays in production.",
        "The candidate was already running in production.",
        "The candidate started running in production.",
        "The candidate began running in production.",
        "The candidate keeps running in production.",
        "The candidate continues to run in production.",
        "The candidate went into production.",
        "The candidate has gone into production.",
        "The pipeline pushes to production.",
        "We are putting into production.",
        "The candidate moves into production.",
        "The candidate is going into production.",
        "The candidate went to production.",
        "The candidate moved to production.",
        "The candidate was promoted into production.",
        "The candidate was pushed into production.",
        "The candidate was put in production.",
        "The candidate is running in production.",
        "The candidate runs in production.",
        "The candidate ran in production.",
        "We run in production.",
        "The candidate's promotion to production completed.",
        "The candidate's promotion into production completed.",
        "The candidate's entry into production completed.",
        "The candidate's promotions to production completed.",
        "The candidate's entries into production completed.",
        "The candidate is officially in production.",
        "The candidate is running successfully in production.",
        "The candidate was promoted directly to production.",
        "The candidate operates in production.",
        "The candidate continues in production.",
        "The candidate has officially been running successfully in production.",
    )),
    ("release", "shipped", (
        "The candidate was launched to users.",
        "We did launch the candidate to users.",
        "The candidate's launch completed.",
        "The candidate was relaunched to users.",
        "The candidate reached general availability.",
        "The candidate is now generally available.",
        "The candidate is currently generally available.",
        "The candidate is already generally available.",
        "The candidate is still generally available.",
        "The candidate remains generally available.",
        "The candidate has remained generally available.",
        "The candidate is remaining generally available.",
        "The candidate stays generally available.",
        "The candidate continues to be generally available.",
        "The candidate started being generally available.",
        "The candidate was made generally available to users.",
        "The candidate became generally available to users.",
        "The candidate has become generally available to users.",
        "The candidate becomes generally available to users.",
        "The candidate is becoming generally available to users.",
        "The candidate hit general availability.",
        "The candidate hits general availability today.",
        "The candidate is hitting general availability.",
        "The candidate achieved general availability.",
        "The candidate attained general availability.",
        "General availability was achieved.",
        "General availability has been attained.",
        "The candidate achieves general availability.",
        "The candidate attains general availability.",
        "The candidate is achieving general availability.",
        "The candidate is attaining general availability.",
        "The candidate became general availability.",
        "General availability was reached.",
        "General availability has been reached.",
        "The candidate entered general availability.",
        "The candidate graduated to general availability.",
        "The candidate's graduation to general availability completed.",
        "The candidate's attainment of general availability completed.",
        "The candidate's achievement of general availability completed.",
        "The candidate's graduations to general availability completed.",
        "The candidate's attainments of general availability completed.",
        "The candidate's achievements of general availability completed.",
        "General availability was hit.",
        "General availability has been hit.",
        "General availability has officially been reached.",
        "General availability has been officially reached.",
        "The generally available candidate passed checks.",
        "General availability continues.",
        "General availability has officially continued.",
        "The candidate is officially generally available.",
    )),
)
NEGATIVE_LIFECYCLE_OUTCOMES = (
    ("installation", "installed", "installation"),
    ("deployment", "deployed", "deployment"),
    ("served_readback", "served", "serving"),
    ("release", "shipped", "release"),
    ("release", "shipped", "shipping"),
    ("publication", "published", "publication"),
    ("deployment", "deployed", "promotion to production"),
    ("deployment", "deployed", "entry into production"),
    ("release", "shipped", "graduation to general availability"),
    ("release", "shipped", "attainment of general availability"),
    ("release", "shipped", "achievement of general availability"),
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

    def assert_cli_status(self, status, error_code="EVIDENCE"):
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
            self.assertIn(error_code, [error["code"] for error in result["errors"]], result)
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

    def test_cli_candidate_rejects_repeated_lifecycle_claims(self):
        for _, _, claims in REPEATED_LIFECYCLE_CLAIMS:
            for text in claims:
                with self.subTest(text=text):
                    self.write_claim(text)
                    self.assert_cli_status("FAIL")

    def test_cli_matching_receipts_accept_repeated_lifecycle_claims(self):
        for kind, state, claims in REPEATED_LIFECYCLE_CLAIMS:
            for text in claims:
                with self.subTest(kind=kind, text=text):
                    self.write_claim(text, kind=kind, state=state)
                    self.assert_cli_status("PASS")

    def test_cli_repeated_lifecycle_claims_require_the_matching_proof(self):
        for text, kind, state in (
            ("The candidate was reinstalled.", "release", "shipped"),
            ("The candidate was rereleased.", "installation", "installed"),
            ("The candidate was reshipped.", "installation", "installed"),
        ):
            with self.subTest(text=text, kind=kind):
                self.write_claim(text, kind=kind, state=state)
                self.assert_cli_status("FAIL")

    def test_cli_measured_candidate_repeated_lifecycle_negatives_pass(self):
        for word in ("reinstalled", "rereleased", "reshipped"):
            with self.subTest(word=word):
                self.write_claim(f"The candidate was not {word}.")
                self.assert_cli_status("PASS")

    def test_cli_nominal_and_prefixed_lifecycle_claims_require_matching_proof(self):
        for kind, state, claims in NOMINAL_AND_PREFIXED_LIFECYCLE_CLAIMS:
            for text in claims:
                with self.subTest(kind=kind, text=text):
                    self.write_claim(text)
                    self.assert_cli_status("FAIL")
                    wrong_kind, wrong_state = (
                        ("release", "shipped") if state != "shipped"
                        else ("installation", "installed")
                    )
                    self.write_claim(text, kind=wrong_kind, state=wrong_state)
                    self.assert_cli_status("FAIL")
                    self.write_claim(text, kind=kind, state=state)
                    self.assert_cli_status("PASS")

    def test_cli_negative_lifecycle_assertions_contradict_receipt_state(self):
        for kind, state in LIFECYCLE_KINDS:
            for text in (
                f"Nothing {state}.",
                f"Nothing was {state}.",
                f"The candidate was not {state}.",
                f"The fixture is not yet {state}.",
                f"Never {state}.",
                f"The candidate was never {state}.",
                f"The candidate wasn't {state}.",
                f"The candidate hasn't been {state}.",
                f"The candidate has never been {state}.",
                f"The candidate was not {state}, so checks stopped.",
                f"Checks completed. Nothing {state}.",
                f"Nothing {state}. Checks completed.",
            ):
                with self.subTest(kind=kind, text=text):
                    self.write_claim(text, kind=kind, state=state)
                    self.assert_cli_status("FAIL")

    def test_cli_lifecycle_synonyms_require_matching_capability(self):
        for kind, state, claims in LIFECYCLE_SYNONYM_CLAIMS:
            for text in claims:
                for proof_kind, proof_status, proof_state in (
                    ("candidate_test", "actual", "candidate"),
                    ("plan", "staged", "planned"),
                    ("unknown_record", "unknown", "unknown"),
                    *[(other_kind, "actual", other_state)
                      for other_kind, other_state in LIFECYCLE_KINDS],
                ):
                    with self.subTest(text=text, proof=proof_kind):
                        self.write_claim(text, kind=proof_kind, status=proof_status,
                                         state=proof_state)
                        self.assert_cli_status("PASS" if proof_kind == kind else "FAIL")

    def test_cli_negative_lifecycle_outcomes_contradict_matching_receipts(self):
        for kind, state, noun in NEGATIVE_LIFECYCLE_OUTCOMES:
            for text in (
                f"No {noun} occurred.",
                f"{noun.capitalize()} did not occur.",
                f"The {noun} did not happen.",
                f"The {noun} has not yet occurred.",
                f"The {noun} never completed.",
                f"The {noun} didn't happen.",
                f"Checks completed. No {noun} occurred.",
                f"The {noun} did not happen, so checks stopped.",
            ):
                with self.subTest(kind=kind, text=text):
                    self.write_claim(text, kind=kind, state=state)
                    self.assert_cli_status("FAIL")

    def test_cli_unprefixed_negative_states_contradict_matching_receipts(self):
        for kind, state, word in (
            ("installation", "installed", "uninstalled"),
            ("deployment", "deployed", "undeployed"),
            ("release", "shipped", "unreleased"),
            ("publication", "published", "unpublished"),
        ):
            for text in (
                f"The candidate remained {word}.",
                f"The candidate was {word}.",
                f"Checks completed. The candidate remained {word}.",
            ):
                with self.subTest(kind=kind, text=text):
                    self.write_claim(text, kind=kind, state=state)
                    self.assert_cli_status("FAIL")
                    self.write_claim(text)
                    self.assert_cli_status("PASS")

    def test_cli_negated_unprefixed_lifecycle_states_are_rejected(self):
        for kind, state, word in (
            ("installation", "installed", "uninstalled"),
            ("deployment", "deployed", "undeployed"),
            ("release", "shipped", "unreleased"),
            ("publication", "published", "unpublished"),
        ):
            for text in (
                f"The candidate was not {word}.",
                f"The candidate is no longer {word}.",
                f"The candidate was not yet {word}.",
                f"The candidate wasn't {word}.",
                f"The candidate has not been {word}.",
                f"The candidate has never been {word}.",
            ):
                for proof_kind, proof_state in (("candidate_test", "candidate"), (kind, state)):
                    with self.subTest(text=text, proof=proof_kind):
                        self.write_claim(text, kind=proof_kind, state=proof_state)
                        self.assert_cli_status("FAIL")

    def test_cli_measured_candidate_negative_lifecycle_outcomes_pass(self):
        for _, _, noun in NEGATIVE_LIFECYCLE_OUTCOMES:
            for text in (
                f"No {noun} occurred.",
                f"{noun.capitalize()} did not occur.",
                f"The {noun} did not happen.",
            ):
                with self.subTest(text=text):
                    self.write_claim(text)
                    self.assert_cli_status("PASS")

    def test_cli_negative_outcome_exemption_requires_one_whole_assertion(self):
        for text in (
            "No release occurred?",
            "No release occurred. The candidate was launched to users.",
            "The release did not happen; the candidate went live instead.",
            "The release did not happen. Actually it did.",
            "The candidate has never been in production?",
            "The candidate has never been in production; it went to production.",
            "The candidate has not yet been in production. It is running in production.",
            "The candidate never reached general availability, but it was released.",
            "The candidate has not become generally available. Actually it has.",
            "The candidate is not currently in production?",
            "The candidate is not currently in production. It is already in production.",
            "The candidate does not remain generally available; it is already generally available.",
            "The candidate did not start running in production. Actually it did.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("FAIL")

    def test_cli_negative_live_predicates_require_measured_candidate_proof(self):
        for text in (
            "The candidate was not live.",
            "The fixture is not yet live.",
            "The candidate did not go live.",
            "No rollout occurred.",
        ):
            for kind, status, state in (
                ("candidate_test", "actual", "candidate"),
                ("deployment", "actual", "deployed"),
                ("plan", "staged", "planned"),
                ("unknown_record", "unknown", "unknown"),
            ):
                with self.subTest(text=text, proof=kind):
                    self.write_claim(text, kind=kind, status=status, state=state)
                    self.assert_cli_status("PASS" if kind == "candidate_test" else "FAIL")

    def test_cli_negative_availability_and_production_claims_require_candidate_proof(self):
        for text in (
            "The candidate did not become generally available.",
            "The candidate did not hit general availability.",
            "The candidate did not enter production.",
            "The candidate was not promoted to production.",
            "The candidate did not achieve general availability.",
            "The candidate did not attain general availability.",
            "General availability was not achieved.",
            "General availability has never been attained.",
            "The candidate was not pushed to production.",
            "The candidate was not put into production.",
            "The candidate did not move into production.",
            "The candidate is not yet in production.",
            "The candidate is not currently in production.",
            "The candidate is currently not in production.",
            "The candidate is not still running in production.",
            "The candidate has never remained in production.",
            "The candidate did not start running in production.",
            "The candidate does not continue to run in production.",
            "The candidate is not already generally available.",
            "The candidate is already not generally available.",
            "The candidate does not remain generally available.",
            "The candidate does not continue to be generally available.",
            "The candidate did not go into production.",
            "The candidate has never been in production.",
            "The candidate has not yet been in production.",
            "The candidate had never been in production.",
            "The candidate has never been live.",
            "The candidate never reached general availability.",
            "The candidate never entered production.",
            "The candidate has not become generally available.",
            "The candidate has never become generally available.",
            "The candidate hasn't become generally available.",
            "The candidate hasn't yet been in production.",
            "General availability was not reached.",
            "General availability has not yet been reached.",
            "The candidate did not enter general availability.",
            "The candidate never graduated to general availability.",
            "The candidate was never promoted into production.",
            "The candidate was not pushed into production.",
            "The candidate was not put in production.",
            "The candidate has not been running in production.",
            "The candidate does not run in production.",
            "The candidate did not run in production.",
            "The candidate never ran in production.",
            "General availability was not hit.",
            "General availability has never been hit.",
        ):
            for kind, status, state in (
                ("candidate_test", "actual", "candidate"),
                *[(kind, "actual", state) for kind, state in LIFECYCLE_KINDS],
                ("plan", "staged", "planned"),
                ("unknown_record", "unknown", "unknown"),
            ):
                with self.subTest(text=text, proof=kind):
                    self.write_claim(text, kind=kind, status=status, state=state)
                    self.assert_cli_status("PASS" if kind == "candidate_test" else "FAIL")

    def test_cli_modified_negative_lifecycle_claims_contradict_matching_receipts(self):
        for kind, state, claims in (
            ("deployment", "deployed", (
                "The candidate is not officially in production.",
                "The candidate is officially not in production.",
                "The candidate has officially not been in production.",
                "The candidate is not running successfully in production.",
                "The candidate was not promoted directly to production.",
                "The candidate does not operate in production.",
                "The candidate does not continue in production.",
            )),
            ("release", "shipped", (
                "General availability has not officially been reached.",
                "General availability has officially not been reached.",
                "General availability has not been officially reached.",
                "General availability is not officially reached.",
                "General availability does not continue.",
                "The candidate is not officially generally available.",
            )),
        ):
            for text in claims:
                with self.subTest(kind=kind, text=text):
                    self.write_claim(text, kind=kind, state=state)
                    result = self.assert_cli_status("FAIL")
                    self.assertIn(
                        "Negative lifecycle wording contradicts the declared lifecycle state",
                        [error["message"] for error in result["errors"]],
                    )
                    self.write_claim(text)
                    self.assert_cli_status("PASS")

    def test_cli_modified_negative_lifecycle_exemption_requires_whole_assertion(self):
        for text in (
            "The candidate is not officially in production?",
            "General availability has not officially been reached?",
            "The candidate is not officially in production. It operates in production.",
            "General availability has not officially been reached. General availability continues.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("FAIL")

    def test_cli_neutral_candidate_words_do_not_imply_lifecycle_effects(self):
        for text in (
            "The candidate checked a launchpad fixture.",
            "The candidate kept a lively test transcript.",
            "The candidate compared rolloutless synthetic fixtures.",
            "The candidate used live test inputs.",
            "The candidate checked a general availability field.",
            "The candidate compared synthetic production fixtures.",
            "The candidate runs in synthetic production fixtures.",
            "The candidate is currently checking a generally available field.",
            "The candidate is already checking a generally available field.",
            "The candidate remains checking a generally available field.",
            "The candidate started running in synthetic production fixtures.",
            "The candidate continues to run in a production fixture.",
        ):
            with self.subTest(text=text):
                self.write_claim(text)
                self.assert_cli_status("PASS")

    def test_cli_measured_candidate_prefixed_lifecycle_negatives_pass(self):
        for word in ("preinstalled", "prereleased", "preshipped", "prepublished"):
            with self.subTest(word=word):
                self.write_claim(f"The candidate was not {word}.")
                self.assert_cli_status("PASS")

    def test_neutral_candidate_word_with_lifecycle_suffix_passes(self):
        self.write_claim("The candidate reserved capacity for checks.")
        self.assertEqual(self.audit()["status"], "PASS")

    def test_candidate_cannot_claim_other_lifecycle_effects(self):
        for state in ("installed", "deployed", "served", "published"):
            with self.subTest(state=state):
                text = f"The candidate was {state}."
                self.receipt["facts"]["result"]["text"] = text
                self.write_receipt()
                self.write_log([self.row(text)])
                self.assert_failure()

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
            for text in (f"Nothing {state}.",
                         f"The candidate hasn't been {state}.",
                         f"The candidate has never been {state}."):
                with self.subTest(state=state, text=text):
                    self.write_claim(text)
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

    def test_missing_multiline_reference_surface_destination_fails(self):
        (self.root / "README.md").write_text(
            "[latest]\n\n[latest]:\n  latest.md\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])

    def test_cli_list_continuation_surface_links_are_checked(self):
        readme = self.root / "README.md"
        target = self.root / "latest.md"
        for content in (
            "- item\n\n    [latest](latest.md)\n",
            "- item\n\n    [latest]\n\n    [latest]: latest.md\n",
            "1. item\n\n    [latest](latest.md)\n",
            "10. item\n\n    [latest](latest.md)\n",
            "- item\n\n    - nested\n\n        [latest](latest.md)\n",
            "> - item\n>\n>     [latest](latest.md)\n",
            "+ item\n\n\t[latest](latest.md)\n",
            "- item\n\n    [latest]:\n      latest.md\n\n    [latest]\n",
            "- ```markdown\n  example\n\n[latest](latest.md)\n",
        ):
            with self.subTest(content=content):
                readme.write_text(content, encoding="utf-8")
                self.assert_cli_status("FAIL", error_code="BROKEN_SITE_LINK")
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.assert_cli_status("PASS")
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     ["latest.md"])
                finally:
                    target.unlink()

    def test_code_in_list_items_and_after_lists_is_ignored(self):
        for content in (
            "- item\n\n      [latest](latest.md)\n",
            "1. item\n\n       [latest](latest.md)\n",
            "- item\n\n    - nested\n\n          [latest](latest.md)\n",
            "- item\n\n    ```markdown\n    [latest](latest.md)\n    ```\n",
            "- item\n\n    ~~~markdown\n    [latest](latest.md)\n    ~~~\n",
            "- item\n\noutside paragraph\n\n    [latest](latest.md)\n",
            "> - item\n>\n    [latest](latest.md)\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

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

    def test_invalid_reference_definition_is_not_a_surface_declaration(self):
        (self.root / "README.md").write_text(
            "[latest]\n\n[latest]: latest.md extra\n", encoding="utf-8")
        result = self.audit()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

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

    def test_cli_commented_surface_links_are_ignored(self):
        for content in (
            "<!-- [latest](latest.md) -->\n",
            "<!--\n[latest](latest.md)\n-->\n",
            "Read <!-- [latest](latest.md) --> the notes.\n",
            "<!-- [latest]\n\n[latest]: latest.md\n-->\n",
            "[latest]\n\n<!-- [latest]: latest.md -->\n",
            "<!-- [latest] -->\n\n[latest]: latest.md\n",
            "> <!--\n> [latest](latest.md)\n> -->\n",
            "- <!--\n  [latest](latest.md)\n  -->\n",
            "<!--\n[latest](latest.md)\n",
            "<!--\n```\n[latest](latest.md)\n-->\n",
            "<!-- hidden --> [latest](latest.md)\n",
            "<!-- hidden -->\n    [latest](latest.md)\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.assert_cli_status("PASS")
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")
                self.assertNotIn("links", result["site_surfaces"]["latest"])

    def test_cli_raw_html_blocks_do_not_render_markdown_surface_links(self):
        for content in (
            "<div>\n[latest](latest.md)\n</div>\n",
            "<DIV class='fixture'>\n[latest]\n[latest]: latest.md\n</DIV>\n",
            "Paragraph\n<table>\n[latest](latest.md)\n</table>\n",
            "<div>\n</div>\n[latest](latest.md)\n",
            "<script>\n\n[latest](latest.md)\n</script>\n",
            "<pre>\n[latest](latest.md)\n</pre>\n",
            "<style>\n[latest](latest.md)\n</style>\n",
            "<textarea>\n[latest](latest.md)\n</textarea>\n",
            "<?fixture\n[latest](latest.md)\n?>\n",
            "<!FIXTURE\n[latest](latest.md)\n>\n",
            "<![CDATA[\n[latest](latest.md)\n]]>\n",
            "<custom-element data-fixture='yes'>\n[latest](latest.md)\n</custom-element>\n",
            "> <div>\n> [latest](latest.md)\n> </div>\n",
            "- <div>\n  [latest](latest.md)\n  </div>\n",
            "<div>\n```\n[latest](latest.md)\n</div>\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.assert_cli_status("PASS")
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")
                self.assertNotIn("links", result["site_surfaces"]["latest"])

    def test_cli_visible_surface_links_survive_raw_html_boundaries(self):
        target = self.root / "latest.md"
        for content in (
            "<div>\nhidden\n</div>\n\n[latest](latest.md)\n",
            "<div>\nhidden\n\n[latest](latest.md)\n",
            "<script>\nhidden\n</script>\n[latest](latest.md)\n",
            "<?fixture ?>\n[latest](latest.md)\n",
            "<!FIXTURE>\n[latest](latest.md)\n",
            "<![CDATA[hidden]]>\n[latest](latest.md)\n",
            "<custom-element>\nhidden\n\n[latest](latest.md)\n",
            "Paragraph\n<span>\n[latest](latest.md)\n</span>\n",
            "Read <div> [latest](latest.md) </div>\n",
            "<span>[latest](latest.md)</span>\n",
            "<script/>\n[latest](latest.md)\n",
            "<pre/>\n[latest](latest.md)\n",
            "<STYLE/>\n[latest](latest.md)\n",
            "<textarea/>\n[latest](latest.md)\n",
            "> <div>\n> hidden\n[latest](latest.md)\n",
            "- <div>\n  hidden\n[latest](latest.md)\n",
            "```html\n<div>\n```\n[latest](latest.md)\n",
            "    <div>\n\n[latest](latest.md)\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                self.assert_cli_status("FAIL", error_code="BROKEN_SITE_LINK")
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.assert_cli_status("PASS")
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     ["latest.md"])
                finally:
                    target.unlink()

    def test_cli_visible_surface_links_survive_comments_and_code_examples(self):
        target = self.root / "latest.md"
        for content in (
            "<!-- hidden -->\n\n[latest](latest.md)\n",
            "[latest](latest.md) <!-- hidden -->\n",
            "Read <!-- hidden --> [latest](latest.md)\n",
            "<!-- [latest]: missing.md -->\n\n[latest]\n\n[latest]: latest.md\n",
            "`<!--` [latest](latest.md)\n",
            "```\n<!--\n```\n\n[latest](latest.md)\n",
            "    <!--\n\n[latest](latest.md)\n",
            "Read <!-- ` --> [latest](latest.md) `example`\n",
            "Read <!-- unfinished [latest](latest.md)\n",
            "\\<!-- [latest](latest.md) -->\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                self.assert_cli_status("FAIL", error_code="BROKEN_SITE_LINK")
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.assert_cli_status("PASS")
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     ["latest.md"])
                finally:
                    target.unlink()

    def test_cli_comment_markers_in_link_destinations_are_literal(self):
        destination = "latest.md?<!--literal-->"
        target = self.root / "latest.md"
        for content in (
            f"[latest]({destination})\n",
            f"[latest]\n\n[latest]: {destination}\n",
        ):
            with self.subTest(content=content):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                self.assert_cli_status("FAIL", error_code="BROKEN_SITE_LINK")
                target.write_text("Synthetic surface.\n", encoding="utf-8")
                try:
                    result = self.assert_cli_status("PASS")
                    self.assertEqual(result["site_surfaces"]["latest"].get("links"),
                                     [destination])
                finally:
                    target.unlink()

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

    def test_autodiscovered_symlink_surfaces_fail_without_readme_links(self):
        outside = self.fixture / "outside.md"
        outside.write_text("Outside synthetic surface.\n", encoding="utf-8")
        inside = self.root / "surface.md"
        inside.write_text("Inside synthetic surface.\n", encoding="utf-8")
        for name, relative in (("latest", "latest.md"), ("archive", "archive.md"),
                               ("feed", "feed.xml"), ("sitemap", "sitemap.xml")):
            for destination in (outside, inside, self.fixture / "missing.md"):
                with self.subTest(surface=name, destination=destination.name):
                    link = self.root / relative
                    try:
                        link.symlink_to(destination)
                    except OSError as error:
                        self.skipTest(f"Symlink creation unavailable: {type(error).__name__}")
                    try:
                        result = self.audit()
                        self.assert_failure(result)
                        self.assertIn("BROKEN_SITE_LINK",
                                      [error["code"] for error in result["errors"]])
                        self.assertEqual(result["site_surfaces"][name]["status"], "NOT_PRESENT")
                        self.assertEqual(result["site_surfaces"][name]["ownership"], "UNKNOWN")
                    finally:
                        link.unlink()

    def test_autodiscovered_surfaces_under_symlink_directory_fail(self):
        outside = self.fixture / "outside"
        outside.mkdir()
        (outside / "index.html").write_text("Outside synthetic surface.\n", encoding="utf-8")
        link = self.root / "latest"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"Symlink creation unavailable: {type(error).__name__}")
        result = self.audit()
        self.assert_failure(result)
        self.assertIn("BROKEN_SITE_LINK", [error["code"] for error in result["errors"]])
        self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")
        self.assertEqual(result["site_surfaces"]["latest"]["ownership"], "UNKNOWN")

    def test_autodiscovered_regular_surfaces_pass_without_readme_links(self):
        for name, relative in (("latest", "latest.md"), ("archive", "archive.md"),
                               ("feed", "feed.xml"), ("sitemap", "sitemap.xml")):
            with self.subTest(surface=name):
                (self.root / relative).write_text("Synthetic surface.\n", encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"][name],
                                 {"status": "PRESENT", "ownership": "LOCAL", "paths": [relative]})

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
