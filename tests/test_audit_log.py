"""Offline release-audit controls using disposable, synthetic receipts only."""

import hashlib
import json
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

    def write_log(self, rows=None, title_date=WORK_DATE, prepared="2026-08-29"):
        if rows is None:
            rows = [self.row()]
        self.log.write_text(
            f"# Lab log — {title_date}\n\n"
            f"> Work date: {WORK_DATE}; Prepared: {prepared}; "
            "Published: not published; Preparer: Fixture author; Review: pending.\n\n"
            "## Work\n\n"
            + "\n".join(rows)
            + "\n\n## What did not ship\n\n## Next\n\n## Raw telemetry\n",
            encoding="utf-8",
        )

    def audit(self):
        return audit_log(self.log, self.index_path, self.root)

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

    def test_direct_negative_shipment_statement_passes(self):
        text = "Nothing shipped."
        self.receipt["facts"]["result"]["text"] = text
        self.write_receipt()
        self.write_log([self.row(text)])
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

    def test_missing_reference_style_surface_targets_fail(self):
        for style, content in (
            ("full", "[Read latest][destination]\n\n[destination]: latest.md\n"),
            ("collapsed", "[latest][]\n\n[latest]: latest.md\n"),
            ("shortcut", "[latest]\n\n[latest]: latest.md\n"),
        ):
            with self.subTest(style=style):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                self.assert_failure()

    def test_code_only_surface_link_examples_are_ignored(self):
        for style, content in (
            ("inline", "Example: `[latest](latest.md)`\n"),
            ("fenced", "```markdown\n[latest](latest.md)\n```\n"),
            ("reference", "~~~markdown\n[latest]\n\n[latest]: latest.md\n~~~\n"),
        ):
            with self.subTest(style=style):
                (self.root / "README.md").write_text(content, encoding="utf-8")
                result = self.audit()
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["site_surfaces"]["latest"]["status"], "NOT_PRESENT")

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
