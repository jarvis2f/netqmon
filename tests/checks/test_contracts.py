import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/checks"))
import contracts


class DocContractsTests(unittest.TestCase):
    def test_rejects_process_ledger_paths_under_docs(self):
        errors = list(
            contracts.check_forbidden_doc_paths(
                [
                    Path("docs/agent-engineering/audit.md"),
                    Path("docs/validation.md"),
                    Path("docs/testing.md"),
                ]
            )
        )
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("agent-engineering" in err for err in errors))
        self.assertTrue(any("validation.md" in err for err in errors))

    def test_rejects_stage_benchmark_and_status_logs_in_durable_docs(self):
        samples = [
            "A Linux 2 CPU / 1 GiB / zero-swap soak passed: 17,281/17,281 batches.",
            "Validation remains incomplete and was not rerun after later source changes.",
            "网络质量随 v1.2.2-beta.5 发布，尚未生产就绪，验证仍不完整。",
            "In one macOS arm64 release run the slowest page was 84 ms.",
            "Benchmarks TB-41 passed on synthetic fixtures.",
        ]
        for body in samples:
            with self.subTest(body=body):
                errors = list(contracts.check_doc_hygiene(Path("docs/testing.md"), body))
                self.assertTrue(errors, f"expected violation for: {body}")

    def test_ignores_code_fences_and_explicit_ignore_comment(self):
        body = "\n".join(
            [
                "```text",
                "2 CPU / 1 GiB / zero-swap 17,281/17,281 v1.2.2-beta.5",
                "```",
                "Historical beta tag v1.2.2-beta.5 <!-- doc-lint-ignore: example -->",
            ]
        )
        self.assertEqual(list(contracts.check_doc_hygiene(Path("docs/testing.md"), body)), [])

    def test_skips_agent_notes_for_stage_lint(self):
        body = "Validation remains outstanding for TB-41."
        self.assertEqual(
            list(contracts.check_doc_hygiene(Path(".agents/notes/proposed/sample.md"), body)),
            [],
        )

    def test_rejects_wall_of_text_paragraph(self):
        body = "word " * 400
        errors = list(contracts.check_doc_hygiene(Path("docs/testing.md"), body))
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("prose paragraph exceeds", errors[0])

    def test_bilingual_heading_parity(self):
        files = {
            Path("docs/sample.md"): "## A\n## B\n## C\n## D\n## E\n",
            Path("docs/sample.zh-CN.md"): "## A\n## B\n",
        }
        errors = list(contracts.check_bilingual_parity(files))
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("bilingual heading drift", errors[0])

        files[Path("docs/sample.zh-CN.md")] = "## A\n## B\n## C\n## D\n"
        self.assertEqual(list(contracts.check_bilingual_parity(files)), [])

    def test_branch_name_policy(self):
        for valid in (
            "main",
            "benchmark-results",
            "feat/network-quality",
            "fix/flow-window-1.2",
            "chore/release-v1.2.2",
        ):
            with self.subTest(valid=valid):
                self.assertEqual(list(contracts.check_branch_name(valid)), [])

        for invalid in (
            "feature/network-quality",
            "bugfix/flow-window",
            "docs/testing",
            "perf/e2e",
            "release/1.2.2",
            "feat/UpperCase",
            "feat/nested/path",
            "feat/",
        ):
            with self.subTest(invalid=invalid):
                errors = list(contracts.check_branch_name(invalid))
                self.assertEqual(len(errors), 1, errors)


if __name__ == "__main__":
    unittest.main()
