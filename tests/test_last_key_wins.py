import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import last_key_wins as lkw

ROOT = os.path.join(os.path.dirname(__file__), "..")


class JsonTests(unittest.TestCase):
    def test_top_level_duplicate(self):
        findings, keys = lkw.audit_json('{"a": 1, "b": 2, "a": 3}')
        self.assertEqual(keys, 3)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["key"], "a")
        self.assertEqual(findings[0]["first_value"], "1")
        self.assertEqual(findings[0]["duplicate_value"], "3")

    def test_nested_path_and_lines(self):
        text = '{\n  "limits": {\n    "qps": 1,\n    "qps": 100\n  }\n}'
        findings, _ = lkw.audit_json(text)
        self.assertEqual(findings[0]["path"], "$.limits.qps")
        self.assertEqual(findings[0]["first_line"], 3)
        self.assertEqual(findings[0]["duplicate_line"], 4)

    def test_same_key_in_different_objects_is_clean(self):
        findings, _ = lkw.audit_json('{"a": {"x": 1}, "b": {"x": 2}}')
        self.assertEqual(findings, [])

    def test_objects_inside_arrays(self):
        findings, _ = lkw.audit_json('[{"id": 1, "id": 2}, {"id": 3}]')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], "$[0].id")

    def test_strings_with_braces_and_escapes(self):
        findings, _ = lkw.audit_json(r'{"a": "}{\"a\": 1}", "a": "x"}')
        self.assertEqual(len(findings), 1)

    def test_triple_duplicate_reports_twice(self):
        findings, _ = lkw.audit_json('{"a": 1, "a": 2, "a": 3}')
        self.assertEqual(len(findings), 2)

    def test_invalid_json_raises(self):
        with self.assertRaises(lkw.AuditError):
            lkw.audit_json('{"a": }')

    def test_jsonl_line_numbers(self):
        findings, keys = lkw.audit_jsonl('{"a": 1}\n{"b": 1, "b": 2}\n')
        self.assertEqual(keys, 3)
        self.assertEqual(findings[0]["duplicate_line"], 2)


class EnvTests(unittest.TestCase):
    def test_duplicate_env_key(self):
        findings, _ = lkw.audit_env("DB_POOL_SIZE=10\nLOG_LEVEL=info\nDB_POOL_SIZE=50\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["first_line"], 1)
        self.assertEqual(findings[0]["duplicate_line"], 3)

    def test_export_and_comments(self):
        findings, keys = lkw.audit_env("# c\nexport A=1 # note\nA=2\n")
        self.assertEqual(keys, 2)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["first_value"], "1")

    def test_multiline_quoted_value_not_scanned(self):
        text = 'KEY="line one\nFAKE=1\nend"\nFAKE=2\n'
        findings, keys = lkw.audit_env(text)
        self.assertEqual(keys, 2)
        self.assertEqual(findings, [])


class YamlTests(unittest.TestCase):
    def test_top_level_duplicate(self):
        findings, _ = lkw.audit_yaml("qps: 1\ntimeout: 5\nqps: 100\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], "$.qps")

    def test_nested_duplicate(self):
        text = "limits:\n  qps: 1\n  qps: 100\nother:\n  qps: 5\n"
        findings, _ = lkw.audit_yaml(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], "$.limits.qps")

    def test_sequence_items_have_separate_scopes(self):
        text = ("steps:\n  - name: a\n    run: x\n"
                "  - name: b\n    run: y\n")
        findings, _ = lkw.audit_yaml(text)
        self.assertEqual(findings, [])

    def test_duplicate_inside_one_sequence_item(self):
        text = "steps:\n  - name: a\n    name: b\n  - name: c\n"
        findings, _ = lkw.audit_yaml(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["key"], "name")

    def test_block_scalar_contents_ignored(self):
        text = "script: |\n  echo hi: there\n  echo hi: again\nname: x\nname: y\n"
        findings, _ = lkw.audit_yaml(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["key"], "name")

    def test_flow_mapping_duplicate(self):
        findings, _ = lkw.audit_yaml("limits: {qps: 1, timeout: 5, qps: 100}\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], "$.limits.qps")

    def test_quoted_keys(self):
        findings, _ = lkw.audit_yaml('"a b": 1\n\'a b\': 2\n')
        self.assertEqual(len(findings), 1)

    def test_merge_key_ignored(self):
        text = "base: &b\n  x: 1\nchild:\n  <<: *b\n  <<: *b\n"
        findings, _ = lkw.audit_yaml(text)
        self.assertEqual(findings, [])

    def test_multi_document_resets(self):
        findings, _ = lkw.audit_yaml("a: 1\n---\na: 2\n")
        self.assertEqual(findings, [])

    def test_url_value_not_a_key(self):
        findings, keys = lkw.audit_yaml("url: http://localhost:8080/x\nurl: http://y\n")
        self.assertEqual(keys, 2)
        self.assertEqual(len(findings), 1)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "last_key_wins.py"), *args],
            capture_output=True, text=True)

    def test_sample_exits_1_and_masks_values(self):
        result = self.run_cli(os.path.join(ROOT, "examples", "sample.json"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("duplicate key 'qps'", result.stdout)
        self.assertNotIn("100", result.stdout)

    def test_show_values(self):
        result = self.run_cli("--show-values",
                              os.path.join(ROOT, "examples", "sample.json"))
        self.assertIn("100", result.stdout)

    def test_clean_exits_0(self):
        result = self.run_cli(os.path.join(ROOT, "examples", "clean.json"))
        self.assertEqual(result.returncode, 0)
        self.assertIn("0 duplicate(s)", result.stdout)

    def test_json_output(self):
        result = self.run_cli("--json",
                              os.path.join(ROOT, "examples", "workflow.yml"))
        data = json.loads(result.stdout)
        self.assertEqual(data["duplicates"], 1)
        self.assertEqual(data["findings"][0]["key"], "timeout-minutes")

    def test_missing_file_exits_2(self):
        result = self.run_cli(os.path.join(ROOT, "examples", "nope.json"))
        self.assertEqual(result.returncode, 2)

    def test_urdu_summary(self):
        result = self.run_cli("--urdu",
                              os.path.join(ROOT, "examples", "sample.env"))
        self.assertIn("Natija:", result.stdout)


if __name__ == "__main__":
    unittest.main()
