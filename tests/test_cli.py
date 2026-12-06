import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

from mcp_doctor.cli import main


def write_config(directory, name, payload):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return path


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_clean_config_exits_zero(self):
        path = write_config(
            self.tmp.name, "clean.json", {"mcpServers": {"ok": {"command": sys.executable, "args": ["-m", "srv"]}}}
        )
        code, output = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertIn("clean", output)

    def test_leaked_key_exits_one(self):
        path = write_config(
            self.tmp.name,
            "leaky.json",
            {"mcpServers": {"leaky": {"command": "python3", "env": {"TOKEN": "ghp_" + "d4" * 20}}}},
        )
        code, output = self.run_cli([path])
        self.assertEqual(code, 1)
        self.assertIn("MCP005", output)
        self.assertNotIn("d4d4d4d4", output)

    def test_fail_on_never_always_exits_zero(self):
        path = write_config(self.tmp.name, "bad.json", {"mcpServers": {"x": {}}})
        code, _ = self.run_cli([path, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_output(self):
        path = write_config(self.tmp.name, "empty.json", {"mcpServers": {}})
        code, output = self.run_cli([path, "--json"])
        payload = json.loads(output)
        self.assertEqual(payload["tool"], "mcp-doctor")
        self.assertEqual(code, 0)

    def test_sarif_output(self):
        path = write_config(self.tmp.name, "s.json", {"mcpServers": {"x": {}}})
        _, output = self.run_cli([path, "--sarif"])
        payload = json.loads(output)
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(payload["runs"][0]["results"][0]["ruleId"], "MCP002")

    def test_invalid_json_reported(self):
        path = os.path.join(self.tmp.name, "broken.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"mcpServers": {')
        code, output = self.run_cli([path])
        self.assertEqual(code, 1)
        self.assertIn("MCP001", output)

    def test_missing_file_reported(self):
        code, output = self.run_cli([os.path.join(self.tmp.name, "nope.json")])
        self.assertEqual(code, 1)
        self.assertIn("does not exist", output)

    def test_list_rules(self):
        code, output = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("MCP005", output)

    def test_jsonc_config_is_accepted(self):
        path = os.path.join(self.tmp.name, "jsonc.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{\n  // my server\n  "mcpServers": {"ok": {"command": %s},},\n}\n' % json.dumps(sys.executable))
        code, output = self.run_cli([path])
        self.assertEqual(code, 0, output)


if __name__ == "__main__":
    unittest.main()
