import json
import os
import tempfile
import unittest

from mcp_doctor.discovery import extract_servers, load_config


class ExtractServersTest(unittest.TestCase):
    def test_mcp_servers_key(self):
        data = {"mcpServers": {"a": {"command": "x"}, "b": "not-a-dict"}}
        servers = extract_servers(data, "/tmp/c.json")
        self.assertEqual([s.name for s in servers], ["a"])

    def test_vscode_servers_key(self):
        data = {"servers": {"v": {"url": "https://example.com/mcp"}}}
        servers = extract_servers(data, "/tmp/v.json")
        self.assertEqual(servers[0].url, "https://example.com/mcp")

    def test_project_scoped_servers(self):
        data = {"projects": {"/home/me/app": {"mcpServers": {"p": {"command": "x"}}}}}
        servers = extract_servers(data, "/tmp/.claude.json")
        self.assertEqual(servers[0].name, "p")
        self.assertEqual(servers[0].scope, "/home/me/app")

    def test_garbage_input(self):
        self.assertEqual(extract_servers([], "/tmp/x"), [])


class LoadConfigTest(unittest.TestCase):
    def test_missing_file(self):
        servers, error = load_config("test", "/definitely/not/here.json")
        self.assertEqual(servers, [])
        self.assertIn("could not read", error)

    def test_broken_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write('{"mcpServers": {')
            path = handle.name
        try:
            servers, error = load_config("test", path)
            self.assertEqual(servers, [])
            self.assertIn("line", error)
        finally:
            os.unlink(path)

    def test_valid_config(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"mcpServers": {"x": {"command": "python3"}}}, handle)
            path = handle.name
        try:
            servers, error = load_config("test", path)
            self.assertIsNone(error)
            self.assertEqual(servers[0].command, "python3")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
