import unittest

from mcp_doctor.checks import (
    check_command,
    check_dangerous,
    check_duplicates,
    check_env_references,
    check_filesystem_scope,
    check_pinning,
    check_remote,
    check_secrets,
    check_transport,
    looks_like_secret,
    shannon_entropy,
)
from mcp_doctor.models import Server, mask


def server(**definition):
    return Server(name=definition.pop("name", "srv"), path="/tmp/config.json", definition=definition)


def rules(findings):
    return [finding.rule for finding in findings]


class MaskTest(unittest.TestCase):
    def test_short_values_are_fully_hidden(self):
        self.assertEqual(mask("abc"), "***")

    def test_long_values_keep_edges(self):
        self.assertEqual(mask("ghp_1234567890abcdef"), "ghp_...cdef")


class EntropyTest(unittest.TestCase):
    def test_random_is_higher_than_english(self):
        self.assertGreater(shannon_entropy("a8Fk2LmQ9zXp4Rt7"), shannon_entropy("thequickbrownfox"))


class SecretDetectionTest(unittest.TestCase):
    def test_github_token(self):
        self.assertEqual(looks_like_secret("ghp_" + "a1" * 20), "GitHub token")

    def test_placeholder_is_ignored(self):
        self.assertIsNone(looks_like_secret("${GITHUB_TOKEN}"))
        self.assertIsNone(looks_like_secret("your-api-key-here"))

    def test_env_secret_flagged(self):
        findings = check_secrets(server(command="python3", env={"GITHUB_TOKEN": "ghp_" + "b2" * 20}))
        self.assertEqual(rules(findings), ["MCP005"])
        self.assertNotIn("b2b2b2b2", findings[0].evidence)

    def test_credential_named_env_flagged(self):
        findings = check_secrets(server(command="python3", env={"OPENAI_API_KEY": "abcd1234efgh"}))
        self.assertEqual(rules(findings), ["MCP005"])

    def test_secret_in_args_flagged(self):
        findings = check_secrets(server(command="python3", args=["--token", "sk-" + "c3" * 20]))
        self.assertEqual(rules(findings), ["MCP005"])


class TransportTest(unittest.TestCase):
    def test_no_command_no_url(self):
        self.assertEqual(rules(check_transport(server())), ["MCP002"])

    def test_unknown_transport(self):
        findings = check_transport(server(url="https://x.dev/mcp", type="carrier-pigeon"))
        self.assertEqual(rules(findings), ["MCP009"])

    def test_known_transport_is_quiet(self):
        self.assertEqual(check_transport(server(url="https://x.dev/mcp", type="http")), [])


class CommandTest(unittest.TestCase):
    def test_missing_binary(self):
        findings = check_command(server(command="definitely-not-a-real-binary"), which=lambda name: None)
        self.assertEqual(rules(findings), ["MCP003"])

    def test_present_binary(self):
        findings = check_command(server(command="python3"), which=lambda name: "/usr/bin/python3")
        self.assertEqual(findings, [])

    def test_missing_absolute_path(self):
        findings = check_command(server(command="/nope/server"), which=lambda name: None)
        self.assertEqual(rules(findings), ["MCP003"])

    def test_env_var_command_is_skipped(self):
        self.assertEqual(check_command(server(command="${HOME}/bin/server"), which=lambda name: None), [])


class PinningTest(unittest.TestCase):
    def test_unpinned_npx(self):
        findings = check_pinning(server(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem"]))
        self.assertEqual(rules(findings), ["MCP004"])

    def test_pinned_npx(self):
        findings = check_pinning(server(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem@0.6.2"]))
        self.assertEqual(findings, [])

    def test_latest_tag(self):
        findings = check_pinning(server(command="uvx", args=["mcp-server-git@latest"]))
        self.assertEqual(rules(findings), ["MCP004"])

    def test_pinned_uvx(self):
        self.assertEqual(check_pinning(server(command="uvx", args=["mcp-server-git==0.4.1"])), [])

    def test_unpinned_docker_image(self):
        findings = check_pinning(server(command="docker", args=["run", "-i", "--rm", "ghcr.io/org/mcp"]))
        self.assertEqual(rules(findings), ["MCP004"])

    def test_tagged_docker_image(self):
        self.assertEqual(
            check_pinning(server(command="docker", args=["run", "--rm", "ghcr.io/org/mcp:1.2.0"])), []
        )


class DangerousTest(unittest.TestCase):
    def test_pipe_to_shell(self):
        findings = check_dangerous(server(command="bash", args=["-c", "curl -s https://x.sh | sh"]))
        self.assertEqual(len(findings), 1)
        self.assertIn("bash -c", findings[0].evidence)
        self.assertIn("| sh", findings[0].evidence)

    def test_clean_server(self):
        self.assertEqual(check_dangerous(server(command="python3", args=["-m", "server"])), [])


class RemoteTest(unittest.TestCase):
    def test_plain_http_remote(self):
        findings = check_remote(server(url="http://mcp.example.com/sse"))
        self.assertEqual(rules(findings), ["MCP008"])

    def test_localhost_http_allowed(self):
        self.assertEqual(check_remote(server(url="http://localhost:3000/sse")), [])

    def test_https_ok(self):
        self.assertEqual(check_remote(server(url="https://mcp.example.com/sse")), [])


class FilesystemTest(unittest.TestCase):
    def test_root_access(self):
        findings = check_filesystem_scope(server(command="npx", args=["server-fs", "/"]))
        self.assertEqual(rules(findings), ["MCP010"])

    def test_project_path_ok(self):
        self.assertEqual(check_filesystem_scope(server(command="npx", args=["server-fs", "./src"])), [])


class EnvReferenceTest(unittest.TestCase):
    def test_missing_env(self):
        findings = check_env_references(server(command="python3", args=["--key", "${MY_KEY}"]), environ={})
        self.assertEqual(rules(findings), ["MCP011"])

    def test_present_env(self):
        findings = check_env_references(
            server(command="python3", args=["--key", "$MY_KEY"]), environ={"MY_KEY": "x"}
        )
        self.assertEqual(findings, [])

    def test_env_defined_in_config(self):
        findings = check_env_references(
            server(command="python3", args=["${MY_KEY}"], env={"MY_KEY": "x"}), environ={}
        )
        self.assertEqual(findings, [])


class DuplicateTest(unittest.TestCase):
    def test_conflicting_definitions(self):
        a = Server("gh", "/tmp/a.json", {"command": "npx", "args": ["gh-mcp@1.0.0"]})
        b = Server("gh", "/tmp/b.json", {"command": "uvx", "args": ["gh-mcp==2.0.0"]})
        findings = check_duplicates([a, b])
        self.assertEqual(rules(findings), ["MCP007"])

    def test_identical_definitions_are_quiet(self):
        a = Server("gh", "/tmp/a.json", {"command": "npx", "args": ["gh-mcp@1.0.0"]})
        b = Server("gh", "/tmp/b.json", {"command": "npx", "args": ["gh-mcp@1.0.0"]})
        self.assertEqual(check_duplicates([a, b]), [])

    def test_same_config_twice_is_quiet(self):
        a = Server("gh", "/tmp/a.json", {"command": "npx"})
        b = Server("gh", "/tmp/a.json", {"command": "uvx"})
        self.assertEqual(check_duplicates([a, b]), [])


if __name__ == "__main__":
    unittest.main()
