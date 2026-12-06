import unittest

from mcp_doctor.jsonc import JsoncError, loads, strip_comments, strip_trailing_commas


class StripCommentsTest(unittest.TestCase):
    def test_line_comment(self):
        self.assertEqual(strip_comments('{"a": 1} // hi').strip(), '{"a": 1}')

    def test_block_comment_keeps_newlines(self):
        text = '{\n/* one\ntwo */\n"a": 1\n}'
        cleaned = strip_comments(text)
        self.assertEqual(cleaned.count("\n"), text.count("\n"))
        self.assertIn('"a": 1', cleaned)

    def test_comment_markers_inside_strings_survive(self):
        text = '{"url": "https://example.com/*path*/"}'
        self.assertEqual(strip_comments(text), text)

    def test_escaped_quote_does_not_end_string(self):
        text = '{"path": "C:\\\\dir\\\\"}'
        self.assertEqual(strip_comments(text), text)


class TrailingCommaTest(unittest.TestCase):
    def test_object_and_array(self):
        self.assertEqual(strip_trailing_commas('{"a": [1, 2,],}'), '{"a": [1, 2]}')

    def test_comma_inside_string_kept(self):
        self.assertEqual(strip_trailing_commas('{"a": "x,}"}'), '{"a": "x,}"}')


class LoadsTest(unittest.TestCase):
    def test_full_jsonc(self):
        text = """
        {
          // comment
          "mcpServers": {
            "fs": {"command": "npx", "args": ["-y", "server-fs@1.2.3"],},
          },
        }
        """
        data = loads(text)
        self.assertEqual(data["mcpServers"]["fs"]["command"], "npx")

    def test_error_has_position(self):
        with self.assertRaises(JsoncError) as ctx:
            loads('{"a": }')
        self.assertGreaterEqual(ctx.exception.lineno, 1)
        self.assertGreaterEqual(ctx.exception.colno, 1)


if __name__ == "__main__":
    unittest.main()
