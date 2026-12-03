import importlib.util
import os
import pathlib
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).with_name("curl_with_github_token.py")
SPEC = importlib.util.spec_from_file_location("curl_with_github_token", SCRIPT)
assert SPEC and SPEC.loader
curl_with_token = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(curl_with_token)


class CurlWithGithubTokenTests(unittest.TestCase):
    def test_token_is_sent_on_stdin_and_removed_from_child_environment(self):
        token = "gho_test_token_123"
        expected_result = mock.Mock(returncode=0)
        with (
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": token}, clear=False),
            mock.patch.object(curl_with_token.subprocess, "run", return_value=expected_result) as run,
        ):
            result = curl_with_token.run_curl(["--fail", "https://api.github.com/"], token)

        self.assertIs(result, expected_result)
        arguments, keywords = run.call_args
        self.assertEqual(arguments[0], ["curl", "--config", "-", "--fail", "https://api.github.com/"])
        self.assertNotIn(token, repr(arguments[0]))
        self.assertEqual(keywords["input"], f'header = "Authorization: Bearer {token}"\n'.encode())
        self.assertNotIn("GITHUB_TOKEN", keywords["env"])

    def test_missing_token_preserves_plain_curl_behavior(self):
        expected_result = mock.Mock(returncode=0)
        with mock.patch.object(curl_with_token.subprocess, "run", return_value=expected_result) as run:
            result = curl_with_token.run_curl(["--silent", "https://github.com/"], None)

        self.assertIs(result, expected_result)
        arguments, keywords = run.call_args
        self.assertEqual(arguments[0], ["curl", "--silent", "https://github.com/"])
        self.assertIsNone(keywords["input"])

    def test_token_cannot_inject_curl_config_directives(self):
        for token in ['bad"token', "bad\ntoken", "bad\\token"]:
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "unsupported characters"):
                curl_with_token.run_curl(["--fail"], token)


if __name__ == "__main__":
    unittest.main()
