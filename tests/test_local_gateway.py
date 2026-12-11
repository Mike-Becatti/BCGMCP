import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from home_mcp_server.local_gateway import local_api_key, read_only_handler


class LocalGatewayTests(unittest.TestCase):
    def test_mutation_methods_do_not_reach_the_existing_handler(self):
        class ExistingHandler:
            def do_POST(self):
                raise AssertionError("Existing mutation handler must never run")

            do_PUT = do_PATCH = do_DELETE = do_POST

            def _method_not_allowed(self):
                self.rejected += 1

        handler = read_only_handler(ExistingHandler)()
        handler.rejected = 0
        for name in ("do_POST", "do_PUT", "do_PATCH", "do_DELETE"):
            getattr(handler, name)()
        self.assertEqual(handler.rejected, 4)

    def test_only_local_key_is_loaded_into_mcp_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, ".env").write_text(
                'YNAB_PAT=synthetic-pat-never-load\nLOCAL_API_KEY="synthetic-local-key"\n', encoding="utf-8")
            with patch.dict(os.environ, {"YNAB_LOCAL_API_DIRECTORY": directory}, clear=True):
                self.assertEqual(local_api_key(), "synthetic-local-key")
                self.assertNotIn("YNAB_PAT", os.environ)
                self.assertNotIn("LOCAL_API_KEY", os.environ)

    def test_explicit_local_key_takes_precedence_without_reading_a_file(self):
        with patch.dict(os.environ, {"YNAB_LOCAL_API_KEY": "explicit-synthetic"}, clear=True):
            with patch("pathlib.Path.is_file", side_effect=AssertionError("Must not inspect gateway configuration")):
                self.assertEqual(local_api_key(), "explicit-synthetic")
