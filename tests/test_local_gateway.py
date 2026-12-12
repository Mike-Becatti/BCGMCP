import unittest
from unittest.mock import patch
from home_mcp_server.local_gateway import main


class RetiredGatewayTests(unittest.TestCase):
    def test_legacy_module_runs_same_mcp_entry_point_without_listener(self):
        with patch("home_mcp_server.server.main") as serve, patch("builtins.print"):
            main()
            serve.assert_called_once_with()
