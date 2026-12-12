import json

import pytest

from family_pwa.dev_security import DevelopmentSecurityGateway
from family_pwa.config import Settings
from family_pwa.security import Actor


def _actor():
    return Actor(
        {},
        "opaque-context",
        "family@example.com",
        "family@example.com",
        "Family",
        "family",
    )


def test_policy_allows_only_configured_non_financial_tools(tmp_path):
    path = tmp_path / "users.json"
    path.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "login": "family@example.com",
                        "display_name": "Family",
                        "role": "family",
                        "tools": [
                            {"name": "trello_list_home_cards", "action": "view"},
                            {"name": "todoist_list_daily_routines", "action": "view"},
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    gateway = DevelopmentSecurityGateway.load(path, environment="test")
    secured = gateway.secure_catalog(
        _actor(),
        [
            {"name": "trello_list_home_cards"},
            {"name": "todoist_list_daily_routines"},
            {"name": "todoist_create_daily_routine"},
            {"name": "ynab_list_plans"},
        ],
    )
    assert [(tool.name, tool.action) for tool in secured] == [
        ("trello_list_home_cards", "view"),
        ("todoist_list_daily_routines", "view"),
    ]


@pytest.mark.parametrize(
    "descriptor",
    [
        "trello_list_home_cards",
        {"name": "*", "action": "view"},
        {"name": "ynab_list_plans", "action": "view"},
        {"name": "todoist_list_daily_routines", "action": "unknown"},
    ],
)
def test_policy_rejects_invalid_or_financial_descriptors(tmp_path, descriptor):
    path = tmp_path / "users.json"
    path.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "login": "family@example.com",
                        "display_name": "Family",
                        "role": "family",
                        "tools": [descriptor],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        DevelopmentSecurityGateway.load(path, environment="test")


def test_catalog_annotations_do_not_override_canonical_actions(tmp_path):
    path = tmp_path / "users.json"
    path.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "login": "family@example.com",
                        "display_name": "Family",
                        "role": "family",
                        "tools": [
                            {"name": "trello_list_home_cards", "action": "view"},
                            {"name": "todoist_create_daily_routine", "action": "create"},
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    gateway = DevelopmentSecurityGateway.load(path, environment="test")
    secured = gateway.secure_catalog(
        _actor(),
        [
            {"name": "trello_list_home_cards", "annotations": {"readOnlyHint": False}},
            {"name": "todoist_create_daily_routine", "annotations": {"readOnlyHint": True}},
        ],
    )
    assert [(tool.name, tool.read_only) for tool in secured] == [
        ("trello_list_home_cards", True),
        ("todoist_create_daily_routine", False),
    ]


def test_development_security_is_forbidden_in_production(tmp_path):
    path = tmp_path / "users.json"
    path.write_text(
        json.dumps(
            {
                "users": [
                    {
                        "login": "family@example.com",
                        "display_name": "Family",
                        "role": "family",
                        "tools": [
                            {"name": "todoist_list_daily_routines", "action": "view"}
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        DevelopmentSecurityGateway.load(path, environment="production")


def test_production_requires_factory_and_shared_security_database(tmp_path):
    base = dict(
        environment="production",
        data_directory=tmp_path,
        users_file=None,
        static_directory=None,
        openai_api_key="synthetic",
        openai_model="synthetic-model",
        mcp_command=("synthetic",),
        confirmation_ttl_seconds=600,
        max_tool_rounds=8,
    )
    with pytest.raises(ValueError, match="HOME_PWA_SECURITY_FACTORY"):
        Settings(security_factory=None, security_database=None, **base).validate()
    with pytest.raises(ValueError, match="HOME_MCP_SECURITY_DATABASE"):
        Settings(
            security_factory="canonical:create", security_database=None, **base
        ).validate()
    Settings(
        security_factory="canonical:create",
        security_database=tmp_path / "security.sqlite3",
        **base,
    ).validate()
