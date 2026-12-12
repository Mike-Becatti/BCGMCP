from pathlib import Path
import os
import subprocess
import sys

import yaml


COMPOSE = Path(__file__).resolve().parents[2] / "deploy" / "compose.yaml"
DOCKERFILE = Path(__file__).resolve().parents[2] / "deploy" / "Dockerfile"
EMAIL_PROXY_DOCKERFILE = (
    Path(__file__).resolve().parents[2]
    / "deploy"
    / "Dockerfile.email-egress-proxy"
)
INGRESS_PROXY_DOCKERFILE = (
    Path(__file__).resolve().parents[2] / "deploy" / "Dockerfile.ingress-proxy"
)
TAILSCALE_SERVE = (
    Path(__file__).resolve().parents[2] / "deploy" / "tailscale" / "serve.json"
)
TAILSCALE_HEALTH = (
    Path(__file__).resolve().parents[2]
    / "deploy"
    / "tailscale"
    / "healthcheck.sh"
)
CRASH_DRILL = (
    Path(__file__).resolve().parents[2] / "deploy" / "run-crash-durability-drill.ps1"
)
NETWORK_DRILL = (
    Path(__file__).resolve().parents[2] / "deploy" / "run-network-isolation-drill.ps1"
)
NETWORK_DRILL_COMPOSE = (
    Path(__file__).resolve().parents[2] / "deploy" / "compose.network-drill.yaml"
)
AGENTMAIL_SECRET = "home-mcp-agentmail-api-key"
DELIVERY_KEY_SECRET = "home-mcp-delivery-key"
DELIVERY_RECIPIENTS_SECRET = "home-mcp-delivery-recipients"
EMAIL_ENVIRONMENT_NAMES = {
    "HOME_MCP_SECURITY_EMAIL_PROVIDER",
    "HOME_MCP_AGENTMAIL_INBOX_ID",
    "HOME_MCP_AGENTMAIL_API_KEY_FILE",
    "HOME_MCP_AGENTMAIL_TIMEOUT_SECONDS",
}


def _compose():
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


def test_login_only_compose_has_no_external_clients_credentials_or_workers():
    config = yaml.safe_load((COMPOSE.parent / "compose.login.yaml").read_text())
    assert set(config["services"]) == {"app", "ingress-proxy", "bootstrap-activation"}
    app = config["services"]["app"]
    assert app["environment"]["HOME_PWA_MODE"] == "login-only"
    assert app["networks"] == ["app-private"]
    assert config["networks"]["app-private"]["internal"] is True
    assert "ports" not in repr(config)
    for forbidden in ("OPENAI", "TODOIST", "TRELLO", "AGENTMAIL", "EMAIL_PROVIDER"):
        assert forbidden not in repr(config)
    assert config["services"]["bootstrap-activation"]["network_mode"] == "none"
    assert config["services"]["ingress-proxy"]["secrets"] == [{"source": "home-mcp-ingress-keyring", "target": "home-mcp-ingress-keyring.json"}]


def test_agentmail_credentials_are_mounted_only_in_email_worker():
    services = _compose()["services"]
    app = services["app"]
    worker = services["email-worker"]
    backup = services["backup"]

    assert "env_file" not in app
    assert EMAIL_ENVIRONMENT_NAMES.isdisjoint(app["environment"])
    assert AGENTMAIL_SECRET not in app.get("secrets", [])
    assert AGENTMAIL_SECRET not in backup.get("secrets", [])
    assert AGENTMAIL_SECRET in worker["secrets"]
    assert worker["environment"]["HOME_MCP_AGENTMAIL_API_KEY_FILE"] == (
        "/run/secrets/home-mcp-agentmail-api-key"
    )


def test_email_worker_has_only_delivery_state_and_delivery_credentials():
    compose = _compose()
    worker = compose["services"]["email-worker"]
    environment = set(worker["environment"])
    forbidden_prefixes = (
        "OPENAI_",
        "HOME_MCP_TODOIST_",
        "HOME_MCP_TRELLO_",
        "HOME_MCP_YNAB_",
        "YNAB_",
    )

    assert "env_file" not in worker
    assert not any(
        name.startswith(forbidden_prefixes)
        for name in environment
    )
    assert worker["command"] == [
        "python",
        "-m",
        "family_pwa.verified_start",
        "email-worker",
    ]
    assert set(worker["environment"]) == {
        "HOME_PWA_ACTIVATION_MARKER",
        "HOME_MCP_SECURITY_EMAIL_WORKER_ENVIRONMENT",
        "HOME_MCP_SECURITY_DELIVERY_DATABASE",
        "HOME_MCP_SECURITY_DELIVERY_KEY_FILE",
        "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE",
        "HOME_MCP_SECURITY_EMAIL_PROVIDER",
        "HOME_MCP_AGENTMAIL_INBOX_ID",
        "HOME_MCP_AGENTMAIL_API_KEY_FILE",
        "HOME_MCP_AGENTMAIL_TIMEOUT_SECONDS",
        "HOME_MCP_SECURITY_EMAIL_WORKER_CONCURRENCY",
        "HOME_MCP_SECURITY_EMAIL_WORKER_POLL_SECONDS",
        "HOME_MCP_SECURITY_EMAIL_WORKER_STALE_SECONDS",
        "HTTPS_PROXY",
        "NO_PROXY",
    }
    assert {item["source"] if isinstance(item, dict) else item for item in worker["secrets"]} == {
        DELIVERY_KEY_SECRET,
        DELIVERY_RECIPIENTS_SECRET,
        AGENTMAIL_SECRET,
    }
    assert {"source": DELIVERY_RECIPIENTS_SECRET, "target": "home-mcp-delivery-recipients.json"} in worker["secrets"]
    assert set(worker["volumes"]) == {
        "family_delivery_data:/security",
        "family_restore_activation:/activation:ro",
    }
    assert all("/data" not in volume for volume in worker["volumes"])
    serialized = repr(worker)
    assert "security_context_key" not in serialized
    assert "security-policy.json" not in serialized
    assert "family_security_data" not in serialized
    assert "HOME_MCP_SECURITY_DATABASE" not in serialized
    assert "HOME_MCP_SECURITY_CONTEXT_KEY_FILE" not in serialized
    assert "HOME_MCP_SECURITY_POLICY_FILE" not in serialized
    assert worker["networks"] == ["email-worker-private"]
    assert compose["networks"]["email-worker-private"]["internal"] is True
    assert worker["environment"]["HTTPS_PROXY"] == (
        "http://email-egress-proxy:3128"
    )
    assert worker["environment"]["NO_PROXY"] == ""


def test_email_egress_proxy_is_secretless_and_disjoint_from_application_networks():
    compose = _compose()
    services = compose["services"]
    proxy = services["email-egress-proxy"]
    serialized = repr(proxy)

    assert proxy["command"] == [
        "python",
        "-m",
        "family_pwa.email_egress_proxy",
    ]
    assert proxy["build"]["dockerfile"] == (
        "apps/family-pwa/deploy/Dockerfile.email-egress-proxy"
    )
    assert set(proxy["networks"]) == {
        "email-worker-private",
        "email-worker-egress",
    }
    assert proxy["networks"]["email-worker-egress"]["gw_priority"] == 1
    assert "secrets" not in proxy
    assert "volumes" not in proxy
    assert "ports" not in proxy
    assert "OPENAI" not in serialized
    assert "AGENTMAIL" not in serialized
    assert "TODOIST" not in serialized
    assert "TRELLO" not in serialized
    assert "YNAB" not in serialized
    assert "HOME_MCP_SECURITY" not in serialized
    assert "family_pwa_data" not in serialized
    assert "family_security_data" not in serialized
    assert "family_delivery_data" not in serialized
    assert "family_pwa.email_egress_proxy" in repr(proxy["healthcheck"])
    assert services["email-worker"]["depends_on"] == {
        "email-egress-proxy": {"condition": "service_healthy"}
    }
    proxy_image = EMAIL_PROXY_DOCKERFILE.read_text(encoding="utf-8")
    assert "home_mcp_server" not in proxy_image
    assert "OPENAI" not in proxy_image
    assert "requirements.lock" not in proxy_image
    assert "email_egress_proxy.py" in proxy_image


def test_web_app_has_no_host_port_and_uses_private_ingress_plus_distinct_egress():
    app = _compose()["services"]["app"]
    serialized = repr(app)

    assert "ports" not in app
    assert set(app["networks"]) == {"app-private", "app-egress"}
    assert app["networks"]["app-egress"]["gw_priority"] == 1
    assert "/run/secrets/home-mcp-agentmail-api-key" not in serialized
    assert app["environment"]["HOME_MCP_PROFILE"] == "family"
    assert set(app["environment"]) == {
        "HOME_PWA_ENV",
        "HOME_PWA_DATA_DIR",
        "HOME_PWA_STATIC_DIR",
        "HOME_PWA_ACTIVATION_MARKER",
        "OPENAI_API_KEY_FILE",
        "HOME_MCP_PROFILE",
        "HOME_PWA_SECURITY_FACTORY",
        "HOME_MCP_SECURITY_FACTORY",
        "HOME_MCP_SECURITY_DATABASE",
        "HOME_MCP_SECURITY_DELIVERY_DATABASE",
        "HOME_MCP_SECURITY_DELIVERY_KEY_FILE",
        "HOME_MCP_SECURITY_POLICY_FILE",
        "HOME_MCP_SECURITY_CONTEXT_KEY_FILE",
        "HOME_MCP_SECURITY_INGRESS_KEYRING_FILE",
        "HOME_MCP_SECURITY_DEPLOYMENT_ID",
        "HOME_MCP_SECURITY_INGRESS_ISSUER",
        "HOME_MCP_SECURITY_INGRESS_ORIGIN",
        "OPENAI_MODEL",
        "HOME_MCP_TODOIST_TOKEN",
        "HOME_MCP_TODOIST_PROJECT_ID",
        "HOME_MCP_TODOIST_PROJECT_NAME",
        "HOME_MCP_TODOIST_ACCESS",
    }
    assert {"source": "home-mcp-ingress-keyring", "target": "home-mcp-ingress-keyring.json"} in app["secrets"]


def test_worker_and_reconciler_override_inherited_web_healthcheck_without_network():
    services = _compose()["services"]
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert "HEALTHCHECK" in dockerfile
    assert "/health/live" in dockerfile
    worker_health = repr(services["email-worker"]["healthcheck"])
    reconciler_health = repr(services["delivery-reconciler"]["healthcheck"])
    assert "family_pwa.verified_start" in worker_health
    assert "email-worker" in worker_health
    assert "AgentMail" not in worker_health
    assert "http" not in worker_health.casefold()
    assert "family_pwa.verified_start" in reconciler_health
    assert "delivery-reconciler" in reconciler_health
    assert "http" not in reconciler_health.casefold()
    assert "family_pwa.verified_start" in repr(services["app"]["healthcheck"])
    assert "http" not in repr(services["app"]["healthcheck"]).casefold()
    assert 'CMD ["python", "-m", "family_pwa.verified_start", "app"]' in dockerfile


def test_tailscale_is_the_only_ingress_and_uses_persistent_state_without_funnel():
    compose = _compose()
    services = compose["services"]
    tailscale = services["tailscale"]
    proxy = services["ingress-proxy"]
    serve = yaml.safe_load(TAILSCALE_SERVE.read_text(encoding="utf-8"))

    tailscale_image = (COMPOSE.parent / "Dockerfile.tailscale").read_text(encoding="utf-8")
    assert "ghcr.io/tailscale/tailscale:v1.106.4@sha256:f35eb2bb8142b452a8f3bd04b163406200c3a28cb11437b539efdec9bad23a9c" in tailscale_image
    assert "ports" not in tailscale
    assert "ports" not in proxy
    assert "ports" not in services["app"]
    assert set(tailscale["networks"]) == {"tailnet-ingress", "tailscale-control"}
    assert set(proxy["networks"]) == {"tailnet-ingress", "app-private"}
    assert services["app"]["networks"].keys() == {"app-private", "app-egress"}
    assert compose["networks"]["tailnet-ingress"]["internal"] is True
    assert compose["networks"]["app-private"]["internal"] is True
    assert "tailscale_state:/var/lib/tailscale" in tailscale["volumes"]
    assert "./tailscale:/config:ro" in tailscale["volumes"]
    assert tailscale["environment"]["TS_STATE_DIR"] == "/var/lib/tailscale"
    assert tailscale["environment"]["TS_SERVE_CONFIG"] == "/config/serve.json"
    assert tailscale["environment"]["TS_AUTHKEY"].startswith("file:/run/secrets/")
    assert tailscale["secrets"] == [
        {"source": "tailscale-auth-key", "target": "tailscale_auth_key"}
    ]
    assert tailscale["environment"]["TS_AUTHKEY"] == (
        "file:/run/secrets/" + tailscale["secrets"][0]["target"]
    )
    assert "AllowFunnel" not in serve
    assert serve["TCP"]["443"]["HTTPS"] is True
    handler = next(iter(serve["Web"].values()))["Handlers"]["/"]
    assert handler["Proxy"] == "http://ingress-proxy:8081"
    health = TAILSCALE_HEALTH.read_text(encoding="utf-8")
    assert "/usr/local/bin/tailscale-health" in health
    assert tailscale["healthcheck"]["test"] == ["CMD", "/usr/local/bin/tailscale-health"]
    assert "http" not in health.casefold()


def test_ingress_proxy_is_minimal_secret_scoped_and_cannot_reach_internet():
    compose = _compose()
    services = compose["services"]
    proxy = services["ingress-proxy"]
    image = INGRESS_PROXY_DOCKERFILE.read_text(encoding="utf-8")

    assert proxy["build"]["dockerfile"] == (
        "apps/family-pwa/deploy/Dockerfile.ingress-proxy"
    )
    assert proxy["secrets"] == [{"source": "home-mcp-ingress-keyring", "target": "home-mcp-ingress-keyring.json"}]
    assert set(proxy["volumes"]) == {
        "../config/security-policy.json:/security/policy.json:ro"
    }
    assert set(proxy["networks"]) == {"tailnet-ingress", "app-private"}
    assert "app-egress" not in proxy["networks"]
    assert "tailscale-control" not in proxy["networks"]
    assert "OPENAI" not in repr(proxy)
    assert "TODOIST" not in repr(proxy)
    assert "AGENTMAIL" not in repr(proxy)
    assert "DELIVERY" not in repr(proxy)
    assert "home_mcp_server/integrations" not in image
    assert "ingress_proxy.py" in image
    assert "requirements.lock" not in image


def test_ingress_keyring_is_absent_from_every_non_verifier_service():
    services = _compose()["services"]
    for name, service in services.items():
        serialized = repr(service)
        if name in {"app", "ingress-proxy"}:
            assert "home-mcp-ingress-keyring" in serialized
        else:
            assert "home-mcp-ingress-keyring" not in serialized
            assert "HOME_MCP_SECURITY_INGRESS_" not in serialized


def test_worker_networks_are_disjoint_from_app_ingress_and_tailscale():
    services = _compose()["services"]
    worker_networks = set(services["email-worker"]["networks"])
    proxy_networks = set(services["email-egress-proxy"]["networks"])
    forbidden = (
        set(services["app"]["networks"])
        | set(services["ingress-proxy"]["networks"])
        | set(services["tailscale"]["networks"])
    )

    assert worker_networks.isdisjoint(forbidden)
    assert proxy_networks.isdisjoint(forbidden)
    assert worker_networks == {"email-worker-private"}
    assert proxy_networks == {"email-worker-private", "email-worker-egress"}


def test_reconciler_has_both_stores_but_no_outbound_or_connector_credentials():
    reconciler = _compose()["services"]["delivery-reconciler"]
    serialized = repr(reconciler)

    assert reconciler["command"] == [
        "python",
        "-m",
        "family_pwa.verified_start",
        "delivery-reconciler",
    ]
    assert reconciler["network_mode"] == "none"
    assert set(reconciler["secrets"]) == {
        "security_context_key",
        DELIVERY_KEY_SECRET,
    }
    assert AGENTMAIL_SECRET not in serialized
    assert "HOME_MCP_AGENTMAIL" not in serialized
    assert "OPENAI_" not in serialized
    assert "HOME_MCP_TODOIST_" not in serialized
    assert "HOME_MCP_TRELLO_" not in serialized
    assert "HOME_MCP_YNAB_" not in serialized
    assert "family_pwa_data" not in serialized


def test_only_offline_operations_have_writable_activation_and_all_three_volumes():
    services = _compose()["services"]
    restore = services["restore"]
    serialized = repr(restore)

    assert restore["network_mode"] == "none"
    assert restore["entrypoint"] == ["python", "-m", "family_pwa.restore"]
    assert set(restore["volumes"]) == {
        "family_pwa_data:/data",
        "family_security_data:/security",
        "family_delivery_data:/delivery",
        "family_restore_activation:/activation",
        "../backups:/backups:ro",
    }
    assert AGENTMAIL_SECRET not in serialized
    assert "OPENAI_" not in serialized
    assert "HOME_MCP_TODOIST_" not in serialized
    assert "HOME_MCP_TRELLO_" not in serialized
    assert "HOME_MCP_YNAB_" not in serialized
    for name in ("app", "email-worker", "delivery-reconciler", "backup"):
        assert "family_restore_activation:/activation:ro" in services[name]["volumes"]
    bootstrap = services["bootstrap-activation"]
    assert bootstrap["network_mode"] == "none"
    assert bootstrap["environment"]["HOME_PWA_ACTIVATION_BOOTSTRAP"] == "1"
    assert bootstrap["command"] == [
        "python",
        "-m",
        "family_pwa.bootstrap_activation",
    ]
    assert "family_restore_activation:/activation" in bootstrap["volumes"]
    assert AGENTMAIL_SECRET not in repr(bootstrap)
    assert "OPENAI_" not in repr(bootstrap)


def test_dockerfile_directory_setup_has_valid_shell_continuation():
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert "&& +" not in dockerfile
    assert (
        "RUN mkdir -p /data /security /delivery /activation && \\\n"
        "    chown -R app:app /app /data /security /delivery /activation"
    ) in dockerfile


def test_crash_drill_covers_rename_before_directory_fsync_and_remount_restart():
    drill = CRASH_DRILL.read_text(encoding="utf-8")

    assert "after_activation_rename" in drill
    assert "HOME_PWA_CRASH_DRILL_ENABLED=1" in drill
    assert "HOME_PWA_ENV=test" in drill
    assert "family_pwa.verified_start verify app" in drill
    assert "SyntheticDisposableEnvironment" in drill
    assert "down -v" not in drill


def test_network_drill_is_synthetic_gated_and_uses_no_secrets():
    script = NETWORK_DRILL.read_text(encoding="utf-8")
    compose = yaml.safe_load(NETWORK_DRILL_COMPOSE.read_text(encoding="utf-8"))

    assert "SyntheticDisposableEnvironment" in script
    assert "AllowImageBuildsAndPulls" in script
    assert "AllowExternalAgentMailConnectivityCheck" in script
    assert "100.64.0.1:443" in script
    assert "host.docker.internal:8080" in script
    assert "api.agentmail.to" not in script
    assert "down -v" not in script
    assert "secrets" not in compose
    assert "volumes" not in compose
    assert "ports" not in repr(compose)
    assert compose["networks"]["email-worker-private"]["internal"] is True
    assert compose["services"]["network-probe"]["networks"] == [
        "email-worker-private"
    ]


def test_worker_subprocess_rejects_canonical_authority_environment(tmp_path):
    environment = {
        name: os.environ[name]
        for name in ("PATH", "PYTHONPATH", "SYSTEMROOT")
        if name in os.environ
    }
    environment.update(
        {
            "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(
                (tmp_path / "delivery.sqlite3").resolve()
            ),
            "HOME_MCP_SECURITY_DATABASE": str(
                (tmp_path / "canonical.sqlite3").resolve()
            ),
            "HOME_MCP_SECURITY_CONTEXT_KEY_FILE": str(
                (tmp_path / "context.key").resolve()
            ),
        }
    )
    result = subprocess.run(
        [sys.executable, "-m", "home_mcp_server.security.email_worker", "--once"],
        cwd=Path(__file__).resolve().parents[4],
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    assert result.returncode != 0
    assert "contains canonical security authority" in result.stderr
    assert str(tmp_path) not in result.stderr
