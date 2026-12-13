from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys


def _read_secret(name: str, file_name: str) -> str | None:
    direct = os.getenv(name)
    if direct:
        return direct
    path = os.getenv(file_name)
    if not path:
        return None
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"Unable to read {file_name}.") from exc
    return value or None


@dataclass(frozen=True)
class Settings:
    environment: str
    data_directory: Path
    users_file: Path | None
    security_factory: str | None
    security_database: Path | None
    static_directory: Path | None
    openai_api_key: str | None
    openai_model: str
    mcp_command: tuple[str, ...]
    confirmation_ttl_seconds: int
    max_tool_rounds: int
    mode: str = "chat"
    tool_access: str = "canonical"
    model_max_output_tokens: int = 1024
    model_max_input_bytes: int = 32000
    model_timeout_seconds: int = 30
    model_request_limit: int = 12
    chat_concurrency: int = 1
    google_reads: str = "off"
    ha_reads: str = "off"
    source_read_spec_file: str | None = None
    mounted_secret_root: str | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        mode = os.getenv("HOME_PWA_MODE", "chat").strip().lower()
        if mode not in {"chat", "login-only"}:
            raise ValueError("HOME_PWA_MODE must be chat or login-only.")
        command_text = os.getenv(
            "HOME_PWA_MCP_COMMAND",
            json.dumps([sys.executable, "-m", "home_mcp_server"]),
        )
        try:
            command = json.loads(command_text)
        except json.JSONDecodeError as exc:
            raise ValueError("HOME_PWA_MCP_COMMAND must be a JSON string array.") from exc
        if (
            not isinstance(command, list)
            or not command
            or any(not isinstance(part, str) or not part for part in command)
        ):
            raise ValueError("HOME_PWA_MCP_COMMAND must be a non-empty JSON string array.")

        static_value = os.getenv("HOME_PWA_STATIC_DIR")
        users_value = os.getenv("HOME_PWA_USERS_FILE")
        security_database_value = os.getenv("HOME_MCP_SECURITY_DATABASE")
        settings = cls(
            environment=os.getenv("HOME_PWA_ENV", "production").strip().lower(),
            data_directory=Path(os.getenv("HOME_PWA_DATA_DIR", "./data")).resolve(),
            users_file=Path(users_value).resolve() if users_value else None,
            security_factory=os.getenv("HOME_PWA_SECURITY_FACTORY") or None,
            security_database=(
                Path(security_database_value).resolve() if security_database_value else None
            ),
            static_directory=Path(static_value).resolve() if static_value else None,
            openai_api_key=(None if mode == "login-only" else _read_secret("OPENAI_API_KEY", "OPENAI_API_KEY_FILE")),
            openai_model=os.getenv("OPENAI_MODEL", "gpt-5.4-mini").strip(),
            mcp_command=tuple(command),
            confirmation_ttl_seconds=int(os.getenv("HOME_PWA_CONFIRMATION_TTL_SECONDS", "600")),
            max_tool_rounds=int(os.getenv("HOME_PWA_MAX_TOOL_ROUNDS", "8")),
            mode=mode,
            tool_access=os.getenv("HOME_PWA_TOOL_ACCESS", "canonical").strip(),
            model_max_output_tokens=int(os.getenv("HOME_PWA_MODEL_MAX_OUTPUT_TOKENS", "1024")),
            model_max_input_bytes=int(os.getenv("HOME_PWA_MODEL_MAX_INPUT_BYTES", "32000")),
            model_timeout_seconds=int(os.getenv("HOME_PWA_MODEL_TIMEOUT_SECONDS", "30")),
            model_request_limit=int(os.getenv("HOME_PWA_MODEL_REQUEST_LIMIT", "12")),
            chat_concurrency=int(os.getenv("HOME_PWA_CHAT_CONCURRENCY", "1")),
            google_reads=os.getenv("HOME_MCP_GOOGLE_READS", "off"),
            ha_reads=os.getenv("HOME_MCP_HA_READS", "off"),
            source_read_spec_file=os.getenv("HOME_MCP_SOURCE_READ_SPEC_FILE"),
            mounted_secret_root=os.getenv("HOME_MCP_MOUNTED_SECRET_ROOT"),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.google_reads not in {"off", "read-only"}:
            raise ValueError("HOME_MCP_GOOGLE_READS must be off or read-only.")
        if self.ha_reads not in {"off", "read-only"}:
            raise ValueError("HOME_MCP_HA_READS must be off or read-only.")
        if "read-only" in (self.google_reads, self.ha_reads):
            if (self.mode != "chat" or self.tool_access != "canonical"
                    or self.security_factory != "home_mcp_server.security.factories:create_pwa_security_gateway"
                    or any(not isinstance(value, str) or not value or not Path(value).is_absolute()
                           for value in (self.source_read_spec_file, self.mounted_secret_root))):
                raise ValueError("Source reads require canonical family mode and fixed absolute configuration paths.")
        if self.mode not in {"chat", "login-only"}:
            raise ValueError("HOME_PWA_MODE must be chat or login-only.")
        if self.tool_access not in {"canonical", "todoist-view-only"}:
            raise ValueError("HOME_PWA_TOOL_ACCESS must be canonical or todoist-view-only.")
        for name, value, minimum, maximum in (
            ("HOME_PWA_MODEL_MAX_OUTPUT_TOKENS", self.model_max_output_tokens, 128, 4096),
            ("HOME_PWA_MODEL_MAX_INPUT_BYTES", self.model_max_input_bytes, 4000, 128000),
            ("HOME_PWA_MODEL_TIMEOUT_SECONDS", self.model_timeout_seconds, 5, 60),
            ("HOME_PWA_MODEL_REQUEST_LIMIT", self.model_request_limit, 1, 10000),
            ("HOME_PWA_CHAT_CONCURRENCY", self.chat_concurrency, 1, 4),
        ):
            if not minimum <= value <= maximum:
                raise ValueError(f"{name} must be between {minimum} and {maximum}.")
        if self.environment not in {"development", "test", "production"}:
            raise ValueError("HOME_PWA_ENV must be development, test, or production.")
        if not self.openai_model:
            raise ValueError("OPENAI_MODEL must not be empty.")
        if not 60 <= self.confirmation_ttl_seconds <= 3600:
            raise ValueError("Confirmation TTL must be between 60 and 3600 seconds.")
        if not 1 <= self.max_tool_rounds <= 20:
            raise ValueError("HOME_PWA_MAX_TOOL_ROUNDS must be between 1 and 20.")
        if self.environment == "production" and not self.security_factory:
            raise ValueError("Production requires HOME_PWA_SECURITY_FACTORY.")
        if self.environment == "production" and self.security_database is None:
            raise ValueError("Production requires HOME_MCP_SECURITY_DATABASE.")
