"""One-time PAT migration. Never logs credentials or changes the old checkout."""
from pathlib import Path
import os
import tempfile

ROOT = Path(__file__).resolve().parents[2]
LEGACY = Path.home() / "Documents" / "Personal Project" / "ynab-local-api" / ".env"


def read_pat(path: Path) -> str | None:
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            key, separator, value = line.strip().partition("=")
            if separator and key.strip() == "YNAB_PAT":
                return value.strip().strip('"').strip("'")
    return None


def main() -> None:
    destination = ROOT / "config/ynab/.env"
    current = read_pat(destination)
    legacy = read_pat(ROOT / ".env") or read_pat(LEGACY)
    if current:
        if legacy and current != legacy:
            raise SystemExit("Different PATs are configured; migration stopped without overwriting either.")
        print("BCGMCP already has the PAT; no credential file changed.")
        return
    if not legacy or any(character.isspace() for character in legacy):
        raise SystemExit("Legacy PAT is missing or invalid; details suppressed.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    original = destination.read_text(encoding="utf-8") if destination.exists() else ""
    lines = [line for line in original.splitlines() if line.partition("=")[0].strip() != "YNAB_PAT"]
    updated = "\n".join(lines) + ("\n" if lines else "") + "YNAB_PAT=" + legacy + "\n"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, prefix=".ynab-credential-", delete=False) as output:
            temporary = Path(output.name)
            os.chmod(temporary, 0o600)
            output.write(updated)
        os.replace(temporary, destination)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    print("PAT migrated to BCGMCP's ignored config/ynab/.env; other integration settings and old checkout unchanged.")


if __name__ == "__main__":
    try:
        main()
    except OSError:
        raise SystemExit("Credential migration failed; credential details suppressed.") from None
