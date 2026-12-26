"""Static checks for the WS5 container hardening baseline."""

from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_control_plane_container_runs_as_non_root_python_311():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.11-slim" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "PYTHONDONTWRITEBYTECODE=1" in dockerfile
    assert dockerfile.count("COPY --chown=10001:10001 migrations ./migrations") == 1


def test_api_compose_service_has_minimum_runtime_hardening():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    service_block = compose.split("  control-plane:\n", 1)[1].split("\n  neo4j:", 1)[0]
    assert "read_only: true" in service_block
    assert "no-new-privileges:true" in service_block
    assert "cap_drop:\n      - ALL" in service_block
    assert "pids_limit: 128" in service_block
    assert "init: true" in service_block
    assert "/tmp:rw,noexec,nosuid" in service_block
    assert '"8000:8000"' in service_block
    assert "trustline-lab" in service_block


def test_docker_build_context_excludes_secrets_and_local_artifacts():
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for required in (".env", "!.env.example", ".venv/", "__pycache__/", "node_modules/", ".git/"):
        assert required in dockerignore


def test_dependency_files_pin_every_direct_requirement():
    for filename in ("requirements.txt", "requirements-dev.txt"):
        for raw_line in (ROOT / filename).read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("-r "):
                continue
            assert "==" in line, f"Unpinned requirement in {filename}: {line}"


def test_gitignore_excludes_local_secrets_but_keeps_example():
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    for required in (".env", ".env.*", "!.env.example", "*.pem", "*.key", "secrets/"):
        assert required in gitignore
