#!/usr/bin/env python3
"""Run ARTEX Compose on an already running Colima with shared VM volumes.

This command never starts or stops Colima, reads credential values, copies data,
or changes the caller's default Docker context. See INSTALL.md before first use.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
FILES = (
    ROOT / "docker-compose.yml",
    ROOT / "docker-compose.desktop.yml",
    ROOT / "docker-compose.colima.yml",
)
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}\Z")
CREATE_COMMANDS = {"up", "create", "run"}
COMPOSE_GLOBAL_VALUE_OPTIONS = {
    "--ansi", "--env-file", "--file", "-f", "--parallel", "--profile",
    "--progress", "--project-directory", "--project-name", "-p",
}


class SetupError(Exception):
    pass


def docker(*args: str, capture: bool = False, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "--context", "colima", *args],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=capture,
        check=False,
    )


def has_payload(path: Path) -> bool:
    """Treat symlinks and files as data; empty directories are harmless."""
    if path.is_symlink():
        return True
    if not path.exists():
        return False
    for base, dirs, files in os.walk(path, followlinks=False):
        if files or any((Path(base) / entry).is_symlink() for entry in dirs):
            return True
    return False


def volume_info(name: str) -> dict | None:
    result = docker("volume", "inspect", name, capture=True)
    if result.returncode != 0:
        return None
    try:
        volumes = json.loads(result.stdout)
        volume = volumes[0]
        if len(volumes) != 1 or volume["Name"] != name or volume["Driver"] != "local":
            raise ValueError("unexpected volume identity or driver")
        mountpoint = volume["Mountpoint"]
        if not isinstance(mountpoint, str) or not mountpoint.startswith("/"):
            raise ValueError("invalid daemon-side mountpoint")
        return volume
    except (ValueError, IndexError, KeyError, TypeError) as error:
        raise SetupError(f"Cannot verify Docker volume {name}: {error}") from None


def compose_base(project: str, extra_files: list[Path]) -> list[str]:
    args = ["compose", "-p", project]
    for path in (*FILES, *extra_files):
        args += ["-f", str(path)]
    return args


def volume_names(project: str) -> dict[str, str]:
    return {kind: f"{project}_{kind}" for kind in ("data", "keys", "skills")}


def overlay_env(project: str, mounts: dict[str, str] | None = None) -> dict[str, str]:
    names = volume_names(project)
    env = os.environ.copy()
    env.update({f"ARTEX_COLIMA_{kind.upper()}_VOLUME": name for kind, name in names.items()})
    if mounts is not None:
        env.update({
            "ARTEX_HOST_WORKSPACE_ROOT": os.path.join(mounts["data"], "tasks"),
            "ARTEX_HOST_AUDIT_ROOT": os.path.join(mounts["data"], "egress-audit"),
            "ARTEX_HOST_KEYS_ROOT": mounts["keys"],
        })
    else:
        # Validate Compose and the caller's .env before creating any volumes.
        env.update({
            "ARTEX_HOST_WORKSPACE_ROOT": "/__artex_colima_config_check__/tasks",
            "ARTEX_HOST_AUDIT_ROOT": "/__artex_colima_config_check__/egress-audit",
            "ARTEX_HOST_KEYS_ROOT": "/__artex_colima_config_check__/keys",
        })
    return env


def checked_config(args: list[str], env: dict[str, str]) -> None:
    result = docker(*args, "config", "--quiet", capture=True, env=env)
    if result.returncode != 0:
        raise SetupError("Compose configuration is invalid; inspect it locally without sharing credential values")


def creates_mounts(compose_args: list[str]) -> bool:
    """Find the Compose subcommand after its global options."""
    index = 0
    while index < len(compose_args):
        arg = compose_args[index]
        if arg in COMPOSE_GLOBAL_VALUE_OPTIONS:
            index += 2
        elif arg.startswith("-"):
            index += 1
        else:
            return arg in CREATE_COMMANDS and "--dry-run" not in compose_args
    return False


def prepare(project: str, extra_files: list[Path], host_data_migrated: bool = False, create_volumes: bool = False) -> tuple[list[str], dict[str, str]]:
    if not PROJECT.fullmatch(project):
        raise SetupError("--project must be 1–48 lowercase letters, digits, hyphens or underscores, starting with a letter or digit")
    if any(not path.is_file() for path in extra_files):
        raise SetupError("An additional Compose file does not exist")
    if docker("info", "--format", "{{.OSType}}", capture=True).returncode != 0:
        raise SetupError("Colima Docker is unavailable; follow the host's on-demand start procedure first")

    args = compose_base(project, extra_files)
    checked_config(args, overlay_env(project))
    names = volume_names(project)
    found = {kind: volume_info(name) for kind, name in names.items()}
    if not create_volumes:
        # Read-only and lifecycle commands do not need mounts to exist. Resolve
        # real paths when available, but do not create anything for ps, logs,
        # config, down, build, start, stop or similar commands.
        mounts = {kind: found[kind]["Mountpoint"] for kind in names} if all(found.values()) else None
        env = overlay_env(project, mounts)
        checked_config(args, env)
        return args, env
    # A named volume would hide old host-bound data, even if the volume already
    # exists but was never seeded. Require an explicit migration acknowledgement
    # whenever host-bound data is present. Never copy or move it automatically.
    for kind in ("data", "keys"):
        if not has_payload(ROOT / kind):
            continue
        if found[kind] is None:
            raise SetupError(f"Local {kind}/ contains data but {names[kind]} does not exist; migrate it explicitly before switching to the Colima overlay")
        if not host_data_migrated:
            raise SetupError(f"Local {kind}/ contains data; verify migration to {names[kind]} and pass --host-data-migrated")
    for kind, name in names.items():
        if found[kind] is not None:
            continue
        created = docker(
            "volume", "create", "--label", f"artex.colima.project={project}",
            "--label", f"artex.colima.kind={kind}", name, capture=True,
        )
        if created.returncode != 0 or created.stdout.strip() != name:
            raise SetupError(f"Could not create Docker volume {name}")
        found[kind] = volume_info(name)
        if found[kind] is None:
            raise SetupError(f"Created Docker volume {name} cannot be inspected")
    mounts = {kind: found[kind]["Mountpoint"] for kind in names}
    env = overlay_env(project, mounts)
    checked_config(args, env)
    return args, env


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="unique Compose project name")
    parser.add_argument("--file", action="append", default=[], help="additional Compose file after the Colima overlay")
    parser.add_argument("--host-data-migrated", action="store_true", help="acknowledge that local data/ and keys/ were copied to the named volumes")
    parser.add_argument("compose_args", nargs=argparse.REMAINDER, help="Compose arguments after --")
    options = parser.parse_args(argv)
    compose_args = options.compose_args
    if compose_args and compose_args[0] == "--":
        compose_args = compose_args[1:]
    if not compose_args:
        parser.error("pass a Compose command after --, for example -- up -d")
    extra_files = [Path(name).resolve() for name in options.file]
    try:
        args, env = prepare(options.project, extra_files, options.host_data_migrated, creates_mounts(compose_args))
    except SetupError as error:
        print(f"colima_compose: {error}", file=sys.stderr)
        return 1
    result = docker(*args, *compose_args, env=env)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
