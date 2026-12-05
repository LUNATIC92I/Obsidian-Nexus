"""Isolated execution of tool argv lists.

docker    : `docker run --rm` with dropped capabilities, read-only rootfs, CPU/memory/pids limits, no host mounts
            (except a private scratch dir when the tool writes reports), non-root user where the image allows.
kubernetes: one Kubernetes Job per run (onx.tools.kubejob), with the same restrictions; the namespace's
            NetworkPolicies decide what the tool can reach.
local     : direct subprocess (lab use only, opt-in with ONX_SANDBOX=local).
disabled  : refuse every execution.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from onx.config import get_settings
from onx.tools.registry import Tool

MAX_OUTPUT = 2_000_000


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    sandbox: str
    artifacts: dict


def available() -> dict:
    s = get_settings()
    docker = shutil.which("docker") is not None
    out = {"mode": s.sandbox, "docker_cli": docker, "local_binaries": {}}
    if s.sandbox == "kubernetes":
        from onx.tools import kubejob
        out["kubernetes_namespace"] = kubejob.namespace()
    return out


def run(tool: Tool, argv: list[str], timeout: int | None = None) -> ExecResult:
    s = get_settings()
    timeout = min(timeout or s.tool_timeout_seconds, 3600)
    mode = s.sandbox
    if mode == "disabled":
        raise RuntimeError("tool execution is disabled (ONX_SANDBOX=disabled)")
    if mode == "kubernetes":
        from onx.tools import kubejob
        return kubejob.run(tool, argv, timeout)
    workdir = Path(tempfile.mkdtemp(prefix="onx-tool-"))
    try:
        if mode == "docker":
            if shutil.which("docker") is None:
                raise RuntimeError("docker CLI not available for sandboxed execution")
            cmd = ["docker", "run", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
                   "--tmpfs", "/tmp:rw,size=64m",  # noqa: S108 - tmpfs inside the tool container, not a host path
                   "--memory", tool.memory, "--cpus", "1.0", "--pids-limit", "256",
                   "--label", "onx.sandbox=1"]
            network = (s.sandbox_recon_network or s.sandbox_network) if tool.network == "recon" else s.sandbox_network
            if network:  # scan tools: a network that only reaches the lab or scan segment
                cmd += ["--network", network]
            for volume, path in tool.data_volumes:
                cmd += ["-v", f"{volume}:{path}:ro"]
            for path in tool.writable_paths:
                cmd += ["--tmpfs", f"{path}:rw,size=512m,mode=1777"]
            if tool.needs_output_dir:
                # the tool image runs as its own user: let it write its report into this run's private directory
                workdir.chmod(0o777)  # per-run directory, removed after the run
                cmd += ["-v", f"{workdir}:/zap/wrk:rw"]
            # images whose entrypoint is the tool itself receive the arguments only
            cmd += [tool.image, *(argv[1:] if tool.key not in {"zap_baseline"} else argv)]
        elif mode == "local":
            if shutil.which(argv[0]) is None:
                raise RuntimeError(f"{argv[0]} is not installed on this host")
            cmd = argv
        else:
            raise RuntimeError(f"unknown sandbox mode {mode}")
        t0 = time.time()
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=workdir, check=False)  # noqa: S603 - argv list, no shell
            code, out, err = proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as e:
            code, out, err = -9, e.stdout or b"", (e.stderr or b"") + f"\n[onx] timeout after {timeout}s".encode()
        artifacts = {}
        for f in workdir.glob("*.json"):
            if f.stat().st_size < MAX_OUTPUT:
                artifacts[f.name] = f.read_text(errors="replace")
        return ExecResult(code, out.decode(errors="replace")[:MAX_OUTPUT], err.decode(errors="replace")[:MAX_OUTPUT // 4],
                          round(time.time() - t0, 2), mode, artifacts)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
