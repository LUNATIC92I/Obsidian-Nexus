"""Tool runs as Kubernetes Jobs (ONX_SANDBOX=kubernetes).

The worker talks to the Kubernetes API with its service account (Role: create/get/delete Jobs, list Pods, read Pod
logs, in the sandbox namespace only). Each run is one Job with one Pod:

* no service account token, no service links, RuntimeDefault seccomp, optional runtime class (gVisor, Kata);
* the tool container drops every capability, cannot escalate, has a read-only root filesystem with small tmpfs
  volumes, and CPU and memory limits; activeDeadlineSeconds stops it at the time limit;
* labels `onx.io/sandbox: "true"` and `onx.io/network: scan|recon` select the NetworkPolicies that decide what it
  can reach (the Helm chart ships them: scan tools reach only the lab or scope CIDRs, recon tools only the Internet);
* the Job is deleted when the run is read, ttlSecondsAfterFinished removes it if the worker died meanwhile.

The container runs `sh -c` around the ONX argv (shell-quoted) so stdout, stderr and a report file come back through
the single log stream, separated by random markers: the tool images must provide /bin/sh.
"""
from __future__ import annotations

import secrets
import shlex
import time
from pathlib import Path

import httpx

from onx.config import get_settings

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
POLL_SECONDS = 2.0
LOG_LIMIT = 4_000_000
_transport: httpx.BaseTransport | None = None  # tests


def namespace() -> str:
    s = get_settings()
    if s.k8s_sandbox_namespace:
        return s.k8s_sandbox_namespace
    f = SA_DIR / "namespace"
    return f.read_text().strip() if f.exists() else "default"


def _client() -> httpx.Client:
    token_file = SA_DIR / "token"
    headers = {"Authorization": f"Bearer {token_file.read_text().strip()}"} if token_file.exists() else {}
    ca = SA_DIR / "ca.crt"
    kw = {"transport": _transport} if _transport is not None else {"verify": str(ca) if ca.exists() else True}
    return httpx.Client(base_url=get_settings().k8s_api_url, headers=headers, timeout=httpx.Timeout(30.0, connect=10.0), **kw)


def _quantity(docker_size: str) -> str:
    """Docker memory size ("768m", "2g") as a Kubernetes quantity ("768Mi", "2Gi")."""
    n, unit = docker_size[:-1], docker_size[-1].lower()
    return {"k": f"{n}Ki", "m": f"{n}Mi", "g": f"{n}Gi"}.get(unit, docker_size)


def job_manifest(tool, argv: list[str], timeout: int, name: str, marker: str) -> dict:
    s = get_settings()
    report = "/zap/wrk/report.json" if tool.needs_output_dir else None
    script = f"{shlex.join(argv)} 2>/tmp/onx-stderr; rc=$?; printf '\\n{marker}:stderr\\n'; cat /tmp/onx-stderr"
    if report:
        script += f"; printf '\\n{marker}:report\\n'; cat {report} 2>/dev/null"
    script += "; exit $rc"
    labels = {"app.kubernetes.io/name": "onx-tool", "onx.io/sandbox": "true", "onx.io/network": tool.network,
              "onx.io/tool": tool.key.replace("_", "-")}
    mounts = [{"name": "tmp", "mountPath": "/tmp"}]  # noqa: S108 - an emptyDir inside the tool pod
    volumes = [{"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}]
    for i, path in enumerate(tool.writable_paths):
        mounts.append({"name": f"w{i}", "mountPath": path})
        volumes.append({"name": f"w{i}", "emptyDir": {"sizeLimit": "512Mi"}})
    for i, (volume, path) in enumerate(tool.data_volumes):  # read-only data: a PersistentVolumeClaim of the same name
        mounts.append({"name": f"d{i}", "mountPath": path, "readOnly": True})
        volumes.append({"name": f"d{i}", "persistentVolumeClaim": {"claimName": volume, "readOnly": True}})
    if report:
        mounts.append({"name": "out", "mountPath": "/zap/wrk"})
        volumes.append({"name": "out", "emptyDir": {"sizeLimit": "256Mi"}})
    pod = {"restartPolicy": "Never", "automountServiceAccountToken": False, "enableServiceLinks": False,
           "terminationGracePeriodSeconds": 5, "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
           "containers": [{"name": "tool", "image": tool.image, "imagePullPolicy": "IfNotPresent", "command": ["/bin/sh", "-c", script],
                           "resources": {"limits": {"cpu": "1", "memory": _quantity(tool.memory), "ephemeral-storage": "1Gi"},
                                         "requests": {"cpu": "100m", "memory": "64Mi"}},
                           "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                               "capabilities": {"drop": ["ALL"]}},
                           "volumeMounts": mounts}],
           "volumes": volumes}
    if s.k8s_runtime_class:
        pod["runtimeClassName"] = s.k8s_runtime_class
    return {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": name, "labels": labels},
            "spec": {"backoffLimit": 0, "activeDeadlineSeconds": timeout, "ttlSecondsAfterFinished": 600,
                     "template": {"metadata": {"labels": labels}, "spec": pod}}}


def split_log(log: str, marker: str) -> tuple[str, str, dict]:
    out, _, rest = log.partition(f"\n{marker}:stderr\n")
    err, _, report = rest.partition(f"\n{marker}:report\n")
    return out, err, ({"report.json": report} if report.strip() else {})


def _check(r: httpx.Response, what: str) -> httpx.Response:
    if r.status_code >= 400:
        raise RuntimeError(f"Kubernetes refused to {what} (HTTP {r.status_code}): {r.text[:300]}")
    return r


def run(tool, argv: list[str], timeout: int):
    from onx.tools.sandbox import MAX_OUTPUT, ExecResult
    ns = namespace()
    name = f"onx-{tool.key.replace('_', '-')}-{secrets.token_hex(4)}"
    marker = f"onx-{secrets.token_hex(8)}"
    jobs = f"/apis/batch/v1/namespaces/{ns}/jobs"
    t0 = time.time()
    with _client() as k:
        _check(k.post(jobs, json=job_manifest(tool, argv, timeout, name, marker)), "create the tool Job")
        try:
            deadline = t0 + timeout + 120  # image pull and scheduling come on top of the tool's own time limit
            status: dict = {}
            while time.time() < deadline:
                status = _check(k.get(f"{jobs}/{name}"), "read the tool Job").json().get("status") or {}
                if status.get("succeeded") or status.get("failed"):
                    break
                time.sleep(POLL_SECONDS)
            pods = _check(k.get(f"/api/v1/namespaces/{ns}/pods", params={"labelSelector": f"job-name={name}"}), "list the tool pod").json()
            pod = (pods.get("items") or [None])[0]
            code, log = -9, ""
            if pod is not None:
                cs = ((pod.get("status") or {}).get("containerStatuses") or [{}])[0]
                term = (cs.get("state") or {}).get("terminated")
                if term is not None:
                    code = int(term.get("exitCode", -1))
                    r = k.get(f"/api/v1/namespaces/{ns}/pods/{pod['metadata']['name']}/log",
                              params={"container": "tool", "limitBytes": LOG_LIMIT})
                    log = r.text if r.status_code == 200 else ""
            out, err, artifacts = split_log(log, marker)
            if code == -9:
                reason = next((c.get("reason") for c in status.get("conditions") or [] if c.get("type") == "Failed"), None)
                err += f"\n[onx] the tool did not finish: {reason or 'time limit reached'}"
            return ExecResult(code, out[:MAX_OUTPUT], err[: MAX_OUTPUT // 4], round(time.time() - t0, 2), "kubernetes", artifacts)
        finally:
            k.delete(f"{jobs}/{name}", params={"propagationPolicy": "Background"})
