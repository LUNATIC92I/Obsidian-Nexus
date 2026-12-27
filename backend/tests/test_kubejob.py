"""Kubernetes Job sandbox against a recorded Kubernetes API (no cluster): manifest, lifecycle, output and clean-up."""
import json

import httpx
import pytest

from onx.tools import kubejob, sandbox
from onx.tools.registry import TOOLS, validate_params


class FakeKube:
    def __init__(self, exit_code=0, log="", polls_before_done=1, finished=True, reason=None):
        self.exit_code, self.log, self.left, self.finished, self.reason = exit_code, log, polls_before_done, finished, reason
        self.created, self.deleted, self.marker = None, [], None

    def __call__(self, req: httpx.Request) -> httpx.Response:
        p = req.url.path
        assert req.headers.get("authorization") == "Bearer sa-token"
        if req.method == "POST" and p == "/apis/batch/v1/namespaces/onx-sandbox/jobs":
            self.created = json.loads(req.content)
            script = self.created["spec"]["template"]["spec"]["containers"][0]["command"][2]
            self.marker = script.split("printf '\\n")[1].split(":stderr")[0]
            return httpx.Response(201, json=self.created)
        name = self.created["metadata"]["name"]
        if req.method == "GET" and p == f"/apis/batch/v1/namespaces/onx-sandbox/jobs/{name}":
            if self.left > 0 or not self.finished:
                self.left -= 1
                return httpx.Response(200, json={"status": {"active": 1}})
            if self.reason:
                return httpx.Response(200, json={"status": {"failed": 1, "conditions": [{"type": "Failed", "reason": self.reason}]}})
            return httpx.Response(200, json={"status": {"succeeded": 1} if self.exit_code == 0 else {"failed": 1}})
        if req.method == "GET" and p == "/api/v1/namespaces/onx-sandbox/pods":
            assert req.url.params["labelSelector"] == f"job-name={name}"
            state = {"running": {}} if self.reason else {"terminated": {"exitCode": self.exit_code}}
            return httpx.Response(200, json={"items": [{"metadata": {"name": f"{name}-abcde"}, "status": {"containerStatuses": [{"state": state}]}}]})
        if req.method == "GET" and p == f"/api/v1/namespaces/onx-sandbox/pods/{name}-abcde/log":
            return httpx.Response(200, text=self.log.replace("MARK", self.marker))
        if req.method == "DELETE" and p == f"/apis/batch/v1/namespaces/onx-sandbox/jobs/{name}":
            self.deleted.append(req.url.params["propagationPolicy"])
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"path": p})


@pytest.fixture
def kube(monkeypatch, tmp_path):
    (tmp_path / "token").write_text("sa-token")
    monkeypatch.setattr(kubejob, "SA_DIR", tmp_path)
    monkeypatch.setattr(kubejob, "POLL_SECONDS", 0)
    monkeypatch.setenv("ONX_SANDBOX", "kubernetes")
    monkeypatch.setenv("ONX_K8S_SANDBOX_NAMESPACE", "onx-sandbox")
    monkeypatch.setenv("ONX_K8S_SANDBOX_RUNTIME_CLASS", "gvisor")
    from onx.config import get_settings
    get_settings.cache_clear()

    def install(fake):
        monkeypatch.setattr(kubejob, "_transport", httpx.MockTransport(fake))
        return fake
    yield install
    get_settings.cache_clear()


def argv_of(tool, **params):
    return TOOLS[tool].build(validate_params(TOOLS[tool], params))


def test_nmap_runs_as_a_locked_down_job(kube):
    fake = kube(FakeKube(log="<nmaprun/>\nMARK:stderr\nWarning: 1 host down\n"))
    res = sandbox.run(TOOLS["nmap"], argv_of("nmap", target="10.50.0.10"), 300)
    assert (res.exit_code, res.stdout, res.stderr.strip(), res.sandbox) == (0, "<nmaprun/>", "Warning: 1 host down", "kubernetes")
    assert fake.deleted == ["Background"]
    job = fake.created
    spec = job["spec"]
    pod = spec["template"]["spec"]
    c = pod["containers"][0]
    assert spec["backoffLimit"] == 0 and spec["activeDeadlineSeconds"] == 300 and spec["ttlSecondsAfterFinished"] == 600
    assert pod["automountServiceAccountToken"] is False and pod["enableServiceLinks"] is False and pod["runtimeClassName"] == "gvisor"
    assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    assert c["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    assert c["resources"]["limits"]["memory"] == "768Mi" and c["image"] == "instrumentisto/nmap:latest"
    assert job["metadata"]["labels"]["onx.io/network"] == "scan" and job["metadata"]["labels"]["onx.io/sandbox"] == "true"
    assert c["command"][2].startswith("nmap --unprivileged -oX - -T3 --max-retries 2 --top-ports 100 -sT -- 10.50.0.10 2>/tmp/onx-stderr")


def test_recon_label_report_file_and_data_volume(kube):
    fake = kube(FakeKube(exit_code=2, log="spider done\nMARK:stderr\n\nMARK:report\n{\"site\": []}\n"))
    res = sandbox.run(TOOLS["zap_baseline"], argv_of("zap_baseline", target="https://app.lab.example"), 600)
    assert res.exit_code == 2 and res.artifacts == {"report.json": "{\"site\": []}\n"}
    assert {"name": "out", "mountPath": "/zap/wrk"} in fake.created["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
    fake = kube(FakeKube(log="a.lab.example\nMARK:stderr\n"))
    sandbox.run(TOOLS["subfinder"], argv_of("subfinder", target="lab.example"), 600)
    assert fake.created["metadata"]["labels"]["onx.io/network"] == "recon"
    fake = kube(FakeKube(log="MARK:stderr\n"))
    sandbox.run(TOOLS["nuclei"], argv_of("nuclei", target="https://app.lab.example"), 600)
    vols = fake.created["spec"]["template"]["spec"]["volumes"]
    assert {"name": "d0", "persistentVolumeClaim": {"claimName": "onx-nuclei-templates", "readOnly": True}} in vols


def test_time_limit_is_reported_and_the_job_removed(kube):
    fake = kube(FakeKube(reason="DeadlineExceeded"))
    res = sandbox.run(TOOLS["nmap"], argv_of("nmap", target="10.50.0.10"), 60)
    assert res.exit_code == -9 and "DeadlineExceeded" in res.stderr and fake.deleted == ["Background"]


def test_refusal_from_the_api_is_explicit(kube):
    kube(lambda req: httpx.Response(403, json={"message": "jobs.batch is forbidden"}))
    with pytest.raises(RuntimeError, match="refused to create the tool Job"):
        sandbox.run(TOOLS["nmap"], argv_of("nmap", target="10.50.0.10"), 60)


def test_argv_is_shell_quoted_in_the_pod_command():
    tool = TOOLS["nmap"]
    m = kubejob.job_manifest(tool, argv_of("nmap", target="10.50.0.10", profile="safe_scripts"), 60, "n", "MK")
    assert "--script 'default and safe'" in m["spec"]["template"]["spec"]["containers"][0]["command"][2]
    assert kubejob.split_log("out\nMK:stderr\nerr\nMK:report\n{}", "MK") == ("out", "err", {"report.json": "{}"})


def test_sentinel_url_is_parsed():
    from onx.core.redisconn import parse_sentinel
    t = parse_sentinel("redis+sentinel://:p%40ss@r-0.h.ns.svc:26379,r-1.h.ns.svc:26379,r-2.h.ns.svc/onx/2")
    assert t.hosts == (("r-0.h.ns.svc", 26379), ("r-1.h.ns.svc", 26379), ("r-2.h.ns.svc", 26379))
    assert (t.master, t.db, t.password, t.sentinel_password, t.ssl) == ("onx", 2, "p@ss", "p@ss", False)
    t = parse_sentinel("rediss+sentinel://user:pw@s1:5000/main?sentinel_password=other")
    assert (t.hosts, t.master, t.db, t.username, t.sentinel_password, t.ssl) == ((("s1", 5000),), "main", 0, "user", "other", True)
    with pytest.raises(ValueError):
        parse_sentinel("redis+sentinel://s1:26379")
