"""Every API route is protected: anonymous access only to the sign-in endpoints, a named permission everywhere else."""
from fastapi.routing import APIRoute

from onx.api import admin, auth, detection, intel, operations, platform, soc

PUBLIC = {("POST", "/auth/login"), ("POST", "/auth/mfa/verify"), ("POST", "/auth/refresh"),
          ("GET", "/auth/oidc/config"), ("GET", "/auth/oidc/login"), ("GET", "/auth/oidc/callback")}


def _deps(dependant, acc):
    for sub in dependant.dependencies:
        acc.append(getattr(sub.call, "__qualname__", repr(sub.call)))
        _deps(sub, acc)
    return acc


def _routes(*modules):
    for mod in modules:
        for r in mod.router.routes:
            if isinstance(r, APIRoute):
                yield mod, r, _deps(r.dependant, [])


def test_only_sign_in_routes_are_public():
    public = set()
    for _, r, names in _routes(auth, admin, intel, soc, detection, operations, platform):
        if not any(n.startswith(("current", "require.")) for n in names):
            public |= {(m, r.path) for m in r.methods}
    assert public == PUBLIC


def test_business_routes_name_a_permission():
    missing = [(sorted(r.methods), r.path) for _, r, names in _routes(admin, intel, soc, detection, operations, platform)
               if not any(n.startswith("require.") for n in names)]
    assert missing == []
    assert sum(1 for _ in _routes(auth, admin, intel, soc, detection, operations, platform)) > 140
