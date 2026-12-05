"""Every API route is protected: anonymous access only to the sign-in endpoints, a named permission everywhere else."""
from fastapi.routing import APIRoute

from onx.api import admin, auth, detection, intel, operations, platform, soc, tenants

PUBLIC = {("POST", "/auth/login"), ("POST", "/auth/mfa/verify"), ("POST", "/auth/refresh"),
          ("GET", "/auth/oidc/config"), ("GET", "/auth/oidc/login"), ("GET", "/auth/oidc/callback"),
          ("GET", "/auth/saml/config"), ("GET", "/auth/saml/metadata"), ("GET", "/auth/saml/login"), ("POST", "/auth/saml/acs")}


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
    for _, r, names in _routes(auth, admin, intel, soc, detection, operations, platform, tenants):
        if not any(n.startswith(("current", "require.")) for n in names):
            public |= {(m, r.path) for m in r.methods}
    assert public == PUBLIC


def test_business_routes_name_a_permission():
    missing = [(sorted(r.methods), r.path) for _, r, names in _routes(admin, intel, soc, detection, operations, platform, tenants)
               if not any(n.startswith("require.") for n in names)]
    assert missing == []
    assert sum(1 for _ in _routes(auth, admin, intel, soc, detection, operations, platform, tenants)) > 140


def test_async_endpoints_take_no_database_session():
    """Database calls are blocking. In an `async def` endpoint they run on the event loop, which then waits for a pooled
    connection held by requests that need the loop to finish: under load the API stalls (seen in the load test)."""
    import inspect
    offenders = []
    for mod, r, _names in _routes(auth, admin, intel, soc, detection, operations, platform, tenants):
        direct = [getattr(d.call, "__name__", "") for d in r.dependant.dependencies]
        if inspect.iscoroutinefunction(r.endpoint) and "get_db" in direct:
            offenders.append(f"{mod.__name__}:{r.path}")
    assert offenders == []
