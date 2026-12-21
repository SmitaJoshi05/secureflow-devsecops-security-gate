"""CI-only smoke test for a new disposable Compose stack."""
import json
import secrets
import subprocess
from http.cookiejar import CookieJar
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

origin = "http://localhost:5173"
email = "ci-admin@example.test"
password = secrets.token_urlsafe(32)
subprocess.run(
    ["docker", "compose", "exec", "-T", "backend", "python", "-m", "app.auth.bootstrap",
     "--email", email, "--name", "CI Admin"],
    input=f"{password}\n{password}\n", text=True, check=True,
)
jar = CookieJar()
opener = build_opener(HTTPCookieProcessor(jar))


def call(path, method="GET", payload=None):
    headers = {"Origin": origin, "Content-Type": "application/json"}
    csrf = next((cookie.value for cookie in jar if cookie.name == "sf_csrf"), None)
    if csrf:
        headers["X-CSRF-Token"] = csrf
    request = Request(origin + "/api/v1" + path, method=method, headers=headers,
                      data=json.dumps(payload).encode() if payload is not None else None)
    with opener.open(request, timeout=10) as response:
        return json.load(response) if response.status != 204 else None


assert call("/auth/login", "POST", {"email": email, "password": password})["role"] == "admin"
project = call("/projects", "POST", {"name": "Synthetic CI project"})
assert any(item["id"] == project["id"] for item in call("/projects"))
call("/auth/logout", "POST")
try:
    call("/auth/me")
except HTTPError as error:
    assert error.code == 401
else:
    raise AssertionError("Logged-out session remained authorized")
print("Compose identity smoke test passed")
