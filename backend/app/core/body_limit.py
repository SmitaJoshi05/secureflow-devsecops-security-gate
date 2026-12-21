import re

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class BodyLimit:
    def __init__(self, app: ASGIApp, maximum: int = 65536) -> None:
        self.app = app
        self.maximum = maximum

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in {"POST", "PATCH", "PUT", "DELETE"}:
            await self.app(scope, receive, send)
            return
        maximum = self.maximum
        if scope["method"] == "POST" and re.fullmatch(
            r"/api/v1/(?:projects/[0-9a-fA-F-]{36}/scans|"
            r"integrations/projects/[0-9a-fA-F-]{36}/scans/[0-9a-fA-F-]{36}/sboms)",
            scope["path"],
        ):
            maximum = 8 * 1024 * 1024
        lengths = [value for name, value in scope.get("headers", []) if name == b"content-length"]
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit() or len(lengths[0]) > 20:
                response = JSONResponse({"detail": "Invalid content length"}, status_code=400)
                await response(scope, receive, send)
                return
            if int(lengths[0]) > maximum:
                response = JSONResponse({"detail": "Request body too large"}, status_code=413)
                await response(scope, receive, send)
                return
        data = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(data) + len(chunk) > maximum:
                response = JSONResponse({"detail": "Request body too large"}, status_code=413)
                await response(scope, receive, send)
                return
            data.extend(chunk)
            more = message.get("more_body", False)
        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(data), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
