"""Actual byte/depth bounds for API write bodies, before JSON parsing."""

import asyncio

from starlette.responses import JSONResponse


class MonitoringBodyLimitMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") not in {"POST", "PUT", "PATCH", "DELETE"}:
            await self.app(scope, receive, send)
            return
        body = bytearray()
        limit = 6 * 1024 * 1024 if scope.get("path", "").rstrip("/").endswith("/detect/batch") else 65536
        encodings = [value for key, value in scope.get("headers", []) if key.lower() == b"content-encoding"]
        if len(encodings) > 1 or (encodings and encodings[0].lower() != b"identity"):
            await JSONResponse({"detail": "Unsupported request encoding"}, status_code=415)(scope, receive, send)
            return
        depth, quoted, escaped = 0, False, False
        try:
            async with asyncio.timeout(5):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > limit:
                        await JSONResponse({"detail": "Request too large"}, status_code=413)(scope, receive, send)
                        return
                    for char in chunk:
                        if quoted:
                            if escaped:
                                escaped = False
                            elif char == 92:
                                escaped = True
                            elif char == 34:
                                quoted = False
                        elif char == 34:
                            quoted = True
                        elif char in (91, 123):
                            depth += 1
                            if depth > 32:
                                await JSONResponse({"detail": "Request nesting limit exceeded"}, status_code=413)(
                                    scope, receive, send
                                )
                                return
                        elif char in (93, 125):
                            depth -= 1
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await JSONResponse({"detail": "Request timed out"}, status_code=408)(scope, receive, send)
            return

        sent = False

        async def buffered_receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, buffered_receive, send)
