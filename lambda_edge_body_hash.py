import base64
import hashlib


def _body_bytes(body):
    if not body:
        return b""
    data = body.get("data", "")
    if body.get("encoding") == "base64":
        return base64.b64decode(data, validate=True)
    if body.get("encoding") == "text":
        return data.encode("utf-8")
    raise ValueError("Unsupported CloudFront request-body encoding.")


def handler(event, _context):
    request = event["Records"][0]["cf"]["request"]
    body = request.get("body", {})
    if body.get("inputTruncated"):
        return {
            "status": "413",
            "statusDescription": "Payload Too Large",
            "headers": {
                "cache-control": [
                    {"key": "Cache-Control", "value": "no-store"}
                ],
                "content-type": [
                    {"key": "Content-Type", "value": "text/plain; charset=utf-8"}
                ],
            },
            "body": "Request body exceeds the supported limit.",
        }

    request.setdefault("headers", {})["x-amz-content-sha256"] = [
        {
            "key": "X-Amz-Content-Sha256",
            "value": hashlib.sha256(_body_bytes(body)).hexdigest(),
        }
    ]
    request["headers"]["x-forwarded-proto"] = [
        {"key": "X-Forwarded-Proto", "value": "https"}
    ]
    return request
