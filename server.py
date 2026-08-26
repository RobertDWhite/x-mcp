"""x-mcp — an MCP server in front of the X (Twitter) API v2.

One FastMCP streamable-HTTP app on :8080 that gives agents a voice on X
without handing them a blank cheque. Reads are free; **writes are two-step**:
`draft_post` returns a rendered preview plus a single-use confirm token, and
nothing is published until `publish_post` is called with that exact token.
An agent therefore cannot post in a single call — the preview always exists
first, which is the whole point when the output is public and permanent.

  * MCP endpoint (bearer-gated):  https://<MCP_HOST>/mcp
      Read:  whoami, get_tweet, get_user_posts, get_mentions, get_home_timeline,
             search_recent
      Write: draft_post -> publish_post (confirm-first), list_drafts
  * /healthz is open (liveness/readiness).

There is deliberately no delete tool: deletion is destructive and irreversible,
and this server is scoped to publishing. Remove a post from the X app.

Auth (client -> this server): a static bearer token, MCP_TOKEN. When MCP_TOKEN
is unset the gate is disabled (handy for local dev); set it in any real deploy.

Auth (this server -> X): OAuth 1.0a user context, signed per request from
X_API_KEY / X_API_SECRET / X_ACCESS_TOKEN / X_ACCESS_TOKEN_SECRET. User context
(not app-only bearer) is required because posting acts *as* the account. If the
four values are unset every tool returns a clear "not configured" error rather
than a stack trace, so the service can be deployed before the credentials exist.

Drafts live in memory only: a restart clears them. That is intentional — a
stale confirm token should never outlive the process that showed the preview.
"""

import base64
import hashlib
import hmac
import logging
import os
import secrets
import time
from urllib.parse import quote, urlencode

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

MCP_TOKEN = os.environ.get("MCP_TOKEN", "")
PORT = int(os.environ.get("PORT", "8080"))
HTTP_TIMEOUT = float(os.environ.get("X_TIMEOUT", "30"))

API_KEY = os.environ.get("X_API_KEY", "")
API_SECRET = os.environ.get("X_API_SECRET", "")
ACCESS_TOKEN = os.environ.get("X_ACCESS_TOKEN", "")
ACCESS_SECRET = os.environ.get("X_ACCESS_TOKEN_SECRET", "")

# 280 is the long-standing standard limit. Premium accounts allow more, so it is
# an env knob rather than a constant — but we validate *something*, because the
# API rejects an over-length post only after the agent thinks it succeeded.
MAX_CHARS = int(os.environ.get("X_MAX_CHARS", "280"))
DRAFT_TTL = int(os.environ.get("X_DRAFT_TTL", "600"))  # seconds

BASE = "https://api.x.com"

log = logging.getLogger("x-mcp")

mcp = FastMCP(
    "x",
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)

_client = httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=False)

# confirm_token -> {"text", "reply_to", "created": epoch}
_DRAFTS: dict[str, dict] = {}

# Cached /2/users/me lookup; the account id is needed by several read endpoints
# and never changes for a fixed credential set.
_ME: dict | None = None


class XError(RuntimeError):
    """Raised when X answers with an error, or when credentials are missing."""


# --- OAuth 1.0a -------------------------------------------------------------

def _require_creds() -> None:
    missing = [
        name
        for name, val in (
            ("X_API_KEY", API_KEY),
            ("X_API_SECRET", API_SECRET),
            ("X_ACCESS_TOKEN", ACCESS_TOKEN),
            ("X_ACCESS_TOKEN_SECRET", ACCESS_SECRET),
        )
        if not val
    ]
    if missing:
        raise XError(
            "x-mcp is not configured: missing " + ", ".join(missing) + ". "
            "Create an X app with Read+Write permissions, generate the "
            "consumer keys and an access token/secret pair, and set them in the "
            "x-mcp-env secret."
        )


def _pct(value: str) -> str:
    """RFC3986 percent-encoding — everything but unreserved chars."""
    return quote(str(value), safe="~-._")


def _oauth_header(method: str, url: str, query: dict | None = None) -> str:
    """Sign a request with OAuth 1.0a HMAC-SHA1 (user context).

    Only query parameters enter the signature base string; a JSON request body
    does not, which is what X expects for the v2 JSON endpoints.
    """
    _require_creds()
    oauth = {
        "oauth_consumer_key": API_KEY,
        "oauth_nonce": secrets.token_hex(16),
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": str(int(time.time())),
        "oauth_token": ACCESS_TOKEN,
        "oauth_version": "1.0",
    }
    signing_params = {**(query or {}), **oauth}
    param_str = "&".join(
        f"{_pct(k)}={_pct(v)}" for k, v in sorted(signing_params.items())
    )
    base_str = f"{method.upper()}&{_pct(url)}&{_pct(param_str)}"
    signing_key = f"{_pct(API_SECRET)}&{_pct(ACCESS_SECRET)}"
    signature = base64.b64encode(
        hmac.new(signing_key.encode(), base_str.encode(), hashlib.sha1).digest()
    ).decode()
    oauth["oauth_signature"] = signature
    return "OAuth " + ", ".join(f'{_pct(k)}="{_pct(v)}"' for k, v in sorted(oauth.items()))


def _call(method: str, path: str, query: dict | None = None, body: dict | None = None) -> dict:
    url = f"{BASE}{path}"
    query = {k: v for k, v in (query or {}).items() if v not in (None, "")}
    headers = {"Authorization": _oauth_header(method, url, query)}
    if body is not None:
        headers["Content-Type"] = "application/json"
    full = f"{url}?{urlencode(query)}" if query else url
    r = _client.request(method, full, headers=headers, json=body)
    if r.status_code == 429:
        reset = r.headers.get("x-rate-limit-reset", "")
        raise XError(
            "X rate limit hit"
            + (f"; resets at epoch {reset}" if reset else "")
            + ". Free-tier API access is heavily capped — check your plan."
        )
    if r.status_code >= 400:
        # X error bodies carry the useful detail; surface it rather than a bare code.
        raise XError(f"X {method} {path} -> HTTP {r.status_code}: {r.text[:400]}")
    if not r.content:
        return {}
    payload = r.json()
    if isinstance(payload, dict) and payload.get("errors") and "data" not in payload:
        raise XError(f"X {method} {path} returned errors: {str(payload['errors'])[:400]}")
    return payload


def _me() -> dict:
    global _ME
    if _ME is None:
        data = _call("GET", "/2/users/me", {"user.fields": "username,name,verified"})
        _ME = data.get("data", {})
    return _ME


TWEET_FIELDS = "created_at,public_metrics,conversation_id,in_reply_to_user_id"


def _fmt(payload: dict) -> dict:
    """Project a v2 tweet payload down to the fields callers actually read."""
    items = payload.get("data") or []
    if isinstance(items, dict):
        items = [items]
    users = {u["id"]: u for u in (payload.get("includes", {}).get("users") or [])}
    out = []
    for t in items:
        author = users.get(t.get("author_id"), {})
        m = t.get("public_metrics") or {}
        out.append({
            "id": t.get("id"),
            "text": t.get("text"),
            "created_at": t.get("created_at"),
            "author": author.get("username"),
            "url": f"https://x.com/{author.get('username', 'i')}/status/{t.get('id')}",
            "likes": m.get("like_count"),
            "reposts": m.get("retweet_count"),
            "replies": m.get("reply_count"),
        })
    return {"count": len(out), "posts": out}


def _clamp(count: int, lo: int = 5, hi: int = 100) -> int:
    return max(lo, min(hi, int(count)))


# --- read tools -------------------------------------------------------------

@mcp.tool()
def whoami() -> dict:
    """The X account these credentials act as.

    Call this first when unsure which account is wired up — every write posts
    as this user.
    """
    return _me()


@mcp.tool()
def get_tweet(tweet_id: str) -> dict:
    """Fetch a single post by id.

    Returns {count, posts:[{id, text, created_at, author, url, likes, reposts,
    replies}]}.
    """
    return _fmt(_call("GET", f"/2/tweets/{tweet_id}", {
        "tweet.fields": TWEET_FIELDS, "expansions": "author_id",
        "user.fields": "username",
    }))


@mcp.tool()
def get_user_posts(username: str, count: int = 20) -> dict:
    """Recent posts from one account. username: handle without the leading @."""
    handle = username.lstrip("@")
    user = _call("GET", f"/2/users/by/username/{handle}").get("data") or {}
    if not user.get("id"):
        raise XError(f"no such account: @{handle}")
    return _fmt(_call("GET", f"/2/users/{user['id']}/tweets", {
        "max_results": _clamp(count), "tweet.fields": TWEET_FIELDS,
        "expansions": "author_id", "user.fields": "username",
    }))


@mcp.tool()
def get_mentions(count: int = 20) -> dict:
    """Recent posts mentioning the authenticated account."""
    return _fmt(_call("GET", f"/2/users/{_me()['id']}/mentions", {
        "max_results": _clamp(count), "tweet.fields": TWEET_FIELDS,
        "expansions": "author_id", "user.fields": "username",
    }))


@mcp.tool()
def get_home_timeline(count: int = 20) -> dict:
    """The authenticated account's reverse-chronological home timeline."""
    return _fmt(_call("GET", f"/2/users/{_me()['id']}/timelines/reverse_chronological", {
        "max_results": _clamp(count), "tweet.fields": TWEET_FIELDS,
        "expansions": "author_id", "user.fields": "username",
    }))


@mcp.tool()
def search_recent(query: str, count: int = 20) -> dict:
    """Search posts from the last 7 days.

    query: an X search query, e.g. 'from:nasa -is:retweet' or '"home lab"
    lang:en'. Recent-search availability depends on your API plan.
    """
    return _fmt(_call("GET", "/2/tweets/search/recent", {
        "query": query, "max_results": _clamp(count, 10, 100),
        "tweet.fields": TWEET_FIELDS, "expansions": "author_id",
        "user.fields": "username",
    }))


# --- write tools (confirm-first) --------------------------------------------

def _reap() -> None:
    cutoff = time.time() - DRAFT_TTL
    for tok in [t for t, d in _DRAFTS.items() if d["created"] < cutoff]:
        _DRAFTS.pop(tok, None)


@mcp.tool()
def draft_post(text: str, reply_to_tweet_id: str = "") -> dict:
    """Stage a post and return a preview. **This does NOT publish anything.**

    Validates length and renders exactly what would go out, then returns a
    single-use `confirm_token`. Call publish_post with that token to actually
    publish. Show the preview to the human before doing so — that is the entire
    reason this is two steps.

    text: the post body. reply_to_tweet_id: optional id to reply to.

    Returns {confirm_token, preview, chars, expires_in_seconds}.
    """
    _require_creds()
    body = (text or "").strip()
    if not body:
        raise XError("text is empty — nothing to post")
    if len(body) > MAX_CHARS:
        raise XError(
            f"text is {len(body)} characters, over the {MAX_CHARS} limit. "
            "Shorten it, or raise X_MAX_CHARS if this account has premium length."
        )
    _reap()
    token = secrets.token_urlsafe(12)
    _DRAFTS[token] = {"text": body, "reply_to": reply_to_tweet_id.strip(), "created": time.time()}
    return {
        "confirm_token": token,
        "preview": body,
        "chars": len(body),
        "posting_as": _me().get("username"),
        "reply_to": reply_to_tweet_id.strip() or None,
        "expires_in_seconds": DRAFT_TTL,
        "next_step": "Show this preview to the human, then call "
                     "publish_post(confirm_token) to publish it.",
    }


@mcp.tool()
def list_drafts() -> dict:
    """Staged-but-unpublished drafts and their remaining lifetime."""
    _reap()
    now = time.time()
    return {"count": len(_DRAFTS), "drafts": [
        {
            "confirm_token": t,
            "preview": d["text"],
            "reply_to": d["reply_to"] or None,
            "expires_in_seconds": int(DRAFT_TTL - (now - d["created"])),
        }
        for t, d in _DRAFTS.items()
    ]}


@mcp.tool()
def publish_post(confirm_token: str) -> dict:
    """Publish a draft created by draft_post. **This is public and permanent.**

    Requires the exact confirm_token from draft_post. The token is single-use
    and expires, so a stale or invented one fails rather than posting something
    the human never saw. There is no delete tool — remove posts from the X app.

    Returns {id, url, text}.
    """
    _reap()
    draft = _DRAFTS.pop((confirm_token or "").strip(), None)
    if draft is None:
        raise XError(
            "unknown or expired confirm_token. Call draft_post first and pass "
            "the token it returns (drafts expire after "
            f"{DRAFT_TTL}s and each token works once)."
        )
    payload: dict = {"text": draft["text"]}
    if draft["reply_to"]:
        payload["reply"] = {"in_reply_to_tweet_id": draft["reply_to"]}
    data = _call("POST", "/2/tweets", body=payload).get("data") or {}
    username = _me().get("username", "i")
    log.info("published post %s", data.get("id"))
    return {
        "id": data.get("id"),
        "text": data.get("text"),
        "url": f"https://x.com/{username}/status/{data.get('id')}",
    }


# --- HTTP plumbing ----------------------------------------------------------

async def _healthz(_request: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")


class Gate(BaseHTTPMiddleware):
    """Bearer auth for the MCP endpoint only; everything else 404s.

    The bearer is required on /mcp (and /mcp/*). Any other path — including the
    OAuth discovery probes MCP clients make on startup (/.well-known/oauth-*,
    /register) — returns 404, NOT 401. A 401 on those probes makes a client
    believe OAuth is required and attempt an interactive authorization flow,
    which hangs in headless/sandboxed clients and surfaces as a connection
    timeout. /healthz stays open.
    """

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path == "/healthz":
            return await call_next(request)
        if path == "/mcp" or path.startswith("/mcp/"):
            if MCP_TOKEN and request.headers.get("authorization", "") != f"Bearer {MCP_TOKEN}":
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await call_next(request)
        return PlainTextResponse("not found", status_code=404)


app = mcp.streamable_http_app()
app.add_middleware(Gate)
app.router.routes.append(Route("/healthz", _healthz, methods=["GET"]))


if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(level=logging.INFO)
    if not MCP_TOKEN:
        log.warning("MCP_TOKEN is unset; the MCP endpoint is UNAUTHENTICATED")
    if not (API_KEY and API_SECRET and ACCESS_TOKEN and ACCESS_SECRET):
        log.warning("X credentials incomplete; tools will return a config error")
    uvicorn.run(app, host="0.0.0.0", port=PORT)
