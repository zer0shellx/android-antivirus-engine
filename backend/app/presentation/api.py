from __future__ import annotations

import hmac
import json
import logging
import os
import threading
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

from app.application.services import SignatureService, TelemetryService
from app.domain.models import Detection
from app.infrastructure.auth import TenantAuth
from app.infrastructure.exports import detections_to_csv, detections_to_stix
from app.infrastructure.feeds import FeedIngestor, IngestReport, malware_bazaar_fetcher
from app.infrastructure.indicators import IndicatorFeed, RefreshReport, threatfox_fetcher
from app.infrastructure.reputation import ReputationService
from app.infrastructure.safe_browsing import SafeBrowsingService
from app.infrastructure.signing import BundleSigner
from app.infrastructure.sqlite_repositories import SQLiteStore
from app.infrastructure.store_factory import create_store
from app.presentation.schemas import DetectionIn, TelemetryAck

BASE_DIR = Path(__file__).resolve().parents[2]
TEMPLATES = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Every path is overridable. The defaults are the repo layout, which is right
# for a laptop and wrong for a deployment: a container wants its database on a
# mounted volume, and its signing key injected as a secret rather than sitting
# in the working directory. See docs/deployment.md.
SIGNING_KEY = Path(os.getenv("AVENGINE_SIGNING_KEY", BASE_DIR / "signing_key.pem"))
DB_PATH = Path(os.getenv("AVENGINE_DB_PATH", BASE_DIR / "avengine.db"))
SIGNATURES_JSON = Path(os.getenv("AVENGINE_SIGNATURES", BASE_DIR / "signatures.json"))

# Generated from signatures/heuristics.yaml by generate_heuristics.py. Served
# signed so a device can take new detection logic without a Play Store release --
# and, more importantly, so it can refuse logic that did not come from us.
HEURISTICS_JSON = Path(os.getenv("AVENGINE_HEURISTICS", BASE_DIR / "heuristics.json"))

# Rules withdrawn in an emergency, by id. A rule that turns out to flag a popular
# app has to be killable within the hour: waiting on a store review while every
# install screams about a false positive is not a recovery plan. Listing an id
# here disables it on every device at the next sync, and the device keeps
# honouring that list until a later bundle drops the id.
REVOKED_RULES = [r.strip() for r in os.getenv("AVENGINE_REVOKED_RULES", "").split(",") if r.strip()]

# Feed ingestion. With a MalwareBazaar Auth-Key set, the backend pulls fresh
# Android malware hashes on an interval and folds the new ones into the database;
# the device's daily sync then carries them out. Off by default -- no key, no
# outbound crawling -- so a bare deployment behaves exactly as before.
FEED_API_KEY = os.getenv("AVENGINE_FEED_API_KEY", "")
FEED_INTERVAL_HOURS = float(os.getenv("AVENGINE_FEED_INTERVAL_HOURS", "6"))

# Network indicators for the DNS firewall. The last successful ThreatFox
# snapshot is persisted and served as a signed bundle even while the provider
# is unavailable. Without a key the channel remains available at version zero.
THREATFOX_API_KEY = os.getenv("AVENGINE_THREATFOX_API_KEY", "")
INDICATOR_INTERVAL_HOURS = float(os.getenv("AVENGINE_INDICATOR_INTERVAL_HOURS", "6"))
INDICATOR_DAYS = int(os.getenv("AVENGINE_INDICATOR_DAYS", "1"))
INDICATOR_PATH = Path(
    os.getenv("AVENGINE_INDICATORS_PATH", BASE_DIR / "network_blocklist.json")
)
# The manual-trigger endpoint is gated by this. Without it, /admin/ingest is
# closed entirely -- an open "add to the malware database" endpoint would be a
# gift to anyone who wanted to poison it.
ADMIN_KEY = os.getenv("AVENGINE_ADMIN_KEY", "")

# Bounds for the batch indicator check: how many domains/IPs one request may ask
# about (to cap VirusTotal cost per scan), and how many engines must agree before
# an indicator is called malicious. One engine is noise; a handful is signal.
MAX_INDICATORS = 20
INDICATOR_CONSENSUS = 3

# Vite's dev server. Production must set AVENGINE_CORS_ORIGINS to the real
# dashboard origin -- these defaults are useless to an attacker but also
# useless in production, which is the safe way round.
DEV_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"

log = logging.getLogger(__name__)


def create_app(
    reputation_service: ReputationService | None = None,
    feed_ingestor: FeedIngestor | None = None,
    safe_browsing_service: SafeBrowsingService | None = None,
    indicator_feed: IndicatorFeed | None = None,
) -> FastAPI:
    # SQLite by default; Postgres when DATABASE_URL is set. The API is written
    # against the repository protocol, so it is identical either way.
    store = create_store(signatures_json=SIGNATURES_JSON, db_path=DB_PATH)
    signature_service = SignatureService(store)
    telemetry_service = TelemetryService(store)
    signer = _load_signer()
    # Injectable so tests never reach the live VirusTotal API. In production it
    # is built from the key in the environment; absent a key it answers
    # "not-configured" and the device falls back to local heuristics.
    reputation = reputation_service or ReputationService(os.getenv("AVENGINE_VT_API_KEY", ""))
    url_reputation = safe_browsing_service or SafeBrowsingService(
        os.getenv("AVENGINE_SAFE_BROWSING_API_KEY", "")
    )
    # Feed ingestion: on only when a feed key is configured. Injectable so the
    # admin endpoint and the scheduler can be tested with a scripted feed.
    ingestor = feed_ingestor or _build_ingestor(store)
    indicators = indicator_feed or _build_indicator_feed()
    # Multi-tenant access control. With no keys configured the backend is open,
    # exactly as before; the moment any key exists, roles are enforced.
    auth = TenantAuth.from_env()

    def require(role: str):
        """A dependency that admits a caller holding at least [role]."""

        def dependency(
            x_api_key: str | None = Header(default=None),
            x_admin_key: str | None = Header(default=None),
        ) -> None:
            if not auth.configured:
                return  # open mode: no keys defined
            principal = auth.principal_for(x_api_key, x_admin_key)
            if principal is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required"
                )
            if not principal.can(role):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"role '{role}' required",
                )

        return dependency

    api = FastAPI(title="AVEngine Prototype Backend")

    # The React dashboard runs on its own origin during development (Vite on
    # :5173), so the browser blocks its fetches without this. Origins are read
    # from AVENGINE_CORS_ORIGINS and default to the local dev server only --
    # never "*", which would let any page on the internet read this fleet's
    # detection log straight out of an operator's browser.
    origins = [o.strip() for o in os.getenv("AVENGINE_CORS_ORIGINS", DEV_ORIGINS).split(",") if o.strip()]
    api.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["X-API-Key", "Content-Type"],
    )

    @api.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.on_event("startup")
    def on_startup() -> None:
        store.initialize()
        _start_feed_scheduler(ingestor)
        _start_indicator_scheduler(indicators if THREATFOX_API_KEY else None)

    @api.post("/admin/ingest")
    def admin_ingest(_: None = Depends(require("admin"))) -> dict:
        """Run one feed ingestion now, and report what it added.

        For an operator or a cron job that would rather drive ingestion on its
        own schedule than rely on the in-process timer. Admin-gated: this
        endpoint grows the malware database, and a lesser role would let anyone
        who can read the fleet also flood it with junk or a chosen hash.
        """
        if ingestor is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="no feed configured",
            )
        report: IngestReport = ingestor.ingest()
        return {
            "ok": report.ok,
            "fetched": report.fetched,
            "added": report.added,
            "version": report.version,
            "error": report.error,
        }

    @api.post("/admin/network/blocklist/refresh")
    def admin_refresh_blocklist(_: None = Depends(require("admin"))) -> dict:
        """Refresh the ThreatFox snapshot now without discarding the last good list on failure."""
        report: RefreshReport = indicators.refresh()
        return asdict(report)

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @api.get("/stats")
    def get_stats(_: None = Depends(require("operator"))) -> dict:
        """Aggregate counts for the dashboard.

        Separate from `GET /signatures` on purpose: that returns the whole
        2.5 MB bundle, and the dashboard only needs the version and a count.
        """
        return _asdict(telemetry_service.stats())

    def _signed(payload: dict) -> Response:
        # Serve pre-serialized bytes and sign those exact bytes: the device
        # verifies what it received, so the two sides can never disagree about
        # JSON formatting the way re-serializing both ends would allow.
        body = json.dumps(payload).encode()
        headers = {}
        if signer is not None:
            headers["X-Signature"] = signer.sign_b64(body)
            headers["X-Signature-Key-Id"] = signer.key_id
        return Response(content=body, media_type="application/json", headers=headers)

    @api.get("/network/blocklist")
    def get_network_blocklist() -> Response:
        """Signed domain/IP intelligence consumed by the Android DNS firewall."""
        return _signed(indicators.snapshot())

    @api.get("/reputation")
    def get_reputation(sha256: str) -> dict:
        """Third-party reputation for a file hash, via VirusTotal.

        A hash is the whole request -- never the file, and never anything that
        identifies the device or user -- so this is the privacy-preserving edge
        of cloud intelligence: the backend learns a SHA-256 it very likely
        already knows about, and nothing else.

        Always 200. "We could not check" (no key, VT down) is an answer the
        device must be able to act on -- by falling back to local analysis --
        and dressing it up as an error would only make the client guess.
        """
        h = sha256.strip().lower()
        if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="sha256 must be 64 hex characters",
            )
        return reputation.lookup(h).as_dict()

    @api.get("/export/detections.csv")
    def export_csv(_: None = Depends(require("operator"))) -> Response:
        """The fleet's detections as CSV, for a spreadsheet or a blocklist.

        Operator-gated: this is the fleet's threat data, and an open export would
        hand an attacker a map of what every device has caught.
        """
        records = telemetry_service.recent_detections(limit=500)
        body = detections_to_csv(records)
        return Response(
            content=body,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=avengine-detections.csv"},
        )

    @api.get("/export/stix.json")
    def export_stix(_: None = Depends(require("operator"))) -> dict:
        """The detected indicators as a STIX 2.1 bundle, for a threat-intel platform.

        One indicator per distinct hash, each tagged with the MITRE ATT&CK
        techniques its category maps to, so the export drops into the shared
        vocabulary other tools already use.
        """
        records = telemetry_service.recent_detections(limit=500)
        return detections_to_stix(records)

    @api.post("/reputation/indicators")
    def check_indicators(body: dict) -> dict:
        """Check the domains and IPs an app contains against VirusTotal.

        The device sends the indicators it extracted from an APK -- public app
        content, never anything about the user -- in one request, and the backend
        checks each and returns only the ones a consensus of engines flagged.
        Batching here is deliberate: the backend caches per indicator and holds
        the VirusTotal quota, so the same popular domains are free after the
        first device asks, and a fleet does not each burn the rate limit.

        Always 200, with `checked` false when no key is configured -- the device
        falls back to its local IOC rules, exactly as when offline.
        """
        if not reputation.configured:
            return {"checked": False, "malicious_domains": [], "malicious_ips": []}

        domains = [str(d).strip().lower() for d in (body.get("domains") or [])][:MAX_INDICATORS]
        ips = [str(i).strip() for i in (body.get("ips") or [])][:MAX_INDICATORS]

        bad_domains = [d for d in domains if d and reputation.lookup_domain(d).malicious >= INDICATOR_CONSENSUS]
        bad_ips = [i for i in ips if i and reputation.lookup_ip(i).malicious >= INDICATOR_CONSENSUS]
        return {"checked": True, "malicious_domains": bad_domains, "malicious_ips": bad_ips}

    @api.post("/reputation/url")
    def check_url(body: dict) -> dict:
        """Check one exact URL with Google Safe Browsing.

        The API key remains server-side. An unavailable or unconfigured lookup
        returns ``checked: false`` so the Android client can show an honest
        unknown state and keep its local heuristic result.
        """
        try:
            return url_reputation.lookup(str(body.get("url") or "")).as_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.get("/heuristics")
    def get_heuristics() -> Response:
        """The heuristic rule bundle, signed exactly like the signature bundle.

        Rules ship in the APK too, so this is an update channel rather than the
        only source. That matters for the failure mode: a device that cannot
        reach this endpoint keeps the rules it was built with and stays useful,
        where a device that trusted an unsigned response could be handed rules
        that score real malware at zero.

        Served whole rather than as a delta. The bundle is a few tens of
        kilobytes against the signature database's 2.5 MB, so the complexity of
        merging deltas -- and the extra ways that can go wrong -- buys nothing.
        """
        try:
            payload = json.loads(HEURISTICS_JSON.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            log.exception("heuristic bundle unreadable at %s", HEURISTICS_JSON)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="heuristic bundle unavailable",
            ) from None

        # Sent even when empty: the device must be able to tell "nothing is
        # revoked" from "this backend does not do revocation", and an absent
        # field cannot say which.
        payload["revoked"] = REVOKED_RULES
        return _signed(payload)

    @api.get("/signatures")
    def get_signatures(since: int | None = None) -> Response:
        """The signature bundle, or only what changed since a device's version.

        Without `since` this returns the full bundle, unchanged, so an older
        client keeps working. With `since` it returns a delta — the brief's
        "daily incremental update" — which is signed exactly like the full
        bundle, since a forged delta is every bit as dangerous as a forged
        bundle (dropping one hash is enough to blind the scanner to it).
        """
        if since is None:
            return _signed(_asdict(signature_service.current_bundle()))

        try:
            delta = signature_service.delta_since(since)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return _signed(
            {
                "version": delta.version,
                "mode": "full" if delta.full else "delta",
                "added": [asdict(s) for s in delta.added],
                "removed": delta.removed,
            }
        )

    @api.post("/telemetry", status_code=status.HTTP_201_CREATED)
    def post_telemetry(
        detection: DetectionIn,
        _: None = Depends(require("device")),
    ) -> TelemetryAck:
        detection_id = telemetry_service.record_detection(
            Detection(
                **detection.model_dump(),
                reported_at=datetime.now(timezone.utc),
            )
        )
        return TelemetryAck(id=detection_id, status="recorded")

    @api.get("/telemetry")
    def get_telemetry(limit: int = 100, _: None = Depends(require("operator"))) -> list[dict]:
        try:
            detections = telemetry_service.recent_detections(limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return [_asdict(detection) for detection in detections]

    @api.get("/devices")
    def get_devices(limit: int = 100, _: None = Depends(require("operator"))) -> list[dict]:
        try:
            devices = telemetry_service.device_statuses(limit=limit)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return [_asdict(device) for device in devices]

    @api.get("/dashboard", response_class=HTMLResponse)
    def dashboard(request: Request):
        detections = telemetry_service.recent_detections(limit=200)
        devices = telemetry_service.device_statuses(limit=100)
        return TEMPLATES.TemplateResponse(
            request,
            "dashboard.html",
            {
                "detections": [_asdict(d) for d in detections],
                "devices": [_asdict(d) for d in devices],
            },
        )

    return api


def _load_signer() -> BundleSigner | None:
    """The bundle signer, or None when no key is installed.

    A missing key is survivable for local development — the endpoint just
    serves unsigned bytes — but the device rejects unsigned bundles, so sync
    will fail until `python signatures/keygen.py` has been run.
    """
    # A short-syntax Docker bind mount creates a directory when its source file
    # is missing. Treat any non-file path as an absent key instead of crashing
    # while trying to read directory bytes. Production Compose additionally
    # disables that auto-creation so the configuration error is reported early.
    if not SIGNING_KEY.is_file():
        log.warning(
            "no signing key file at %s - /signatures will be served unsigned and "
            "devices will reject it; run: python signatures/keygen.py",
            SIGNING_KEY,
        )
        return None
    return BundleSigner.from_pem_file(SIGNING_KEY)


def _build_ingestor(store: SQLiteStore) -> FeedIngestor | None:
    """A MalwareBazaar ingestor when a feed key is configured, else None."""
    if not FEED_API_KEY:
        return None
    return FeedIngestor(store, malware_bazaar_fetcher(FEED_API_KEY))


def _build_indicator_feed() -> IndicatorFeed:
    return IndicatorFeed(
        INDICATOR_PATH,
        threatfox_fetcher(days=INDICATOR_DAYS, api_key=THREATFOX_API_KEY),
    )


def _start_indicator_scheduler(feed: IndicatorFeed | None) -> None:
    """Refresh network indicators in the background while preserving the last good snapshot."""
    if feed is None or INDICATOR_INTERVAL_HOURS <= 0:
        return

    interval_seconds = INDICATOR_INTERVAL_HOURS * 3600

    def loop() -> None:
        while True:
            try:
                report = feed.refresh()
                if report.ok:
                    log.info(
                        "indicator refresh: kept %d, version now %d",
                        report.kept,
                        report.version,
                    )
                else:
                    log.warning("indicator refresh failed: %s", report.error)
            except Exception:
                log.exception("indicator refresh raised")
            time.sleep(interval_seconds)

    threading.Thread(target=loop, name="indicator-refresh", daemon=True).start()


def _start_feed_scheduler(ingestor: FeedIngestor | None) -> None:
    """Pull from the feed on an interval, in a daemon thread.

    A background thread rather than an external cron so a single `uvicorn`
    process is self-updating out of the box. It is a daemon, so it never holds
    the process open on shutdown, and every run is wrapped: a feed outage logs
    and waits for the next tick rather than killing the thread. Off entirely
    when no feed is configured or the interval is non-positive.
    """
    if ingestor is None or FEED_INTERVAL_HOURS <= 0:
        return

    interval_seconds = FEED_INTERVAL_HOURS * 3600

    def loop() -> None:
        while True:
            try:
                report = ingestor.ingest()
                if report.ok and report.added:
                    log.info("feed ingest: added %d, version now %d", report.added, report.version)
                elif not report.ok:
                    log.warning("feed ingest failed: %s", report.error)
            except Exception:
                log.exception("feed ingest raised")
            time.sleep(interval_seconds)

    threading.Thread(target=loop, name="feed-ingest", daemon=True).start()


def _require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("AVENGINE_API_KEY")
    if not expected:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="invalid API key")


def _asdict(value) -> dict:
    data = asdict(value)
    if isinstance(data.get("reported_at"), datetime):
        data["reported_at"] = data["reported_at"].isoformat()
    if isinstance(data.get("last_seen_at"), datetime):
        data["last_seen_at"] = data["last_seen_at"].isoformat()
    return data
