"""
URL Validator API
-----------------
POST /validate        → Upload one or more CSVs, returns job_id
GET  /status/{job_id} → Check job progress
GET  /results/{job_id}→ Download result CSV
GET  /jobs            → List all jobs
DELETE /jobs/{job_id} → Delete a job
"""

import asyncio
import aiohttp
import dns.resolver
import uuid
import time
import os
import io
import pandas as pd
from datetime import datetime
from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks
from fastapi.responses import StreamingResponse, JSONResponse
from typing import List
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(
    title="URL Validator API",
    description="Validate 2 lakh URLs — checks reachability, DNS, SSL, content",
    version="1.0.0"
)

# ─── CONFIG ───────────────────────────────────────────────────────────────────
WORKERS             = int(os.getenv("WORKERS", 100))
REQUEST_TIMEOUT     = int(os.getenv("REQUEST_TIMEOUT", 12))
MIN_CONTENT_BYTES   = int(os.getenv("MIN_CONTENT_BYTES", 100))
DNS_TIMEOUT         = float(os.getenv("DNS_TIMEOUT", 5.0))
USER_AGENT          = "Mozilla/5.0 (compatible; URLValidator/1.0)"
RESULTS_DIR         = "/tmp/url_validator_results"
# ──────────────────────────────────────────────────────────────────────────────

os.makedirs(RESULTS_DIR, exist_ok=True)

# In-memory job store: { job_id: { status, total, done, started_at, files, errors } }
JOBS: dict = {}


# ─── HELPERS ─────────────────────────────────────────────────────────────────

def normalize_url(url: str) -> str:
    url = str(url).strip()
    if not url or url.lower() in ("nan", "none", ""):
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def find_url_column(df: pd.DataFrame) -> str:
    for col in df.columns:
        if col.strip().lower() == "url":
            return col
    raise ValueError(f"No 'url'/'URL' column found. Columns: {list(df.columns)}")


def load_urls_from_csvs(files_data: list[tuple[str, bytes]]) -> pd.DataFrame:
    """Load and merge URLs from multiple CSVs, tracking source file."""
    frames = []
    for filename, content in files_data:
        try:
            df = pd.read_csv(io.BytesIO(content), dtype=str, low_memory=False)
            url_col = find_url_column(df)
            df = df.rename(columns={url_col: "url"})
            df["source_file"] = filename
            frames.append(df)
        except Exception as e:
            logger.warning(f"Skipping {filename}: {e}")
    if not frames:
        raise ValueError("No valid CSVs with a 'url' column were provided.")
    merged = pd.concat(frames, ignore_index=True)
    merged["url"] = merged["url"].apply(normalize_url)
    merged = merged[merged["url"] != ""].copy()
    return merged


async def check_dns(domain: str) -> bool:
    """Check if domain has valid DNS records."""
    try:
        loop = asyncio.get_event_loop()
        resolver = dns.resolver.Resolver()
        resolver.lifetime = DNS_TIMEOUT
        await loop.run_in_executor(None, resolver.resolve, domain, "A")
        return True
    except Exception:
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, resolver.resolve, domain, "AAAA")
            return True
        except Exception:
            return False


async def check_url(session_ssl: aiohttp.ClientSession,
                    session_nossl: aiohttp.ClientSession,
                    url: str,
                    semaphore: asyncio.Semaphore) -> dict:
    result = {
        "url":              url,
        "dns_resolves":     False,
        "is_reachable":     False,
        "ssl_valid":        False,
        "has_content":      False,
        "isvalid":          False,
        "status_code":      None,
        "content_length":   0,
        "redirect_url":     None,
        "response_time_ms": None,
        "error":            None,
    }

    async with semaphore:
        # ── Step 1: DNS check ──────────────────────────────────────────────
        try:
            from urllib.parse import urlparse
            domain = urlparse(url).hostname or ""
            result["dns_resolves"] = await check_dns(domain)
        except Exception:
            result["dns_resolves"] = False

        if not result["dns_resolves"]:
            result["error"] = "DNS resolution failed"
            return result

        # ── Step 2: Try WITH SSL verification ─────────────────────────────
        start = time.perf_counter()
        ssl_ok = False
        try:
            async with session_ssl.get(
                url,
                timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
                allow_redirects=True,
            ) as resp:
                elapsed = int((time.perf_counter() - start) * 1000)
                body = await resp.read()
                result["status_code"]      = resp.status
                result["response_time_ms"] = elapsed
                result["content_length"]   = len(body)
                result["is_reachable"]     = resp.status < 400
                result["ssl_valid"]        = True
                result["has_content"]      = len(body) >= MIN_CONTENT_BYTES
                if str(resp.url) != url:
                    result["redirect_url"] = str(resp.url)
                ssl_ok = True
        except aiohttp.ClientSSLError:
            result["ssl_valid"] = False
            result["error"]     = "SSL certificate error"
        except asyncio.TimeoutError:
            result["error"] = "Timeout"
            return result
        except aiohttp.ClientConnectorError as e:
            result["error"] = f"Connection error: {str(e)[:100]}"
            return result
        except Exception as e:
            result["error"] = f"Unknown: {str(e)[:100]}"
            return result

        # ── Step 3: If SSL failed, retry WITHOUT SSL (still marks ssl_valid=False) ──
        if not ssl_ok:
            try:
                start = time.perf_counter()
                async with session_nossl.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
                    allow_redirects=True,
                ) as resp:
                    elapsed = int((time.perf_counter() - start) * 1000)
                    body = await resp.read()
                    result["status_code"]      = resp.status
                    result["response_time_ms"] = elapsed
                    result["content_length"]   = len(body)
                    result["is_reachable"]     = resp.status < 400
                    result["has_content"]      = len(body) >= MIN_CONTENT_BYTES
                    if str(resp.url) != url:
                        result["redirect_url"] = str(resp.url)
            except Exception as e:
                result["error"] = f"SSL failed + fallback error: {str(e)[:100]}"
                return result

        # ── Step 4: isvalid = ALL 4 checks pass ───────────────────────────
        result["isvalid"] = (
            result["dns_resolves"] and
            result["is_reachable"] and
            result["ssl_valid"]    and
            result["has_content"]
        )

    return result


async def process_job(job_id: str, files_data: list, original_df: pd.DataFrame):
    """Background task: validate all URLs and write results CSV."""
    job = JOBS[job_id]
    job["status"]     = "running"
    job["started_at"] = datetime.utcnow().isoformat()

    urls      = original_df["url"].tolist()
    total     = len(urls)
    job["total"] = total

    semaphore     = asyncio.Semaphore(WORKERS)
    connector_ssl = aiohttp.TCPConnector(limit=WORKERS + 50, ttl_dns_cache=300, use_dns_cache=True)
    connector_raw = aiohttp.TCPConnector(limit=WORKERS + 50, ttl_dns_cache=300, use_dns_cache=True)
    headers       = {"User-Agent": USER_AGENT}

    results_map = {}   # url → result dict

    async with aiohttp.ClientSession(connector=connector_ssl, headers=headers) as sess_ssl, \
               aiohttp.ClientSession(connector=connector_raw, headers=headers) as sess_raw:

        tasks = {
            asyncio.ensure_future(check_url(sess_ssl, sess_raw, url, semaphore)): url
            for url in set(urls)   # dedupe for speed, re-merge later
        }

        for coro in asyncio.as_completed(tasks):
            result = await coro
            results_map[result["url"]] = result
            job["done"] = len(results_map)

    # ── Merge results back into original dataframe (preserves all original columns) ──
    result_cols = ["dns_resolves", "is_reachable", "ssl_valid", "has_content",
                   "isvalid", "status_code", "content_length",
                   "redirect_url", "response_time_ms", "error"]

    for col in result_cols:
        original_df[col] = original_df["url"].map(
            lambda u: results_map.get(u, {}).get(col, None)
        )

    # ── Save to disk ──────────────────────────────────────────────────────────
    out_path = os.path.join(RESULTS_DIR, f"{job_id}.csv")
    original_df.to_csv(out_path, index=False)

    # ── Summary stats ─────────────────────────────────────────────────────────
    job["status"]    = "done"
    job["done"]      = total
    job["summary"]   = {
        "total":          total,
        "valid":          int(original_df["isvalid"].sum()),
        "reachable":      int(original_df["is_reachable"].sum()),
        "has_content":    int(original_df["has_content"].sum()),
        "ssl_ok":         int(original_df["ssl_valid"].sum()),
        "dns_ok":         int(original_df["dns_resolves"].sum()),
        "invalid":        int((~original_df["isvalid"]).sum()),
    }
    job["finished_at"] = datetime.utcnow().isoformat()
    logger.info(f"Job {job_id} done. {job['summary']}")


# ─── ROUTES ──────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "workers": WORKERS}


@app.post("/validate", summary="Upload CSVs and start validation job")
async def validate(
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(..., description="One or more CSV files with a 'url' column")
):
    """
    Upload one or more CSV files. Each must have a column named `url` or `URL`.
    All original columns are preserved in the output + new validation columns added.
    Returns a `job_id` to poll for status and download results.
    """
    files_data = []
    for f in files:
        content = await f.read()
        files_data.append((f.filename, content))

    try:
        original_df = load_urls_from_csvs(files_data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    job_id = str(uuid.uuid4())
    JOBS[job_id] = {
        "job_id":      job_id,
        "status":      "queued",
        "total":       len(original_df),
        "done":        0,
        "files":       [f[0] for f in files_data],
        "created_at":  datetime.utcnow().isoformat(),
        "started_at":  None,
        "finished_at": None,
        "summary":     None,
    }

    background_tasks.add_task(process_job, job_id, files_data, original_df)
    return {"job_id": job_id, "total_urls": len(original_df), "status": "queued"}


@app.get("/status/{job_id}", summary="Check job progress")
def status(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    pct = round((job["done"] / job["total"]) * 100, 1) if job["total"] else 0
    return {**job, "progress_pct": pct}


@app.get("/results/{job_id}", summary="Download result CSV")
def results(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if job["status"] != "done":
        raise HTTPException(status_code=202, detail=f"Job not ready. Status: {job['status']} ({job['done']}/{job['total']})")

    out_path = os.path.join(RESULTS_DIR, f"{job_id}.csv")
    if not os.path.exists(out_path):
        raise HTTPException(status_code=500, detail="Result file missing")

    def iter_file():
        with open(out_path, "rb") as f:
            yield from f

    return StreamingResponse(
        iter_file(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=results_{job_id[:8]}.csv"}
    )


@app.get("/jobs", summary="List all jobs")
def list_jobs():
    return [
        {
            "job_id":      j["job_id"],
            "status":      j["status"],
            "total":       j["total"],
            "done":        j["done"],
            "files":       j["files"],
            "created_at":  j["created_at"],
            "progress_pct": round((j["done"] / j["total"]) * 100, 1) if j["total"] else 0,
        }
        for j in JOBS.values()
    ]


@app.delete("/jobs/{job_id}", summary="Delete a job and its result file")
def delete_job(job_id: str):
    if job_id not in JOBS:
        raise HTTPException(status_code=404, detail="Job not found")
    out_path = os.path.join(RESULTS_DIR, f"{job_id}.csv")
    if os.path.exists(out_path):
        os.remove(out_path)
    del JOBS[job_id]
    return {"deleted": job_id}
