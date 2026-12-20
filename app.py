"""DarkWatch Lite: discover every linked site (with the chain that led to it) and flag suspicious pages."""
import asyncio, csv, hashlib, io, ipaddress, os, re, socket
from collections import Counter, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urljoin, urldefrag, urlparse

import httpx
from bs4 import BeautifulSoup
from fastapi import BackgroundTasks, FastAPI, Form, HTTPException, Request
from fastapi.responses import StreamingResponse
from fastapi.templating import Jinja2Templates
from sqlmodel import Field, Session, SQLModel, col, create_engine, func, select

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///darkwatch.db")
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
now = lambda: datetime.now(timezone.utc)

# ------------------------------------------------------------------ models
class Job(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    seed_url: str
    use_tor: bool = True
    max_pages: int = 0       # total page limit, 0 = until stopped
    per_site: int = 10       # pages per site, 0 = no limit
    max_depth: int = 0       # link depth, 0 = no limit
    delay: float = 2.0
    status: str = "queued"   # queued | running | stopping | stopped | done | failed
    error: str = ""
    pages: int = 0
    sites: int = 0
    flags: int = 0
    created: datetime = Field(default_factory=now)


class Site(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    job_id: int = Field(foreign_key="job.id", index=True)
    host: str
    url: str
    title: str = ""
    parent: str = ""         # host of the site that linked here (builds the chain)
    hops: int = 0            # steps from the seed
    status: str = "discovered"  # discovered | online | unreachable
    pages: int = 0
    flags: int = 0


class Flag(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    job_id: int = Field(foreign_key="job.id", index=True)
    host: str
    url: str
    category: str
    terms: str
    snippet: str
    sha: str                 # hash of page text (evidence fingerprint); full text is never stored
    review: str = "pending"  # pending | confirmed | dismissed
    note: str = ""
    created: datetime = Field(default_factory=now)


# ------------------------------------------------------------------ flag rules (edit to tune)
COMMERCE = ["buy", "for sale", "price", "order", "shipping", "ships worldwide", "escrow", "vendor",
            "bitcoin", "btc", "monero", "xmr", "add to cart", "wholesale"]
CATEGORIES = {
    "drugs": ["cocaine", "heroin", "fentanyl", "mdma", "methamphetamine", "lsd", "ketamine", "oxycodone"],
    "stolen_data": ["fullz", "cvv", "carding", "stolen cards", "bank logs", "credential dump", "database leak", "paypal accounts"],
    "fake_documents": ["fake passport", "fake id", "counterfeit", "forged documents", "fake driver license"],
    "weapons": ["firearm", "pistol", "rifle", "ammunition", "glock", "silencer"],
    "hacking_services": ["ransomware", "ddos for hire", "botnet", "exploit kit", "hire a hacker", "malware", "account takeover"],
}
rx = lambda ws: [(w, re.compile(r"\b" + re.escape(w) + r"\b", re.I)) for w in ws]
_COM, _CATS = rx(COMMERCE), {c: rx(w) for c, w in CATEGORIES.items()}


def flag_text(text):
    """A category needs >= 2 of its terms AND a commerce word, which filters news and research pages."""
    if not any(r.search(text) for _, r in _COM):
        return []
    out = []
    for cat, rules in _CATS.items():
        hits = [(w, m) for w, r in rules if (m := r.search(text))]
        if len(hits) >= 2:
            p = hits[0][1].start()
            out.append((cat, ", ".join(w for w, _ in hits), text[max(0, p - 100): p + 160]))
    return out


# ------------------------------------------------------------------ crawler
TOR = "socks5h://127.0.0.1:9050"
SKIP = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".mp4", ".webm", ".mp3", ".zip", ".rar",
        ".7z", ".exe", ".apk", ".iso", ".pdf", ".torrent", ".css", ".js", ".ico")
host_of = lambda u: urlparse(u).netloc


def validate_public_url(url, allow_tor=False):
    """Reject malformed and non-public destinations before any network request."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(400, "Invalid URL.") from exc

    if parsed.scheme not in ("http", "https"):
        raise HTTPException(400, "Only HTTP and HTTPS URLs are allowed.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise HTTPException(400, "Invalid URL.")
    if port is not None and not 1 <= port <= 65535:
        raise HTTPException(400, "Invalid URL port.")

    host = parsed.hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        raise HTTPException(400, "Local and private network destinations are not allowed.")
    if host.endswith(".onion"):
        if allow_tor:
            return url
        raise HTTPException(400, "Tor is required for .onion destinations.")

    try:
        addresses = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80),
                                       type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise HTTPException(400, "The destination host could not be resolved.") from exc

    for family, _, _, _, sockaddr in addresses:
        address = sockaddr[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            raise HTTPException(400, "Local and private network destinations are not allowed.")
    return url


def parse(html, base):
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    links = []
    for a in soup.find_all("a", href=True):
        u = urlparse(urldefrag(urljoin(base, a["href"]))[0])._replace(query="")
        if u.scheme in ("http", "https") and u.netloc and not u.path.lower().endswith(SKIP):
            links.append(u.geturl())
    for t in soup(["script", "style", "noscript"]):
        t.decompose()
    return title, " ".join(soup.get_text(" ").split())[:200_000], links


async def fetch(c, url, allow_tor=False):
    """Text only: body is read only for text/html and capped at 1 MB. Media is never downloaded."""
    for _ in range(6):
        url = validate_public_url(url, allow_tor=allow_tor)
        async with c.stream("GET", url, follow_redirects=False) as r:
            if r.status_code in (301, 302, 303, 307, 308):
                location = r.headers.get("location")
                if location:
                    url = urljoin(str(r.url), location)
                    continue

            html = ""
            content_type = r.headers.get("content-type", "").lower()
            if "text/html" in content_type:
                body = b""
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > 1_000_000:
                        break
                html = body.decode(r.encoding or "utf-8", errors="ignore")
            return r.status_code, str(r.url), html
    raise HTTPException(400, "Too many redirects.")


def set_job(job_id, **kw):
    with Session(engine) as s:
        j = s.get(Job, job_id)
        for k, v in kw.items():
            setattr(j, k, v)
        s.add(j)
        s.commit()


async def crawl(job_id):
    with Session(engine) as s:
        j = s.get(Job, job_id)
        seed = urlparse(urldefrag(j.seed_url)[0])._replace(query="").geturl()
        tor, limit, per_site, depth_lim, delay = j.use_tor, j.max_pages, j.per_site, j.max_depth, j.delay
        s.add(Site(job_id=job_id, host=host_of(seed), url=seed))
        j.status, j.sites = "running", 1
        s.add(j)
        s.commit()

    h0 = host_of(seed)
    hops, queued, seen, q = {h0: 0}, Counter({h0: 1}), {seed}, deque([(seed, 0)])
    n = nflags = 0
    status, err = "done", ""
    try:
        async with httpx.AsyncClient(headers={"User-Agent": "Mozilla/5.0 (DarkWatch research crawler)"},
                                     timeout=30 if tor else 10, follow_redirects=True,
                                     proxy=TOR if tor else None) as c:
            if tor:  # safety: refuse to run unless traffic really goes through Tor
                try:
                    ok = (await c.get("https://check.torproject.org/api/ip")).json().get("IsTor") is True
                except Exception:
                    ok = False
                if not ok:
                    return set_job(job_id, status="failed", error="Tor is not reachable on 127.0.0.1:9050. Start Tor and retry.")

            while q and (not limit or n < limit):
                with Session(engine) as s:
                    if s.get(Job, job_id).status == "stopping":
                        status = "stopped"
                        break
                url, depth = q.popleft()
                h = host_of(url)
                title, code, flags, new_sites = "", None, [], []
                try:
                    code, final, html = await fetch(c, url, allow_tor=tor)
                    if html:
                        title, text, links = parse(html, final)
                        sha = hashlib.sha256(text.encode()).hexdigest()
                        flags = [Flag(job_id=job_id, host=h, url=url, category=cat, terms=t, snippet=sn, sha=sha)
                                 for cat, t, sn in flag_text(text)]
                        for link in links:
                            if link in seen:
                                continue
                            try:
                                validate_public_url(link, allow_tor=tor)
                            except HTTPException:
                                continue
                            seen.add(link)
                            lh = host_of(link)
                            if lh not in hops:  # brand-new site: record it, with who linked to it
                                hops[lh] = hops[h] + 1
                                new_sites.append(Site(job_id=job_id, host=lh, url=link, parent=h, hops=hops[lh]))
                            if (not depth_lim or depth < depth_lim) and (not per_site or queued[lh] < per_site):
                                queued[lh] += 1
                                q.append((link, depth + 1))
                except (httpx.HTTPError, HTTPException):
                    pass

                n += 1
                nflags += len(flags)
                with Session(engine) as s:
                    s.add_all(flags + new_sites)
                    site = s.exec(select(Site).where(Site.job_id == job_id, Site.host == h)).first()
                    if site:
                        site.pages += 1
                        site.flags += len(flags)
                        site.title = site.title or title
                        if code and code < 500:
                            site.status = "online"
                        elif site.status == "discovered":
                            site.status = "unreachable"
                        s.add(site)
                    j = s.get(Job, job_id)
                    j.pages, j.flags, j.sites = n, nflags, len(hops)
                    s.add(j)
                    s.commit()
                await asyncio.sleep(delay)
    except Exception as e:
        status, err = "failed", str(e)[:200]
    set_job(job_id, status=status, error=err)


# ------------------------------------------------------------------ web app
@asynccontextmanager
async def lifespan(app):
    SQLModel.metadata.create_all(engine)
    with Session(engine) as s:  # crawls cannot survive a restart, so don't leave them "running"
        for j in s.exec(select(Job).where(col(Job.status).in_(["queued", "running", "stopping"]))):
            j.status = "stopped"
            s.add(j)
        s.commit()
    yield


app = FastAPI(title="DarkWatch Lite", lifespan=lifespan)
tpl = Jinja2Templates(directory="templates")


def jobs_ctx(s):
    return {"jobs": s.exec(select(Job).order_by(col(Job.id).desc()).limit(30)).all()}


def chain(site, by_host):
    path, cur = [site.host], site
    while cur.parent in by_host and len(path) < 20:
        cur = by_host[cur.parent]
        path.append(cur.host)
    return " → ".join(reversed(path))


def live_ctx(s, job_id):
    job = s.get(Job, job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    allsites = s.exec(select(Site).where(Site.job_id == job_id).order_by(col(Site.id))).all()
    by = {x.host: x for x in allsites}
    return {"job": job, "total": len(allsites), "rows": [(x, chain(x, by)) for x in reversed(allsites[-300:])]}


def csv_resp(name, head, rows):
    def safe(value):
        text = "" if value is None else str(value)
        return "'" + text if text.startswith(("=", "+", "-", "@")) else text

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([safe(value) for value in head])
    w.writerows([[safe(value) for value in row] for row in rows])
    buf.seek(0)
    return StreamingResponse(buf, media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={name}"})


@app.get("/")
def index(request: Request):
    with Session(engine) as s:
        return tpl.TemplateResponse(request, "index.html", jobs_ctx(s))


@app.get("/jobs/table")
def jobs_table(request: Request):
    with Session(engine) as s:
        return tpl.TemplateResponse(request, "_jobs.html", jobs_ctx(s))


@app.post("/jobs")
def create_job(request: Request, bg: BackgroundTasks, seed_url: str = Form(...), authorized: str = Form(""),
               use_tor: str = Form(""), max_pages: int = Form(0), per_site: int = Form(10),
               max_depth: int = Form(0), delay: float = Form(2.0)):
    if not authorized:
        raise HTTPException(400, "Confirm you are authorized to run this crawl.")
    url = seed_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    url = urldefrag(url)[0]
    tor_enabled = bool(use_tor) or ".onion" in url
    validate_public_url(url, allow_tor=tor_enabled)
    with Session(engine) as s:
        job = Job(seed_url=url, use_tor=tor_enabled, max_pages=max(0, max_pages),
                  per_site=max(0, per_site), max_depth=max(0, max_depth), delay=max(1.0, delay))
        s.add(job)
        s.commit()
        s.refresh(job)
        bg.add_task(crawl, job.id)
        return tpl.TemplateResponse(request, "_jobs.html", jobs_ctx(s))


@app.post("/jobs/{job_id}/stop")
def stop(request: Request, job_id: int):
    with Session(engine) as s:
        j = s.get(Job, job_id)
        if j and j.status in ("queued", "running"):
            j.status = "stopping"
            s.add(j)
            s.commit()
        return tpl.TemplateResponse(request, "_jobs.html", jobs_ctx(s))


@app.get("/jobs/{job_id}")
def job_page(request: Request, job_id: int, tab: str = "sites", st: str = "pending"):
    with Session(engine) as s:
        ctx = {**live_ctx(s, job_id), "tab": tab, "st": st}
        if tab == "flags":
            ctx["flag_rows"] = s.exec(select(Flag).where(Flag.job_id == job_id, Flag.review == st)
                                      .order_by(col(Flag.id).desc()).limit(100)).all()
            ctx["counts"] = dict(s.exec(select(Flag.review, func.count()).where(Flag.job_id == job_id)
                                        .group_by(Flag.review)).all())
        return tpl.TemplateResponse(request, "job.html", ctx)


@app.get("/jobs/{job_id}/live")
def live(request: Request, job_id: int):
    with Session(engine) as s:
        return tpl.TemplateResponse(request, "_live.html", live_ctx(s, job_id))


@app.post("/flags/{flag_id}/review")
def review(request: Request, flag_id: int, status: str = Form(...), note: str = Form("")):
    if status not in ("confirmed", "dismissed"):
        raise HTTPException(400)
    with Session(engine) as s:
        f = s.get(Flag, flag_id)
        if not f:
            raise HTTPException(404)
        f.review, f.note = status, note.strip()[:500]
        s.add(f)
        s.commit()
        s.refresh(f)
        return tpl.TemplateResponse(request, "_flag.html", {"f": f})


@app.get("/jobs/{job_id}/sites.csv")
def sites_csv(job_id: int):
    with Session(engine) as s:
        sites = s.exec(select(Site).where(Site.job_id == job_id).order_by(col(Site.id))).all()
        by = {x.host: x for x in sites}
        rows = [[x.host, x.url, x.title, x.hops, chain(x, by), x.status, x.pages, x.flags] for x in sites]
    return csv_resp(f"job_{job_id}_sites.csv", ["host", "url", "title", "hops", "chain", "status", "pages", "flags"], rows)


@app.get("/report.csv")
def report(job_id: Optional[int] = None):
    """Confirmed flags only, for reporting to the relevant authority."""
    with Session(engine) as s:
        q = select(Flag).where(Flag.review == "confirmed")
        if job_id:
            q = q.where(Flag.job_id == job_id)
        rows = [[f.url, f.host, f.category, f.terms, f.created.isoformat(), f.sha, f.note] for f in s.exec(q)]
    return csv_resp("darkwatch_report.csv", ["url", "site", "category", "matched_terms", "first_seen_utc", "content_sha256", "reviewer_note"], rows)
