"""
database.py — SQLite persistence layer for CVEWatch.
Stores fetched CVEs and tracks last-seen timestamps for deduplication.
"""

import aiosqlite
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "cvewatch.db")


async def init_db():
    """Create tables if they don't exist, enable WAL mode, and create indexes."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("PRAGMA journal_mode=WAL;")
        await db.execute("PRAGMA synchronous=NORMAL;")
        await db.execute("""
            CREATE TABLE IF NOT EXISTS cves (
                cve_id      TEXT PRIMARY KEY,
                published   TEXT,
                modified    TEXT,
                severity    TEXT,
                cvss_score  REAL,
                cvss_vector TEXT,
                description TEXT,
                "references" TEXT,
                remediation TEXT,
                cwe         TEXT,
                vendor      TEXT,
                product     TEXT,
                affected_versions TEXT,
                patch_available INTEGER DEFAULT 0,
                source      TEXT
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS fetch_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                fetched_at  TEXT,
                source      TEXT,
                new_count   INTEGER,
                updated_count INTEGER,
                status      TEXT
            )
        """)
        # Performance indexes for sorting, filtering, and lookups
        await db.execute("CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published DESC);")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(severity);")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_cves_cvss_score ON cves(cvss_score DESC);")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_cves_vendor_product ON cves(vendor, product);")

        # Dynamic migrations: ensure EPSS and exploit tracking columns exist
        async with db.execute("PRAGMA table_info(cves)") as cur:
            cols = [row[1] for row in await cur.fetchall()]
            if "epss_score" not in cols:
                await db.execute("ALTER TABLE cves ADD COLUMN epss_score REAL")
            if "epss_percentile" not in cols:
                await db.execute("ALTER TABLE cves ADD COLUMN epss_percentile REAL")
            if "has_exploit" not in cols:
                await db.execute("ALTER TABLE cves ADD COLUMN has_exploit INTEGER DEFAULT 0")

        await db.execute("CREATE INDEX IF NOT EXISTS idx_cves_epss ON cves(epss_score DESC);")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_cves_exploit ON cves(has_exploit);")
        await db.commit()


async def upsert_cve(db, cve: dict):
    """Insert or update a CVE record. Returns 'new' or 'updated'."""
    async with db.execute("SELECT modified FROM cves WHERE cve_id = ?", (cve["cve_id"],)) as cur:
        row = await cur.fetchone()

    if row is None:
        await db.execute("""
            INSERT INTO cves
                (cve_id, published, modified, severity, cvss_score, cvss_vector,
                 description, "references", remediation, cwe, vendor, product,
                 affected_versions, patch_available, source,
                 epss_score, epss_percentile, has_exploit)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            cve["cve_id"], cve["published"], cve["modified"],
            cve["severity"], cve["cvss_score"], cve["cvss_vector"],
            cve["description"], cve["references"], cve["remediation"],
            cve["cwe"], cve["vendor"], cve["product"],
            cve["affected_versions"], cve["patch_available"], cve["source"],
            cve.get("epss_score"), cve.get("epss_percentile"), cve.get("has_exploit", 0)
        ))
        return "new"
    elif row[0] != cve["modified"]:
        await db.execute("""
            UPDATE cves SET
                modified=?, severity=?, cvss_score=?, cvss_vector=?,
                description=?, "references"=?, remediation=?, cwe=?,
                vendor=?, product=?, affected_versions=?, patch_available=?, source=?,
                epss_score=?, epss_percentile=?, has_exploit=?
            WHERE cve_id=?
        """, (
            cve["modified"], cve["severity"], cve["cvss_score"], cve["cvss_vector"],
            cve["description"], cve["references"], cve["remediation"], cve["cwe"],
            cve["vendor"], cve["product"], cve["affected_versions"],
            cve["patch_available"], cve["source"],
            cve.get("epss_score"), cve.get("epss_percentile"), cve.get("has_exploit", 0),
            cve["cve_id"]
        ))
        return "updated"
    return "unchanged"


async def batch_upsert_cves(db, cve_records: list[dict]) -> tuple[int, int]:
    """
    Efficiently insert or update a batch of CVE records in chunks.
    Returns (new_count, updated_count).
    """
    if not cve_records:
        return 0, 0

    new_count = 0
    updated_count = 0
    chunk_size = 500

    for i in range(0, len(cve_records), chunk_size):
        chunk = cve_records[i:i + chunk_size]
        ids = [c["cve_id"] for c in chunk]
        placeholders = ",".join("?" for _ in ids)

        existing_map = {}
        async with db.execute(f"SELECT cve_id, modified FROM cves WHERE cve_id IN ({placeholders})", ids) as cur:
            for row in await cur.fetchall():
                existing_map[row[0]] = row[1]

        to_insert = []
        to_update = []

        for c in chunk:
            c_id = c["cve_id"]
            if c_id not in existing_map:
                to_insert.append((
                    c["cve_id"], c["published"], c["modified"],
                    c["severity"], c["cvss_score"], c["cvss_vector"],
                    c["description"], c["references"], c["remediation"],
                    c["cwe"], c["vendor"], c["product"],
                    c["affected_versions"], c["patch_available"], c["source"],
                    c.get("epss_score"), c.get("epss_percentile"), c.get("has_exploit", 0)
                ))
            elif existing_map[c_id] != c["modified"]:
                to_update.append((
                    c["modified"], c["severity"], c["cvss_score"], c["cvss_vector"],
                    c["description"], c["references"], c["remediation"], c["cwe"],
                    c["vendor"], c["product"], c["affected_versions"],
                    c["patch_available"], c["source"],
                    c.get("epss_score"), c.get("epss_percentile"), c.get("has_exploit", 0),
                    c["cve_id"]
                ))

        if to_insert:
            await db.executemany("""
                INSERT INTO cves
                    (cve_id, published, modified, severity, cvss_score, cvss_vector,
                     description, "references", remediation, cwe, vendor, product,
                     affected_versions, patch_available, source,
                     epss_score, epss_percentile, has_exploit)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, to_insert)
            new_count += len(to_insert)

        if to_update:
            await db.executemany("""
                UPDATE cves SET
                    modified=?, severity=?, cvss_score=?, cvss_vector=?,
                    description=?, "references"=?, remediation=?, cwe=?,
                    vendor=?, product=?, affected_versions=?, patch_available=?, source=?,
                    epss_score=?, epss_percentile=?, has_exploit=?
                WHERE cve_id=?
            """, to_update)
            updated_count += len(to_update)

    return new_count, updated_count


async def get_cves(
    db,
    severity: str = None,
    search: str = None,
    exploit_only: bool = False,
    limit: int = 50,
    offset: int = 0,
    sort_by: str = "published",
    sort_order: str = "desc"
) -> tuple[list[dict], int]:
    """Query CVEs with optional filters. Returns (rows, total_count)."""
    allowed_sort = {"published", "modified", "cvss_score", "severity", "epss_score"}
    if sort_by not in allowed_sort:
        sort_by = "published"
    sort_order = "DESC" if sort_order.lower() == "desc" else "ASC"

    conditions = []
    params = []

    if severity and severity.upper() != "ALL":
        conditions.append("severity = ?")
        params.append(severity.upper())

    if exploit_only:
        conditions.append("has_exploit = 1")

    if search:
        conditions.append("(cve_id LIKE ? OR description LIKE ? OR product LIKE ? OR vendor LIKE ?)")
        like = f"%{search}%"
        params.extend([like, like, like, like])

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    # 1. Total matching count for pagination
    count_query = f"SELECT COUNT(*) FROM cves {where}"
    async with db.execute(count_query, params) as cur:
        total_count = (await cur.fetchone())[0]

    # 2. Paginated rows
    query = f"""
        SELECT cve_id, published, modified, severity, cvss_score,
               description, remediation, cwe, vendor, product,
               affected_versions, patch_available, source,
               epss_score, epss_percentile, has_exploit
        FROM cves
        {where}
        ORDER BY {sort_by} {sort_order}
        LIMIT ? OFFSET ?
    """
    page_params = list(params) + [limit, offset]

    async with db.execute(query, page_params) as cur:
        rows = await cur.fetchall()
        columns = [d[0] for d in cur.description]
        return [dict(zip(columns, row)) for row in rows], total_count


async def get_cve_detail(db, cve_id: str):
    """Get full detail for a single CVE."""
    async with db.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)) as cur:
        row = await cur.fetchone()
        if row:
            columns = [d[0] for d in cur.description]
            return dict(zip(columns, row))
        return None


async def get_stats(db):
    """Return aggregate stats for the dashboard header."""
    stats = {}
    async with db.execute("SELECT COUNT(*) FROM cves") as cur:
        stats["total"] = (await cur.fetchone())[0]
    async with db.execute("SELECT COUNT(*) FROM cves WHERE severity='CRITICAL'") as cur:
        stats["critical"] = (await cur.fetchone())[0]
    async with db.execute("SELECT COUNT(*) FROM cves WHERE severity='HIGH'") as cur:
        stats["high"] = (await cur.fetchone())[0]
    async with db.execute("SELECT COUNT(*) FROM cves WHERE severity='MEDIUM'") as cur:
        stats["medium"] = (await cur.fetchone())[0]
    async with db.execute("SELECT COUNT(*) FROM cves WHERE severity='LOW'") as cur:
        stats["low"] = (await cur.fetchone())[0]
    async with db.execute("SELECT COUNT(*) FROM cves WHERE patch_available=1") as cur:
        stats["patched"] = (await cur.fetchone())[0]
    async with db.execute("SELECT COUNT(*) FROM cves WHERE has_exploit=1") as cur:
        stats["exploited"] = (await cur.fetchone())[0]
    async with db.execute(
        "SELECT fetched_at, new_count, updated_count, status FROM fetch_log ORDER BY id DESC LIMIT 1"
    ) as cur:
        row = await cur.fetchone()
        if row:
            stats["last_fetch"] = {"at": row[0], "new": row[1], "updated": row[2], "status": row[3]}
        else:
            stats["last_fetch"] = None
    return stats
