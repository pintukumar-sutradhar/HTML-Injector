"""
SQLite database — scan persistence, querying, comparison, export, false-positive tracking.
"""
from __future__ import annotations
import json, os, sqlite3
from typing import Dict, List, Optional
from datetime import datetime
from lib.output import Finding

DB_DIR = os.path.join(os.path.expanduser("~"),".html-injector")
DB_PATH = os.path.join(DB_DIR,"scans.db")

class DatabaseManager:
    def __init__(self,path:str=DB_PATH):
        self.path = path
        os.makedirs(os.path.dirname(path),exist_ok=True)
        self._init()

    def _conn(self):
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def _init(self):
        with self._conn() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL, target TEXT NOT NULL, scan_date TEXT NOT NULL,
                    duration REAL, total_requests INTEGER, successful INTEGER,
                    failed INTEGER, endpoints_crawled INTEGER, endpoints_tested INTEGER,
                    findings_count INTEGER, config_json TEXT
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL,
                    payload_id TEXT, payload_name TEXT, payload TEXT, injection_type TEXT,
                    confidence TEXT, impact TEXT, url TEXT, method TEXT, parameter TEXT,
                    evidence TEXT, timestamp REAL, is_false_positive INTEGER DEFAULT 0,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_url ON findings(url);
            """)

    def save_scan(self,cfg,stats,findings):
        with self._conn() as c:
            cur = c.execute("""INSERT INTO scans (name,target,scan_date,duration,
                total_requests,successful,failed,endpoints_crawled,endpoints_tested,
                findings_count,config_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (cfg.db_name or cfg.target,cfg.target,datetime.utcnow().isoformat(),
                 round(stats.elapsed,2),stats.total,stats.ok,stats.fail,
                 stats.crawled,stats.tested,len(findings),
                 json.dumps({"target":cfg.target,"depth":cfg.max_depth,"mode":"full"})))
            sid = cur.lastrowid
            for f in findings:
                c.execute("""INSERT INTO findings (scan_id,payload_id,payload_name,payload,
                    injection_type,confidence,impact,url,method,parameter,evidence,timestamp)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (sid,f.payload_id,f.payload_name,f.payload,f.injection_type,
                     f.confidence,f.impact,f.url,f.method,f.parameter,f.evidence,f.timestamp))
            return sid

    def list_scans(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT id,name,target,scan_date,duration,endpoints_crawled,"
                "endpoints_tested,findings_count,total_requests FROM scans "
                "ORDER BY id DESC LIMIT 100").fetchall()]

    def get_scan(self,sid:int):
        with self._conn() as c:
            r = c.execute("SELECT * FROM scans WHERE id=?",(sid,)).fetchone()
            if not r: return None
            result = dict(r)
            result["findings"] = [dict(f) for f in
                c.execute("SELECT * FROM findings WHERE scan_id=?",(sid,)).fetchall()]
            return result

    def get_scan_by_name(self,name:str):
        with self._conn() as c:
            r = c.execute("SELECT * FROM scans WHERE name=? ORDER BY id DESC LIMIT 1",
                         (name,)).fetchone()
            if not r: return None
            result = dict(r)
            result["findings"] = [dict(f) for f in
                c.execute("SELECT * FROM findings WHERE scan_id=?",(result["id"],)).fetchall()]
            return result

    def get_findings_by_confidence(self,scan_id:int,confidence:str):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM findings WHERE scan_id=? AND confidence=? ORDER BY url",
                (scan_id,confidence)).fetchall()]

    def mark_false_positive(self,finding_id:int):
        with self._conn() as c:
            c.execute("UPDATE findings SET is_false_positive=1 WHERE id=?",(finding_id,))

    def remove_scan(self,sid:int):
        with self._conn() as c:
            c.execute("DELETE FROM findings WHERE scan_id=?",(sid,))
            c.execute("DELETE FROM scans WHERE id=?",(sid,))
            return c.total_changes > 0

    def clear_all(self):
        with self._conn() as c:
            c.execute("DELETE FROM findings"); c.execute("DELETE FROM scans")
            return c.total_changes

    def get_stats(self):
        with self._conn() as c:
            return {
                "total_scans": c.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
                "total_findings": c.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
                "unique_targets": c.execute("SELECT COUNT(DISTINCT target) FROM scans").fetchone()[0],
                "confirmed": c.execute("SELECT COUNT(*) FROM findings WHERE confidence='Confirmed'").fetchone()[0],
                "high": c.execute("SELECT COUNT(*) FROM findings WHERE confidence='High'").fetchone()[0],
                "medium": c.execute("SELECT COUNT(*) FROM findings WHERE confidence='Medium'").fetchone()[0],
                "low": c.execute("SELECT COUNT(*) FROM findings WHERE confidence='Low'").fetchone()[0],
            }

    def compare_scans(self,id1:int,id2:int):
        s1 = self.get_scan(id1); s2 = self.get_scan(id2)
        if not s1 or not s2: return {"error":"Scan not found"}
        f1 = {(f["url"],f["parameter"],f["payload_id"]) for f in s1.get("findings",[])}
        f2 = {(f["url"],f["parameter"],f["payload_id"]) for f in s2.get("findings",[])}
        return {
            "scan1": {"id":id1,"target":s1["target"],"date":s1["scan_date"],"findings":len(s1["findings"])},
            "scan2": {"id":id2,"target":s2["target"],"date":s2["scan_date"],"findings":len(s2["findings"])},
            "new_in_scan2": len(f2-f1), "new_in_scan1": len(f1-f2), "common": len(f1&f2),
        }

    def export_all(self):
        data = {"scans":[]}
        with self._conn() as c:
            for s in c.execute("SELECT * FROM scans").fetchall():
                sd = dict(s)
                sd["findings"] = [dict(f) for f in
                    c.execute("SELECT * FROM findings WHERE scan_id=?",(sd["id"],)).fetchall()]
                data["scans"].append(sd)
        return json.dumps(data,indent=2,default=str)
