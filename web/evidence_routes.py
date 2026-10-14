from fastapi import APIRouter
import sqlite3, os, json, uuid
from datetime import datetime

router = APIRouter()

@router.get("/list")
async def get_evidence_list(limit: int = 10):
    try:
        conn = sqlite3.connect('/opt/nanobot/data/compliance.db')
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM evidence_packs ORDER BY id DESC LIMIT ?", (limit,))
        packs = [dict(row) for row in cur.fetchall()]
        
        # Calcoliamo il totale reale
        cur.execute("SELECT COUNT(*) FROM evidence_packs")
        total = cur.fetchone()[0]
        
        conn.close()
        
        # Restituiamo la struttura ESATTA che il JS si aspetta
        return {
            "success": True,
            "total": total,
            "packs": packs
        }
    except Exception as e:
        return {"success": False, "message": str(e), "packs": []}

@router.post("/collect")
async def collect_evidence(period_hours: int = 720):
    try:
        conn = sqlite3.connect('/opt/nanobot/data/compliance.db')
        cur = conn.cursor()
        
        pack_id = str(uuid.uuid4())[:8]
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S") # Formato compatibile con created_at
        path = f"/opt/nanobot/data/evidence_pack_{pack_id}.json"
        
        cur.execute("""INSERT INTO evidence_packs (pack_id, period_hours, status, file_path, timestamp) 
                       VALUES (?, ?, ?, ?, ?)""",
                    (pack_id, period_hours, 'completed', path, ts))
        
        os.makedirs("/opt/nanobot/data", exist_ok=True)
        with open(path, 'w') as f:
            json.dump({"pack_id": pack_id, "status": "collected", "time": ts}, f)
            
        conn.commit()
        conn.close()
        return {"success": True, "pack_id": pack_id}
    except Exception as e:
        return {"success": False, "error": str(e)}

@router.delete("/{pack_id}")
async def delete_evidence(pack_id: str):
    try:
        conn = sqlite3.connect('/opt/nanobot/data/compliance.db')
        cur = conn.cursor()
        cur.execute("DELETE FROM evidence_packs WHERE pack_id = ?", (pack_id,))
        conn.commit()
        conn.close()
        return {"success": True}
    except Exception as e:
        return {"success": False, "error": str(e)}
