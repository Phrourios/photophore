"""Run the hub on loopback. Port comes from PHOTOPHORE_PORT."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import uvicorn

if __name__ == "__main__":
    uvicorn.run("app.main:app",
                host="127.0.0.1",
                port=int(os.environ.get("PHOTOPHORE_PORT", "8420")),
                proxy_headers=False,
                server_header=False)
