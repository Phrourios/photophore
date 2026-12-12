"""Run the hub on loopback. Port comes from PHOTOPHORE_PORT."""
import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run("app.main:app",
                host="127.0.0.1",
                port=int(os.environ.get("PHOTOPHORE_PORT", "8420")),
                proxy_headers=False,
                server_header=False)
