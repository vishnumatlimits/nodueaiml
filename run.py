"""Development entry point:  python run.py"""
import uvicorn

from app.core.config import get_settings

if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=get_settings().port, reload=True, proxy_headers=True, forwarded_allow_ips="*")
