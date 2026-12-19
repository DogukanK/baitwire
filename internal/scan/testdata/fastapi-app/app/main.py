from fastapi import FastAPI

from app.api.routes import files, items
from app.core.config import settings

app = FastAPI(title=settings.PROJECT_NAME)
app.include_router(items.router, prefix=settings.API_V1_STR)
app.include_router(files.router, prefix=settings.API_V1_STR)


@app.get("/health")
def health():
    return {"ok": True}
