from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from routers.analyze import router

app = FastAPI(title="Threat Intelligence Analyzer", version="1.0.0")

app.include_router(router)

# Serve frontend — must be last so API routes take priority
app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")
