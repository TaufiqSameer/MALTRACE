
from fastapi import FastAPI

app = FastAPI(
    title="MALTRACE",
    description="Static Malware Analysis and Detection Platform",
    version="0.1.0"
)


@app.get("/")
def root():
    return {
        "project": "MALTRACE",
        "status": "running",
        "version": "0.1.0"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }
