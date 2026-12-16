from fastapi import FastAPI

app = FastAPI(title="Fixture Orders API", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/v1/orders")
def list_orders() -> dict[str, list[dict[str, str]]]:
    return {"items": []}
