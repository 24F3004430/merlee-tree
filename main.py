import hashlib
import hmac
import os

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

LOGS = {}  # run_id -> list of leaf hashes (raw bytes), kept in memory


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf(data: bytes) -> bytes:
    return sha(b"\x00" + data)


def node(left: bytes, right: bytes) -> bytes:
    return sha(b"\x01" + left + right)


def split(n: int) -> int:
    """Largest power of two that is strictly smaller than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def root(hashes: list) -> bytes:
    if not hashes:
        return sha(b"")
    if len(hashes) == 1:
        return hashes[0]
    k = split(len(hashes))
    return node(root(hashes[:k]), root(hashes[k:]))


def path(index: int, hashes: list) -> list:
    """Sibling hashes from the leaf upwards to the root."""
    if len(hashes) <= 1:
        return []
    k = split(len(hashes))
    if index < k:
        return path(index, hashes[:k]) + [root(hashes[k:])]
    return path(index - k, hashes[k:]) + [root(hashes[:k])]


class Reset(BaseModel):
    run_id: str


class Append(BaseModel):
    run_id: str
    data: str


@app.get("/")
def home():
    return {"ok": True}


@app.post("/reset")
def reset(body: Reset):
    LOGS[body.run_id] = []
    return {"ok": True}


@app.post("/append")
def append(body: Append):
    log = LOGS.setdefault(body.run_id, [])
    h = leaf(body.data.encode("utf-8"))
    log.append(h)
    return {"index": len(log) - 1, "leaf_hash": h.hex(), "root": root(log).hex()}


@app.get("/proof")
def proof(run_id: str, index: int):
    log = LOGS.get(run_id, [])
    if index < 0 or index >= len(log):
        raise HTTPException(status_code=404, detail="index out of range")
    return {
        "leaf_hash": log[index].hex(),
        "root": root(log).hex(),
        "audit_path": [h.hex() for h in path(index, log)],
    }


@app.get("/attest")
def attest(nonce: str):
    key = os.environ["ATTEST_KEY"].strip()
    return {"proof": hmac.new(key.encode(), nonce.encode(), hashlib.sha256).hexdigest()}
