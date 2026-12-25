"""Vector immune memory: recognises an attack it has already beaten, from any address.

Two levels, on purpose:
  exact    same payload shape  -> trapped at once
  similar  close in vector space -> trapped only if a signature also fired

Similarity alone never blocks anyone: harmless text can sit close to an attack.
The vectors describe the structure of a payload (hashed character n-grams), which
takes well under a millisecond and needs no embedding model.
"""
import logging
import sqlite3
import time
import uuid
import zlib
from functools import partial

import numpy as np
from qdrant_client import QdrantClient, models
from qdrant_client.http.exceptions import ResponseHandlingException

from .detect import fingerprint, normalize, skeleton
from .writer import Writer

log = logging.getLogger("fearless.memory")
COLLECTION, SIZE = "attacks", 512
SIMILAR_AT = 0.72
CORROBORATION = 45  # signature score needed before similarity may act


def embed(value):
    text = f"  {skeleton(value)}  "
    vector = np.zeros(SIZE, dtype=np.float32)
    for length in (2, 3, 4):
        for start in range(len(text) - length + 1):
            digest = zlib.crc32(text[start:start + length].encode())
            vector[digest % SIZE] += 1 if digest & 0x80000000 else -1
    norm = np.linalg.norm(vector)
    return (vector / norm if norm else vector).tolist()


def memorable(value):
    """Refuses shapes so generic that remembering them would trap honest visitors."""
    text = normalize(value)
    return len(skeleton(value)) >= 5 and sum(not char.isalnum() and char != " " for char in text) >= 2


class ImmuneMemory:
    def __init__(self, url="", path=None):
        self.name = "Qdrant server" if url else "Qdrant (embedded)"
        self.resting_until = 0.0
        # Visitors wait for lookups, so those get a second at most, and without a server they never touch the disk.
        self.lookup = QdrantClient(url=url, timeout=1) if url else QdrantClient(":memory:")
        # What is learned is kept by a thread that nobody waits for: see writer.py.
        self.client = QdrantClient(url=url, timeout=30) if url else QdrantClient(path=str(path), force_disable_check_same_thread=True) if path else self.lookup
        self.shared, self.writer = bool(url), Writer((ResponseHandlingException, OSError, sqlite3.OperationalError))
        if not self.client.collection_exists(COLLECTION):
            self._create(self.client)
        if self.lookup is not self.client and not self.shared:
            self._create(self.lookup)
        self.exact = {}
        offset = None
        while True:
            points, offset = self.client.scroll(COLLECTION, limit=256, offset=offset, with_payload=True, with_vectors=True)
            self.exact.update({point.payload["fingerprint"]: point.payload for point in points})
            if points and self.lookup is not self.client and not self.shared:
                self.lookup.upsert(COLLECTION, [models.PointStruct(id=point.id, vector=point.vector, payload=point.payload) for point in points])
            if offset is None:
                break

    @staticmethod
    def _create(client):
        client.create_collection(COLLECTION, vectors_config=models.VectorParams(size=SIZE, distance=models.Distance.COSINE))

    def _both(self, key, name, *args, **options):
        """Changes what is looked up at once, and what is kept soon."""
        if not self.shared:
            getattr(self.lookup, name)(COLLECTION, *args, **options)
        if self.client is not self.lookup:
            self.writer.leave(partial(getattr(self.client, name), COLLECTION, *args, **options), key)

    def __len__(self):
        return len(self.exact)

    def remember(self, attack_type, value, incident_id):
        if not memorable(value):
            return False
        key = fingerprint(attack_type, value)
        if key in self.exact:
            return False
        payload = {"fingerprint": key, "attack_type": attack_type, "shape": skeleton(value)[:300],
                   "incident": incident_id, "learned_at": time.time()}
        self._both(key, "upsert", [models.PointStruct(id=str(uuid.uuid5(uuid.NAMESPACE_OID, key)), vector=embed(value), payload=payload)])
        self.exact[key] = payload
        return True

    def recognise(self, signal):
        """Returns how a suspicious value matches a known attack, or None."""
        known = self.exact.get(fingerprint(signal.attack_type, signal.value))
        if known:
            return {"match": "exact", "similarity": 1.0, **known}
        if not self.exact or signal.score < CORROBORATION or signal.where == "behaviour" or time.monotonic() < self.resting_until:
            return None
        try:
            hits = self.lookup.query_points(
                COLLECTION, query=embed(signal.value), limit=1, score_threshold=SIMILAR_AT,
                query_filter=models.Filter(must=[models.FieldCondition(
                    key="attack_type", match=models.MatchValue(value=signal.attack_type))]),
            ).points
        except Exception as error:  # an outage must not slow the site down: exact matches keep working meanwhile
            log.warning("Similarity search pauses for 30 s: %s", error)
            self.resting_until = time.monotonic() + 30
            return None
        return {"match": "similar", "similarity": round(hits[0].score, 3), **hits[0].payload} if hits else None

    def forget(self, incident_id):
        """Unlearns what came from a false alarm."""
        keys = [key for key, payload in self.exact.items() if payload["incident"] == incident_id]
        if keys:
            self._both(None, "delete", points_selector=[str(uuid.uuid5(uuid.NAMESPACE_OID, key)) for key in keys])
        for key in keys:
            del self.exact[key]

    def forget_all(self):
        self.writer.settle()
        for client in {id(client): client for client in (self.client, *([] if self.shared else [self.lookup]))}.values():
            client.delete_collection(COLLECTION)
            self._create(client)
        self.exact.clear()

    def close(self):
        self.writer.close()
        self.client.close()
        if self.lookup is not self.client:
            self.lookup.close()
