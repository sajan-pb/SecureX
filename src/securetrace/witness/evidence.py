"""Fetch checkpoint-bound evidence with retries and strict response validation.

Transport/errors/malformed envelopes mean unavailable evidence. Valid envelopes
with absent sequences or invalid entry evidence are classified by the caller.
No unavailable response is automatically promoted to suppression.
"""

import time

import httpx

from securetrace.crypto import unb64


class EvidenceUnavailable(Exception):
    def __init__(self, path, parameters, attempts):
        super().__init__("Evidence unavailable after configured retries")
        self.details = {"path": path, "parameters": parameters, "attempts": attempts,
                        "attempt_count": len(attempts)}


class EvidenceClient:
    def __init__(self, client, retry_count, retry_delay_s, sleep=time.sleep):
        self.client, self.retry_count, self.retry_delay_s, self.sleep = client, retry_count, retry_delay_s, sleep

    def _get(self, path, parameters, validate):
        attempts = []
        for number in range(self.retry_count + 1):
            try:
                response = self.client.get(path, params=parameters)
                response.raise_for_status()
                data = response.json()
                validate(data)
                return data
            except (httpx.HTTPError, ValueError, TypeError, KeyError) as exc:
                attempts.append({"attempt": number + 1, "error_type": type(exc).__name__, "error": str(exc)[:500]})
                if number < self.retry_count:
                    self.sleep(self.retry_delay_s)
        raise EvidenceUnavailable(path, parameters, attempts)

    def lookup(self, source, sequence, size):
        def validate(data):
            if (not isinstance(data, dict) or set(data) != {"size", "source_id", "event_seq", "found", "index"}
                    or type(data["size"]) is not int or data["size"] != size
                    or data["source_id"] != source or type(data["event_seq"]) is not int
                    or data["event_seq"] != sequence or type(data["found"]) is not bool):
                raise ValueError("Malformed checkpoint-bound lookup")
            if data["found"]:
                if type(data["index"]) is not int or not 0 <= data["index"] < size:
                    raise ValueError("Lookup index outside checkpoint")
            elif data["index"] is not None:
                raise ValueError("Absent lookup must have a null index")
        return self._get("/lookup", {"src": source, "seq": sequence, "size": size}, validate)

    def inclusion(self, index, size):
        def validate(data):
            if (not isinstance(data, dict) or set(data) != {"size", "index", "event_bytes", "leaf_hash", "path"}
                    or type(data["size"]) is not int or data["size"] != size
                    or type(data["index"]) is not int or data["index"] != index
                    or not isinstance(data["path"], list) or len(data["path"]) > 64):
                raise ValueError("Malformed checkpoint-bound inclusion response")
            unb64(data["event_bytes"])
            if len(unb64(data["leaf_hash"])) != 32 or any(len(unb64(node)) != 32 for node in data["path"]):
                raise ValueError("Malformed proof digest")
        return self._get("/proof/inclusion", {"index": index, "size": size}, validate)
