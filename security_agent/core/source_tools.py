"""Bounded read-only access to a frozen source view, independent of the SDK."""
import json
from security_agent.core.storage import digest, now

BUDGET_WARN_RATIO = 0.75
_WARN_RESERVE = 240


def numbered(source, start=1):
    return "\n".join(f"{i}: {line}" for i, line in enumerate(source.splitlines(), start))


def encoded_size(value):
    return len(json.dumps(value, ensure_ascii=False).encode())


class SourceAccess:
    def __init__(self, sources, target, max_calls, max_bytes, journal, *, scope=None):
        self.sources = sources
        self.target = target
        self.scope = scope
        self.max_calls, self.max_bytes = max_calls, max_bytes
        self.calls = 0
        self.bytes = len(scoped_source(sources[target], scope)[0].encode())
        self.exhausted = self.bytes > max_bytes
        self.journal = journal
        self._seen_reads = set()

    def remaining(self):
        return {
            "tool_calls": max(0, self.max_calls - self.calls),
            "source_bytes": max(0, self.max_bytes - self.bytes),
        }

    def _budget_fields(self, upcoming=0):
        used = self.bytes + upcoming
        fields = {"remaining_budget": {
            "tool_calls": max(0, self.max_calls - self.calls),
            "source_bytes": max(0, self.max_bytes - used),
        }}
        if self.max_bytes and used / self.max_bytes >= BUDGET_WARN_RATIO:
            fields["budget_warning"] = (
                f"Context budget is {used / self.max_bytes:.0%} used; narrow later reads."
            )
        return fields

    def _fit(self, response, limit):
        """Return a bounded view that fits `limit` bytes, or None if even a marker cannot."""
        if encoded_size(response) <= limit:
            return response
        truncated = dict(response)
        truncated["truncated"] = True
        truncated["instruction"] = (
            "This result was truncated to the remaining context budget. "
            "Request a smaller line range, lower limit, or more specific query."
        )
        if isinstance(truncated.get("source"), str):
            fitted = self._fit_source(truncated, limit)
            if fitted is not None:
                return fitted
        for key in ("hits", "facts"):
            if isinstance(truncated.get(key), list):
                fitted = self._fit_list(truncated, key, limit)
                if fitted is not None:
                    return fitted
        marker = {
            "truncated": True,
            "continuation": truncated.get("continuation") or {
                "hint": "repeat the call with a narrower range or limit"
            },
            "instruction": truncated["instruction"],
        }
        if "file" in response:
            marker["file"] = response["file"]
        if "id" in response:
            marker["id"] = response["id"]
        if encoded_size(marker) <= limit:
            return marker
        return None

    def _fit_source(self, response, limit):
        lines = response["source"].splitlines()
        start = response.get("start", 1)
        original_end = response.get("end", start + max(len(lines) - 1, 0))
        best = None
        lo, hi = 1, len(lines)
        while lo <= hi:
            mid = (lo + hi) // 2
            end = start + mid - 1
            candidate = {
                **response,
                "source": "\n".join(lines[:mid]),
                "end": end,
                "truncated": True,
                "continuation": {"file": response.get("file"), "start": end + 1, "end": original_end},
            }
            if encoded_size(candidate) <= limit:
                best = candidate
                lo = mid + 1
            else:
                hi = mid - 1
        return best

    def _fit_list(self, response, key, limit):
        items = response[key]
        best = None
        lo, hi = 0, len(items)
        while lo <= hi:
            mid = (lo + hi) // 2
            candidate = {
                **response,
                key: items[:mid],
                "truncated": True,
                "continuation": {"offset": mid, "remaining": len(items) - mid, "field": key},
            }
            if key == "hits":
                candidate["returned"] = mid
            if encoded_size(candidate) <= limit:
                best = candidate
                lo = mid + 1
            else:
                hi = mid - 1
        return best

    def _record(self, name, request, response):
        self.calls += 1
        if self.calls > self.max_calls:
            self.exhausted = True
            response = {"error": "tool call budget exhausted"}
        else:
            remaining = self.max_bytes - self.bytes
            # Keep room for remaining-budget metadata, and a warning once usage is near the cap.
            reserve = _WARN_RESERVE if self.bytes / self.max_bytes >= 0.70 else 120
            limit = remaining - reserve if remaining > reserve else remaining
            fitted = self._fit(response, max(limit, 0))
            if fitted is None:
                fitted = self._fit(response, remaining)
            if fitted is None:
                self.exhausted = True
                response = {"error": "source response byte budget exhausted",
                            "remaining_budget": self.remaining()}
            else:
                response = fitted
                extra = self._budget_fields(encoded_size(response))
                annotated = {**response, **extra}
                if encoded_size(annotated) <= remaining:
                    response = annotated
                elif extra.get("budget_warning"):
                    warned = {**response, "budget_warning": extra["budget_warning"]}
                    if encoded_size(warned) <= remaining:
                        response = warned
                size = encoded_size(response)
                if self.bytes + size > self.max_bytes:
                    self.exhausted = True
                    response = {"error": "source response byte budget exhausted",
                                "remaining_budget": self.remaining()}
                else:
                    self.bytes += size
        with self.journal.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"tool": name, "request": request, "response": response,
                                     "timestamp": now(), "calls": self.calls,
                                     "response_bytes_used": self.bytes}, ensure_ascii=True) + "\n")
            handle.flush()
        return response

    def read(self, file, start=1, end=None):
        if file not in self.sources:
            response = {"error": "file is not in the frozen C/C++ source view"}
        elif file == self.target and self.scope is None and start == 1 and end is None:
            response = {"file": file, "already_provided": True,
                        "instruction": "The complete numbered target is in target_source; use it directly."}
        else:
            source = self.sources[file]
            lines = source.splitlines()
            stop = len(lines) if end is None else end
            if type(start) is not int or type(stop) is not int or not 1 <= start <= stop <= len(lines):
                response = {"error": "invalid inclusive line range"}
            else:
                key = (file, start, stop)
                if key in self._seen_reads:
                    response = {"file": file, "start": start, "end": stop, "already_provided": True,
                                "sha256": digest(source.encode()), "total_lines": len(lines),
                                "instruction": "This range was already returned in this session; reuse that content."}
                else:
                    self._seen_reads.add(key)
                    response = {"file": file, "source": numbered("\n".join(lines[start-1:stop]), start),
                                "sha256": digest(source.encode()), "start": start, "end": stop,
                                "total_lines": len(lines)}
        return self._record("read_source", {"file": file, "start": start, "end": end}, response)

    def search(self, text):
        if not isinstance(text, str) or not text or len(text) > 200:
            return self._record("search_source", {"text": text}, {"error": "use a literal of 1..200 characters"})
        hits, count = [], 0
        for file, source in self.sources.items():
            for number, line in enumerate(source.splitlines(), 1):
                if text in line:
                    count += 1
                    if len(hits) < 100:
                        hits.append({"file": file, "line": number, "text": line})
        return self._record("search_source", {"text": text},
                            {"hits": hits, "total_matches": count, "truncated": count > len(hits)})


def scoped_source(source, scope=None):
    if not scope:
        return source, 1
    return '\n'.join(source.splitlines()[scope['start']-1:scope['end']]), scope['start']
