# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""NERVE-PS disk store-and-forward spool (sensor phase 2).

When the collector is unreachable, the continuous pipeline persists telemetry to a
**crash-safe, bounded, FIFO disk spool** instead of dropping it in memory, then replays it
in order once the collector recovers. This is what lets a sensor ride out an OT-DMZ uplink
outage without data loss.

Design for production, not a prototype:

* **Durable.** Lines are appended to a segment file and ``fsync``-ed, so a power loss keeps
  what was acknowledged to disk. Segments are plain newline-delimited UTF-8 — inspectable,
  recoverable by hand if ever needed.
* **Survives restart.** The spool is just files in a directory; a fresh `DiskSpool` on the
  same directory picks up every pending segment and replays it. No in-memory state is load-bearing.
* **Bounded disk.** A hard byte cap; when exceeded the *oldest* sealed segment is deleted
  (counted as ``dropped_lines``) so the sensor never fills its disk. Loss is visible, never silent.
* **Ordered.** Segments replay oldest-first (monotonic names); within a segment, line order
  is preserved. The in-flight segment is sealed before a replay so only complete segments ship.
* **All-or-nothing per segment.** A segment is deleted only after the sink accepts it whole;
  on failure it stays on disk and is retried next cycle.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

_PREFIX = "spool-"
_EXT = ".ndjson"


class DiskSpool:
    def __init__(self, directory: str, *, max_bytes: int = 512 * 1024 * 1024,
                 segment_bytes: int = 4 * 1024 * 1024):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.max_bytes = int(max_bytes)
        self.segment_bytes = int(segment_bytes)
        self._seq = 0
        self._cur: Path | None = None
        self._cur_bytes = 0
        self.dropped_lines = 0
        self.replayed_lines = 0

    # ---- segment bookkeeping ----
    def segments(self) -> list:
        """Sealed + current spool segments, oldest first (lexical == chronological)."""
        return sorted(p for p in self.dir.glob(f"{_PREFIX}*{_EXT}") if p.is_file())

    def pending_bytes(self) -> int:
        return sum(p.stat().st_size for p in self.segments())

    def pending_lines(self) -> int:
        n = 0
        for p in self.segments():
            with p.open("rb") as fh:
                n += sum(1 for _ in fh)
        return n

    def _new_segment(self) -> Path:
        # monotonic, collision-free name: time in ns + process seq
        self._seq += 1
        name = f"{_PREFIX}{time.time_ns():019d}-{os.getpid()}-{self._seq:06d}{_EXT}"
        return self.dir / name

    def _seal(self) -> None:
        self._cur = None
        self._cur_bytes = 0

    # ---- write path ----
    def append(self, lines: list) -> int:
        """Durably append telemetry lines. Returns lines written (0 if nothing)."""
        if not lines:
            return 0
        data = ("\n".join(lines) + "\n").encode("utf-8")
        if self._cur is None or self._cur_bytes + len(data) > self.segment_bytes:
            self._seal()
            self._cur = self._new_segment()
            self._cur_bytes = 0
        with self._cur.open("ab") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())          # survive power loss
        self._cur_bytes += len(data)
        self._enforce_cap()
        return len(lines)

    def _enforce_cap(self) -> None:
        segs = self.segments()
        total = sum(p.stat().st_size for p in segs)
        # drop oldest sealed segments until under cap (never drop the in-flight one)
        for p in segs:
            if total <= self.max_bytes:
                break
            if self._cur is not None and p == self._cur:
                continue
            try:
                with p.open("rb") as fh:
                    self.dropped_lines += sum(1 for _ in fh)
                sz = p.stat().st_size
                p.unlink()
                total -= sz
            except FileNotFoundError:
                pass

    # ---- replay path ----
    def replay(self, sink, batch: int = 500) -> int:
        """Replay sealed segments oldest-first through sink(lines)->bool. Returns lines shipped.

        Seals the in-flight segment first so only complete segments ship. A segment is
        deleted only once every batch in it is accepted; on the first sink failure we stop
        and leave the rest on disk for the next cycle (order preserved).
        """
        self._seal()
        shipped = 0
        for seg in self.segments():
            if not self._replay_segment(seg, sink, batch):
                break                       # sink down again — stop, keep remainder
            shipped += self._seg_line_count_cache
        return shipped

    _seg_line_count_cache = 0

    def _replay_segment(self, seg: Path, sink, batch: int) -> bool:
        try:
            lines = seg.read_text("utf-8").splitlines()
        except FileNotFoundError:
            return True
        lines = [ln for ln in lines if ln]
        sent = 0
        for i in range(0, len(lines), batch):
            chunk = lines[i:i + batch]
            if not sink(chunk):
                # persist progress: rewrite the segment with only the un-sent remainder
                if sent:
                    self._rewrite_remainder(seg, lines[sent:])
                self._seg_line_count_cache = sent
                self.replayed_lines += sent
                return False
            sent += len(chunk)
        seg.unlink(missing_ok=True)
        self._seg_line_count_cache = sent
        self.replayed_lines += sent
        return True

    def _rewrite_remainder(self, seg: Path, remainder: list) -> None:
        """Atomically replace a segment with its un-sent remainder (crash-safe progress)."""
        tmp = seg.with_suffix(_EXT + ".tmp")
        with tmp.open("wb") as fh:
            fh.write(("\n".join(remainder) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, seg)               # atomic

    def stats(self) -> dict:
        segs = self.segments()
        return {"segments": len(segs), "pending_bytes": sum(p.stat().st_size for p in segs),
                "max_bytes": self.max_bytes, "dropped_lines": self.dropped_lines,
                "replayed_lines": self.replayed_lines}

    def clear(self) -> None:
        for p in self.segments():
            p.unlink(missing_ok=True)
        self._seal()
