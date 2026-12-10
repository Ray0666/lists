from __future__ import annotations

import io
import json
import shutil
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Optional, Tuple

from .models import SourceFetchResult
from .parsers import looks_like_html_or_error, parse_generic_rules, parse_v2fly_dlc

USER_AGENT = "MyRulesetBuilder/1.0 (+https://github.com)"


class SourceFetcher:
    def __init__(
        self,
        cache_dir: Path,
        v2fly_tarball_url: str,
        timeout_sec: int = 25,
        retries: int = 3,
        no_cache: bool = False,
    ) -> None:
        self.cache_dir = cache_dir
        self.v2fly_tarball_url = v2fly_tarball_url
        self.timeout_sec = timeout_sec
        self.retries = retries
        self.no_cache = no_cache
        self._url_cache: Dict[str, str] = {}
        self._v2fly_data_dir: Optional[Path] = None
        self._v2fly_error: Optional[str] = None
        self._v2fly_stale_cache: bool = False

    def _http_get_bytes(
        self,
        url: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, bytes, Dict[str, str]]:
        """Perform HTTP GET with retries. Returns (status_code, body, response_headers)."""
        last_err: Exception | None = None
        headers = {"User-Agent": USER_AGENT}
        if extra_headers:
            headers.update(extra_headers)

        for attempt in range(1, self.retries + 1):
            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    status = getattr(resp, "status", 200)
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    if status != 200:
                        raise RuntimeError(f"HTTP {status}")
                    return status, resp.read(), resp_headers
            except urllib.error.HTTPError as exc:
                if exc.code == 304:
                    resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                    return 304, b"", resp_headers
                last_err = exc
                # Do not waste retries on 404/403
                if exc.code in (400, 401, 403, 404, 410):
                    break
                if attempt < self.retries:
                    time.sleep(min(2 * attempt, 6))
            except (urllib.error.URLError, TimeoutError, RuntimeError, OSError) as exc:
                last_err = exc
                if attempt < self.retries:
                    time.sleep(min(2 * attempt, 6))
        raise RuntimeError(f"Failed after retries: {last_err}")

    def _load_v2fly_meta(self, meta_path: Path) -> Dict[str, str]:
        if not meta_path.is_file():
            return {}
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _extract_v2fly_tarball(self, raw_tar: bytes, extract_root: Path) -> Path:
        staging = extract_root.parent / f"{extract_root.name}_staging"
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir(parents=True, exist_ok=True)

        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz") as tf:
            for member in tf.getmembers():
                # Only extract `*/data/*` safely (prevents path traversal)
                parts = Path(member.name).parts
                if len(parts) >= 3 and parts[1] == "data" and member.isfile():
                    rel = Path(*parts[1:])
                    if ".." in rel.parts:
                        continue
                    dest = staging / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        dest.write_bytes(extracted.read())

        staged_data = staging / "data"
        if not staged_data.is_dir() or not any(staged_data.iterdir()):
            shutil.rmtree(staging, ignore_errors=True)
            raise RuntimeError("Extracted v2fly tarball missing data/ directory")

        extract_root.mkdir(parents=True, exist_ok=True)
        final_data = extract_root / "data"
        if final_data.exists():
            shutil.rmtree(final_data)
        shutil.move(str(staged_data), str(final_data))
        shutil.rmtree(staging, ignore_errors=True)
        return final_data

    def _ensure_v2fly_dlc(self) -> Tuple[Path, bool]:
        """Check upstream v2fly tarball on every run via ETag/Last-Modified.

        - Returns (data_dir, used_stale_cache).
        - Within a single build invocation, checks upstream once and caches in memory.
        - Across runs (e.g. VPS cron), always validates against upstream via conditional GET;
          only falls back to stale local cache if upstream download fails.
        """
        if self._v2fly_data_dir and self._v2fly_data_dir.is_dir():
            return self._v2fly_data_dir, self._v2fly_stale_cache
        if self._v2fly_error:
            raise RuntimeError(self._v2fly_error)

        extract_root = self.cache_dir / "v2fly_dlc"
        data_dir = extract_root / "data"
        meta_path = extract_root / ".meta.json"
        has_local_cache = data_dir.is_dir() and any(data_dir.iterdir())

        cond_headers: Dict[str, str] = {}
        if has_local_cache and not self.no_cache:
            meta = self._load_v2fly_meta(meta_path)
            if meta.get("etag"):
                cond_headers["If-None-Match"] = meta["etag"]
            if meta.get("last_modified"):
                cond_headers["If-Modified-Since"] = meta["last_modified"]

        try:
            status, raw_tar, resp_headers = self._http_get_bytes(
                self.v2fly_tarball_url, extra_headers=cond_headers
            )
            if status == 304 and has_local_cache:
                self._v2fly_data_dir = data_dir
                self._v2fly_stale_cache = False
                return data_dir, False

            final_data = self._extract_v2fly_tarball(raw_tar, extract_root)
            new_meta = {
                "etag": resp_headers.get("etag", ""),
                "last_modified": resp_headers.get("last-modified", ""),
                "url": self.v2fly_tarball_url,
            }
            meta_path.write_text(json.dumps(new_meta, indent=2), encoding="utf-8")
            self._v2fly_data_dir = final_data
            self._v2fly_stale_cache = False
            return final_data, False

        except Exception as exc:
            if has_local_cache and not self.no_cache:
                # Download failed -> fall back to existing local cache, explicitly flagged as stale
                self._v2fly_data_dir = data_dir
                self._v2fly_stale_cache = True
                print(
                    f"[WARN] v2fly 上游版本检查/下载失败 ({exc})，本轮临时回退使用本地旧缓存",
                    flush=True,
                )
                return data_dir, True
            self._v2fly_error = str(exc)
            raise

    def fetch_source(self, src_cfg: Dict, rule_type: str) -> SourceFetchResult:
        src_id = src_cfg["id"]
        priority = int(src_cfg.get("priority", 10))
        lineage = src_cfg.get("lineage") or src_id
        archived = bool(src_cfg.get("archived_baseline", False))
        optional = bool(src_cfg.get("optional", False))
        kind = src_cfg["kind"]

        res = SourceFetchResult(
            source_id=src_id,
            priority=priority,
            lineage=lineage,
            archived_baseline=archived,
            optional=optional,
        )

        try:
            if kind == "v2fly_dlc":
                data_dir, is_stale = self._ensure_v2fly_dlc()
                res.stale_cache = is_stale
                rules, skipped_re, skipped_unsup = parse_v2fly_dlc(
                    data_dir, src_cfg["target"], rule_type=rule_type
                )
            elif kind == "url":
                url = src_cfg["url"]
                if url not in self._url_cache:
                    _, raw, _ = self._http_get_bytes(url)
                    self._url_cache[url] = raw.decode("utf-8", errors="replace")
                text = self._url_cache[url]
                if looks_like_html_or_error(text):
                    res.status = "HTML_ERROR"
                    res.error = "Upstream returned HTML/error page instead of rule list"
                    return res
                fmt = src_cfg.get("format", "auto")
                rules, skipped_re, skipped_unsup = parse_generic_rules(
                    text, rule_type=rule_type, source_format=fmt
                )
            elif kind == "local_file":
                p = Path(src_cfg["path"])
                text = p.read_text(encoding="utf-8")
                fmt = src_cfg.get("format", "auto")
                rules, skipped_re, skipped_unsup = parse_generic_rules(
                    text, rule_type=rule_type, source_format=fmt
                )
            else:
                raise ValueError(f"Unknown source kind: {kind!r}")

            res.rules = rules
            res.raw_count = len(rules)
            res.skipped_regex_count = skipped_re
            res.skipped_unsupported_count = skipped_unsup
            return res

        except Exception as exc:
            res.status = "FETCH_ERROR"
            res.error = str(exc)
            return res
