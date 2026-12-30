"""Normalize compatible URL datasets for Sentinel's URL string model.

Dataset label mapping is explicit:
  * existing Sentinel/PhiUSIIL data: 0 phishing, 1 legitimate
  * archive (6):                    1 phishing, 0 legitimate
  * archive (3):                    bad phishing, good legitimate

Feature-only and Parquet datasets are intentionally handled separately because
they do not match the raw-URL input contract of the production model.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


ROOT = Path(__file__).resolve().parent
DEFAULT_BASE = ROOT / "url_training_data.csv"
DEFAULT_OUTPUT = ROOT / "augmented_url_training_data.csv"
DEFAULT_MANIFEST = ROOT / "augmented_url_training_manifest.json"
csv.field_size_limit(2_000_000)


def normalize_url(raw: str) -> str | None:
    value = str(raw or "").strip()
    if not value or any(ord(char) < 32 or ord(char) == 127 for char in value):
        return None
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if scheme not in {"http", "https"} or not host or any(char.isspace() for char in host):
        return None

    # Retain userinfo if present so the model can learn this suspicious pattern.
    userinfo = parts.netloc.rsplit("@", 1)[0] + "@" if "@" in parts.netloc else ""
    rendered_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    rendered_port = f":{port}" if port is not None else ""
    netloc = f"{userinfo}{rendered_host}{rendered_port}"
    path = parts.path or "/"
    # Fragments are not sent to the server and should not create duplicate rows.
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def source_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_csv_from_zip(path: Path, member: str):
    archive = zipfile.ZipFile(path)
    try:
        stream = archive.open(member)
    except KeyError:
        archive.close()
        raise ValueError(f"{member!r} was not found in {path}")
    return archive, stream


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tranco-urlhaus-zip", required=True, type=Path)
    parser.add_argument("--good-bad-url-zip", required=True, type=Path)
    parser.add_argument("--base", type=Path, default=DEFAULT_BASE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args()

    invalid = Counter()
    raw_counts = Counter()
    descriptor, database_name = tempfile.mkstemp(prefix="sentinel-url-data-", suffix=".sqlite", dir=args.output.parent)
    os.close(descriptor)
    connection = sqlite3.connect(database_name)
    connection.execute("PRAGMA journal_mode=OFF")
    connection.execute("PRAGMA synchronous=OFF")
    connection.execute("PRAGMA temp_store=FILE")
    connection.execute("PRAGMA cache_size=-16000")
    connection.execute("CREATE TABLE records (sequence INTEGER PRIMARY KEY, url TEXT NOT NULL, label INTEGER NOT NULL, source TEXT NOT NULL)")
    batch: list[tuple[str, int, str]] = []

    def add_record(raw_url: str, label: int, source: str) -> None:
        url = normalize_url(raw_url)
        if url is None:
            invalid[f"{source}_url"] += 1
            return
        batch.append((url, label, source))
        if len(batch) >= 4000:
            connection.executemany("INSERT INTO records(url, label, source) VALUES (?, ?, ?)", batch)
            batch.clear()

    def flush_batch() -> None:
        if batch:
            connection.executemany("INSERT INTO records(url, label, source) VALUES (?, ?, ?)", batch)
            batch.clear()

    # Preserve the project's current, already-normalized training set.
    with args.base.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        columns = {str(key).strip().lower(): key for key in (reader.fieldnames or [])}
        url_key = next((columns[key] for key in ("url", "website", "domain") if key in columns), None)
        label_key = next((columns[key] for key in ("label", "status", "class", "target") if key in columns), None)
        if not url_key or not label_key:
            raise ValueError(f"Base data must have URL and label columns: {reader.fieldnames}")
        for record in reader:
            raw_counts["sentinel_base"] += 1
            label = str(record.get(label_key, "")).strip()
            if label not in {"0", "1"}:
                invalid["sentinel_base_label"] += 1
                continue
            add_record(record.get(url_key, ""), int(label), "sentinel_base")
    flush_batch()
    connection.commit()

    # The accompanying notebook states label 1 = phishing, label 0 = legitimate.
    path = args.tranco_urlhaus_zip
    archive, stream = read_csv_from_zip(path, "phishing_url_dataset_unique.csv")
    try:
        with archive, io_text(stream) as source:
            reader = csv.DictReader(source)
            for record in reader:
                raw_counts["urlhaus_tranco"] += 1
                label = str(record.get("label", "")).strip()
                if label not in {"0", "1"}:
                    invalid["urlhaus_tranco_label"] += 1
                    continue
                # Convert to Sentinel's convention: 0 phishing, 1 legitimate.
                add_record(record.get("url", ""), 0 if label == "1" else 1, "urlhaus_tranco")
    except Exception:
        archive.close()
        raise
    flush_batch()
    connection.commit()

    # This dataset uses text labels, not the notebook's numeric convention.
    path = args.good_bad_url_zip
    archive, stream = read_csv_from_zip(path, "phishing_site_urls.csv")
    try:
        with archive, io_text(stream) as source:
            reader = csv.DictReader(source)
            for record in reader:
                raw_counts["good_bad_urls"] += 1
                label = str(record.get("Label", "")).strip().lower()
                if label not in {"bad", "good"}:
                    invalid["good_bad_label"] += 1
                    continue
                add_record(record.get("URL", ""), 0 if label == "bad" else 1, "good_bad_urls")
    except Exception:
        archive.close()
        raise
    flush_batch()
    connection.commit()

    # Drop every occurrence of a conflicting URL rather than silently picking
    # the label from whichever source happened to be read first.
    raw_total = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    conflict_urls = connection.execute(
        "SELECT COUNT(*) FROM (SELECT url FROM records GROUP BY url HAVING MIN(label) <> MAX(label))"
    ).fetchone()[0]
    conflict_rows = connection.execute(
        "SELECT COUNT(*) FROM records WHERE url IN ("
        "SELECT url FROM records GROUP BY url HAVING MIN(label) <> MAX(label))"
    ).fetchone()[0]
    distinct_rows = connection.execute(
        "SELECT COUNT(*) FROM (SELECT url FROM records GROUP BY url HAVING MIN(label) = MAX(label))"
    ).fetchone()[0]
    conflict_count = conflict_rows
    duplicate_count = raw_total - conflict_rows - distinct_rows

    args.output.parent.mkdir(parents=True, exist_ok=True)
    connection.execute("CREATE INDEX idx_records_url_sequence ON records(url, sequence)")
    query = connection.execute(
        "SELECT records.url, records.label, records.source FROM records "
        "JOIN (SELECT url, MIN(sequence) AS sequence FROM records GROUP BY url "
        "HAVING MIN(label) = MAX(label)) AS unique_rows "
        "ON records.url = unique_rows.url AND records.sequence = unique_rows.sequence "
        "ORDER BY records.sequence"
    )
    final_labels = Counter()
    final_sources = Counter()
    final_count = 0
    try:
        with args.output.open("w", encoding="utf-8", newline="") as target:
            writer = csv.writer(target)
            writer.writerow(["url", "label", "source"])
            for url, label, source in query:
                writer.writerow([url, label, source])
                final_count += 1
                final_labels[label] += 1
                final_sources[source] += 1
    finally:
        connection.close()
        try:
            os.remove(database_name)
        except OSError:
            pass
    manifest = {
        "labelMapping": {"0": "phishing", "1": "legitimate"},
        "sources": {
            "sentinel_base": {"path": str(args.base), "sha256": source_hash(args.base)},
            "urlhaus_tranco": {
                "path": str(args.tranco_urlhaus_zip),
                "sha256": source_hash(args.tranco_urlhaus_zip),
                "sourceLabelMapping": {"1": "phishing", "0": "legitimate"},
            },
            "good_bad_urls": {
                "path": str(args.good_bad_url_zip),
                "sha256": source_hash(args.good_bad_url_zip),
                "sourceLabelMapping": {"bad": "phishing", "good": "legitimate"},
            },
        },
        "rawRows": dict(raw_counts),
        "invalidRows": dict(invalid),
        "conflictingUrlsRemoved": conflict_urls,
        "conflictingRowsRemoved": conflict_count,
        "duplicateRowsRemoved": duplicate_count,
        "finalRows": final_count,
        "finalLabels": {"phishing_0": final_labels[0], "legitimate_1": final_labels[1]},
        "finalRowsBySource": dict(final_sources),
        "excludedInputs": {
            "fixed_values_ds.csv": "Feature columns only; no raw URL field for Sentinel's current URL string model.",
            "archive (4) Parquet files": "Not used in this CSV ingestion run; no raw-URL schema was verified.",
        },
    }
    args.manifest.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


def io_text(binary_stream):
    import io
    return io.TextIOWrapper(binary_stream, encoding="utf-8-sig", errors="replace", newline="")


if __name__ == "__main__":
    main()
