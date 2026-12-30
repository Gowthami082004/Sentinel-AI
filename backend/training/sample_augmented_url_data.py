"""Create a reproducible per-source, per-class training sample."""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-per-source-class", type=int, default=40_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    counts = Counter()
    reservoirs: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)

    with args.input.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        for record in reader:
            key = (record["source"], record["label"])
            counts[key] += 1
            reservoir = reservoirs[key]
            if len(reservoir) < args.max_per_source_class:
                reservoir.append(record)
            else:
                replacement = rng.randrange(counts[key])
                if replacement < args.max_per_source_class:
                    reservoir[replacement] = record

    args.output.parent.mkdir(parents=True, exist_ok=True)
    selected = Counter()
    with args.output.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=["url", "label", "source"])
        writer.writeheader()
        for key in sorted(reservoirs):
            for record in reservoirs[key]:
                writer.writerow(record)
                selected[key] += 1

    manifest = {
        "input": str(args.input),
        "output": str(args.output),
        "seed": args.seed,
        "maxPerSourceClass": args.max_per_source_class,
        "labelMapping": {"0": "phishing", "1": "legitimate"},
        "sourceCounts": {f"{source}/label_{label}": count for (source, label), count in sorted(counts.items())},
        "selectedCounts": {f"{source}/label_{label}": count for (source, label), count in sorted(selected.items())},
        "selectedTotal": sum(selected.values()),
        "classTotals": {
            "phishing_0": sum(count for (_source, label), count in selected.items() if label == "0"),
            "legitimate_1": sum(count for (_source, label), count in selected.items() if label == "1"),
        },
    }
    manifest_path = args.output.with_name(args.output.stem + "_manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
