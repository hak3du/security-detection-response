"""Command-line interface for local detection runs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evaluation import evaluate_scenarios

from .detections import run_detections
from .events import load_jsonl


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secops", description="Local security event detection")
    subparsers = parser.add_subparsers(dest="command", required=True)
    detect = subparsers.add_parser("detect", help="run deterministic detections over a JSONL file")
    detect.add_argument("event_file", help="path to a JSONL event fixture")
    detect.add_argument("--output", choices=("json", "pretty"), default="pretty")
    evaluate = subparsers.add_parser("evaluate", help="score detections against labelled JSON scenarios")
    evaluate.add_argument("scenario_file", help="path to a scenario JSON file")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "evaluate":
            scenarios = json.loads(Path(args.scenario_file).read_text(encoding="utf-8"))
            if not isinstance(scenarios, list):
                raise ValueError("scenario file root must be a JSON array")
            print(json.dumps(evaluate_scenarios(scenarios), indent=2))
            return 0
        events = load_jsonl(args.event_file)
        alerts = run_detections(events)
    except (OSError, ValueError) as exc:
        print(f"secops: {exc}", file=sys.stderr)
        return 2

    payload = [alert.to_dict() for alert in alerts]
    if args.output == "json":
        print(json.dumps(payload, indent=2))
    else:
        if not payload:
            print(f"No alerts. Processed {len(events)} event(s).")
        for alert in payload:
            print(f"[{alert['severity'].upper()}] {alert['title']} ({alert['rule_id']})")
            print(f"  Principal: {alert['principal']}")
            print(f"  Events: {', '.join(alert['event_ids'])}")
            print(f"  Rationale: {alert['rationale']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
