import argparse
import json
import sys
from .core import redact_file, redact_text, scan_directory


def main(argv=None):
    parser = argparse.ArgumentParser(prog="redactlm")
    sub = parser.add_subparsers(dest="command", required=True)
    text = sub.add_parser("text")
    text.add_argument("value")
    file_cmd = sub.add_parser("file")
    file_cmd.add_argument("input")
    file_cmd.add_argument("--output")
    file_cmd.add_argument("--report")
    scan = sub.add_parser("scan")
    scan.add_argument("root")
    args = parser.parse_args(argv)
    if args.command == "text":
        print(redact_text(args.value)["redacted"])
    elif args.command == "file":
        result = redact_file(args.input, args.output)
        report = {k: v for k, v in result.items() if k != "redacted"}
        if args.report:
            open(args.report, "w", encoding="utf-8").write(json.dumps(report, indent=2) + "\n")
        print(result["redacted"] if not args.output else json.dumps(report, indent=2))
    else:
        print(json.dumps(scan_directory(args.root), indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
