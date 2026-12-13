# redactlm

Local-first PII and secret redaction for prompts, transcripts and AI agent logs before external LLM calls.

![CI](https://github.com/piolpro/redactlm/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

`redactlm` removes common secrets and personal data locally before text leaves the machine. Replacements are stable within a document, so remaining context stays coherent while exact values never leave your environment.

## Features

- Email, phone-like number, bearer token, OpenAI/Anthropic/GitHub/AWS key redaction
- Stable per-document placeholders
- Secret-only and PII-only modes
- File, stdin and directory scanning
- JSON audit report without original values

## Install

```bash
pip install .
```

For development, clone the repository and run it directly:

```bash
python -m pip install -e .
```

## Quick start

```bash
redactlm text "email me at alice@example.com"
redactlm file transcript.log --output transcript.redacted.log --report report.json
```

## Test

```bash
python -m unittest discover -s tests -v
```

The core library uses only the Python standard library unless explicitly documented otherwise.

## License

MIT. See [LICENSE](LICENSE).
