import json
import random

from sudoers_audit.gate import apply_gate, to_sarif
from sudoers_audit.parser import parse_text

ALPHABET = "abcXYZ019 .:_-=[]{}()#@\\\"'\n\t\r;,|/*<>%$!?\x00\x1b\u00e9\u20ac"


def random_text(rng: random.Random, limit: int) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, limit)))


def test_parser_survives_random_corrupt_input() -> None:
    rng = random.Random(20261218)
    for _ in range(250):
        text = random_text(rng, 240)
        parsed = parse_text(text, source="fuzz")
        for source, line, raw in parsed.malformed_lines:
            assert source == "fuzz"
            assert isinstance(line, int) and line >= 1
            assert isinstance(raw, str)
        for collection in vars(parsed).values():
            if isinstance(collection, list):
                assert len(collection) <= max(1, len(text.splitlines()))


def test_random_parser_output_serializes_to_sarif() -> None:
    rng = random.Random(7)
    for _ in range(30):
        parsed = parse_text(random_text(rng, 120), source="fuzz")
        assert isinstance(parsed, object)
        result = apply_gate(
            {
                "summary": {"files_scanned": 1, "findings": 0, "by_rule": {}},
                "findings": [
                    {
                        "rule": "synthetic",
                        "severity": "high",
                        "message": random_text(rng, 40),
                        "source": "fuzz",
                        "line": rng.randint(0, 20),
                    }
                ],
            }
        )
        encoded = json.dumps(to_sarif(result, "tool", "0.2.0"))
        assert "2.1.0" in encoded
