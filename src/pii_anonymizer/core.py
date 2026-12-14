import json
import os
import random
import re
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_anonymizer import AnonymizerEngine as AnonEngine
from presidio_anonymizer import OperatorConfig

DATA_DIR = Path(os.environ.get("PII_ANONYMIZER_HOME", Path.home() / ".pii_anonymizer"))
MAP_PATH = DATA_DIR / "mapping_store.json"
KEY_PATH = DATA_DIR / "secret.key"
LOG_PATH = DATA_DIR / "audit_log.jsonl"


# ---------------------------------------------------------------------------
# Key, encrypted mapping store, audit log
# ---------------------------------------------------------------------------


def get_cipher():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not KEY_PATH.exists():
        KEY_PATH.write_bytes(Fernet.generate_key())
    return Fernet(KEY_PATH.read_bytes())


def load_store():
    """Return the decrypted store: {doc_id: {created, source, mappings: {fake: real}}}.

    Raises cryptography.fernet.InvalidToken if the key does not match, so a wrong
    key can never silently overwrite an existing store.
    """
    if not MAP_PATH.exists():
        return {}
    payload = get_cipher().decrypt(MAP_PATH.read_bytes())
    return json.loads(payload.decode("utf-8"))


def save_document_mapping(doc_id, source_name, mappings):
    if not mappings:
        return
    store = load_store()
    store[doc_id] = {
        "created": datetime.now(timezone.utc).isoformat(),
        "source": source_name,
        "mappings": mappings,
    }
    payload = json.dumps(store, indent=2).encode("utf-8")
    MAP_PATH.write_bytes(get_cipher().encrypt(payload))


def write_audit(entries):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as log_file:
        for entry in entries:
            log_file.write(json.dumps(entry) + "\n")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

ssn_pattern = Pattern(name="ssn_pattern", regex=r"\b\d{3}-\d{2}-\d{4}\b", score=0.9)
ssn_recognizer = PatternRecognizer(supported_entity="US_SSN", patterns=[ssn_pattern])

address_pattern = Pattern(
    name="address_pattern",
    regex=(
        r"(?<![\w-])\d{1,5}\s+\w+(?:\s\w+){0,3}"
        r"\s+(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Ln|Lane|Dr|Drive)\b"
    ),
    score=0.85,
)
address_recognizer = PatternRecognizer(supported_entity="ADDRESS", patterns=[address_pattern])


@lru_cache(maxsize=1)
def get_analyzer():
    analyzer = AnalyzerEngine()
    analyzer.registry.add_recognizer(ssn_recognizer)
    analyzer.registry.add_recognizer(address_recognizer)
    return analyzer


@lru_cache(maxsize=1)
def get_anonymizer():
    return AnonEngine()


def resolve_overlaps(results):
    filtered = []
    for result in results:
        if result.entity_type != "PERSON":
            filtered.append(result)
            continue

        overlapping_address = None
        for other in results:
            if other.entity_type != "ADDRESS":
                continue
            if other.start >= result.end or other.end <= result.start:
                continue

            overlap_len = min(result.end, other.end) - max(result.start, other.start)
            span_len = max(result.end - result.start, other.end - other.start)
            if span_len > 0 and overlap_len / span_len >= 0.5:
                overlapping_address = other
                break

        if overlapping_address is None:
            filtered.append(result)

    return filtered


def select_non_overlapping(results):
    """When detections overlap, keep the longest (then highest-scoring) and drop the rest.

    Without this, a partial overlap such as ADDRESS '123 Main St' and LOCATION 'Main St.'
    gets both spans replaced, which corrupts the text and makes it impossible to restore.
    """
    ranked = sorted(results, key=lambda r: (-(r.end - r.start), -r.score, r.start))
    chosen = []
    for result in ranked:
        if all(result.end <= kept.start or result.start >= kept.end for kept in chosen):
            chosen.append(result)
    return sorted(chosen, key=lambda r: r.start)


def get_detected_results(text):
    results = get_analyzer().analyze(text=text, language="en", score_threshold=0.0)
    return resolve_overlaps(results)


# ---------------------------------------------------------------------------
# Fake value generation (unique within one document)
# ---------------------------------------------------------------------------

FAKE_NAMES = [
    "Alex Carter",
    "Jamie Lee",
    "Morgan Brooks",
    "Taylor Reed",
    "Jordan Kim",
    "Casey Nguyen",
    "Riley Patel",
    "Drew Sullivan",
    "Parker Chen",
    "Skylar Davis",
    "Quinn Rivera",
    "Harper Brooks",
    "Avery Collins",
    "Emerson Ward",
    "Rowan Foster",
]

FAKE_ADDRESSES = [
    "456 Oak Avenue",
    "789 Pine Road",
    "321 Cedar Lane",
    "654 Elm Street",
    "100 Main Street",
    "222 Birch Drive",
    "333 Willow Way",
    "444 Maple Court",
    "555 Sunset Boulevard",
    "666 River Road",
    "777 Redwood Drive",
    "888 Aspen Boulevard",
]


def generate_name(used):
    available = [name for name in FAKE_NAMES if name not in used]
    value = random.choice(available) if available else f"Person {len(used) + 1}"
    used.add(value)
    return value


def generate_address(used):
    available = [addr for addr in FAKE_ADDRESSES if addr not in used]
    value = random.choice(available) if available else f"{len(used) + 100} Generated Street"
    used.add(value)
    return value


def generate_ssn(used):
    while True:
        value = f"{random.randint(100, 899)}-{random.randint(10, 99)}-{random.randint(1000, 9999)}"
        if value not in used:
            used.add(value)
            return value


GENERATORS = {"PERSON": generate_name, "ADDRESS": generate_address, "US_SSN": generate_ssn}
FAKE_KIND = {"PERSON": "PERSON", "ADDRESS": "ADDRESS", "LOCATION": "ADDRESS", "US_SSN": "US_SSN"}


class DocumentSession:
    """State for one document: the same real value always gets the same fake value."""

    def __init__(self):
        self.doc_id = uuid.uuid4().hex[:12]
        self.cache = {}  # (entity_type, real_value) -> fake_value
        self.mappings = {}  # fake_value -> real_value
        self.used = {}  # fake kind -> set of fake values already handed out
        self.counters = {}  # entity_type -> count, for <EMAIL_ADDRESS_1> style tokens

    def replace(self, entity_type, real_value):
        if not real_value:
            return real_value
        key = (entity_type, real_value)
        if key in self.cache:
            return self.cache[key]

        kind = FAKE_KIND.get(entity_type)
        if kind:
            fake = GENERATORS[kind](self.used.setdefault(kind, set()))
        else:
            count = self.counters.get(entity_type, 0) + 1
            self.counters[entity_type] = count
            fake = f"<{entity_type}_{count}>"

        self.cache[key] = fake
        self.mappings[fake] = real_value
        return fake

    def operators_for(self, results):
        entity_types = {result.entity_type for result in results}
        return {
            entity_type: OperatorConfig(
                "custom",
                {"lambda": lambda text, et=entity_type: self.replace(et, text)},
            )
            for entity_type in entity_types
        }


# ---------------------------------------------------------------------------
# Anonymize / deanonymize
# ---------------------------------------------------------------------------


def build_output_path(input_path):
    input_path = Path(input_path)
    return input_path.with_name(f"{input_path.stem}_anonymized.txt")


def build_restored_path(input_path):
    input_path = Path(input_path)
    stem = input_path.stem.removesuffix("_anonymized")
    return input_path.with_name(f"{stem}_restored.txt")


def analyze_and_anonymize(text, source_name="document", session=None):
    session = session or DocumentSession()
    results = select_non_overlapping(get_detected_results(text))

    write_audit(
        {
            "timestamp": now_iso(),
            "event": "detect",
            "doc_id": session.doc_id,
            "source": source_name,
            "entity_type": result.entity_type,
            "confidence_score": result.score,
            "start": result.start,
            "end": result.end,
        }
        for result in results
    )

    anonymized = get_anonymizer().anonymize(
        text=text,
        analyzer_results=results,
        operators=session.operators_for(results),
    )
    save_document_mapping(session.doc_id, source_name, session.mappings)
    return results, anonymized.text, session


def anonymize_text(text, source_name="document"):
    """Anonymize text. Returns (anonymized_text, doc_id); keep doc_id to reverse it later."""
    _, anonymized_text, session = analyze_and_anonymize(text, source_name=source_name)
    return anonymized_text, session.doc_id


def process_text(text, source_name="document"):
    return anonymize_text(text, source_name=source_name)[0]


def deanonymize_text(text, doc_id):
    """Restore original values using the encrypted mapping for doc_id. Every call is audited."""
    store = load_store()
    entry = store.get(doc_id)
    if entry is None:
        write_audit([{"timestamp": now_iso(), "event": "deanonymize_failed", "doc_id": doc_id}])
        raise KeyError(f"No mapping found for document id '{doc_id}'.")

    mappings = entry["mappings"]
    write_audit(
        [
            {
                "timestamp": now_iso(),
                "event": "deanonymize",
                "doc_id": doc_id,
                "source": entry.get("source"),
                "values_restored": len(mappings),
            }
        ]
    )
    if not mappings:
        return text
    # One pass, longest fake first, so a restored value is never re-replaced.
    pattern = re.compile(
        "|".join(re.escape(fake) for fake in sorted(mappings, key=len, reverse=True))
    )
    return pattern.sub(lambda match: mappings[match.group(0)], text)


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

sentences = [
    "Mr. Green admired the green carpet in his office.",
    "Dr. Patel treated John Smith and Mary Johnson at the clinic on 5th Avenue.",
    "The weather was nice today and I went for a walk.",
    "Contact me at john.doe@email.com or 555-123-4567.",
]


def run_demo():
    session = DocumentSession()
    for index, text in enumerate(sentences, start=1):
        results, anonymized_text, _ = analyze_and_anonymize(
            text, source_name=f"demo_sentence_{index}", session=session
        )

        print(f"=== Sentence {index} ===")
        print(text)
        print("--- Raw detection results ---")
        for result in results:
            snippet = text[result.start : result.end]
            print(f"{result.entity_type}: '{snippet}' (score={result.score:.2f})")

        print("\n--- Anonymized output ---")
        print(anonymized_text)
        print()
