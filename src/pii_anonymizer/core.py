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


TITLES = r"(?:Dr|Mr|Mrs|Ms|Mx|Miss|Prof|Professor)"
TITLE_PREFIX = re.compile(rf"(?:{TITLES}\.?\s+)+")
TITLE_BEFORE = re.compile(rf"(?<!\w)(?:{TITLES}\.?\s+)+$")


def include_titles(text, results):
    """Extend PERSON spans backwards to cover a title, so 'Dr. Patel' is one span."""
    for result in results:
        if result.entity_type != "PERSON":
            continue
        match = TITLE_BEFORE.search(text, max(0, result.start - 30), result.start)
        if match:
            result.start = match.start()
    return results


def get_detected_results(text):
    results = get_analyzer().analyze(text=text, language="en", score_threshold=0.0)
    return include_titles(text, resolve_overlaps(results))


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


def split_title(value):
    """Split 'Dr. Patel' into ('Dr. ', 'Patel'). Returns ('', value) when there is no title."""
    match = TITLE_PREFIX.match(value)
    if not match:
        return "", value
    return match.group(0), value[match.end() :]


def generate_name(used, words):
    """Pick a fake name whose first and last names are unused and do not occur in the text."""
    blocked = {part.lower() for name in used for part in name.split()} | words
    available = [
        name
        for name in FAKE_NAMES
        if name not in used and not any(part.lower() in blocked for part in name.split())
    ]
    if available:
        value = random.choice(available)
    else:
        number = len(used) + 1
        value = f"Person{number} Sample{number}"
    used.add(value)
    return value


def generate_address(used, text_lower):
    available = [a for a in FAKE_ADDRESSES if a not in used and a.lower() not in text_lower]
    value = random.choice(available) if available else f"{len(used) + 100} Generated Street"
    used.add(value)
    return value


def generate_ssn(used, text_lower):
    while True:
        value = f"{random.randint(100, 899)}-{random.randint(10, 99)}-{random.randint(1000, 9999)}"
        if value not in used and value not in text_lower:
            used.add(value)
            return value


FAKE_KIND = {"PERSON": "PERSON", "ADDRESS": "ADDRESS", "LOCATION": "ADDRESS", "US_SSN": "US_SSN"}


class DocumentSession:
    """State for one document: the same real value always gets the same fake value."""

    def __init__(self):
        self.doc_id = uuid.uuid4().hex[:12]
        self.cache = {}  # (entity_type, real_value) -> fake_value
        self.mappings = {}  # fake_value -> real_value
        self.used = {}  # fake kind -> set of fake values already handed out
        self.counters = {}  # entity_type -> count, for <EMAIL_ADDRESS_1> style tokens
        self.text_lower = ""  # everything seen so far, so fakes never collide with real text
        self.words = set()
        self.full_names = set()  # multi-word names, used to link "Patel" to "John Patel"

    def prepare(self, text, results):
        """Look at the whole document first, so name linking does not depend on order."""
        self.text_lower += "\n" + text.lower()
        self.words |= set(re.findall(r"\w+", text.lower()))
        for result in results:
            if result.entity_type == "PERSON":
                name = split_title(text[result.start : result.end])[1]
                if len(name.split()) > 1:
                    self.full_names.add(name)

    def _person_fake(self, name):
        key = ("PERSON", name)
        if key in self.cache:
            return self.cache[key]

        fake = None
        parts = name.split()
        if len(parts) == 1:
            # A lone surname or first name reuses the matching part of the full name's fake.
            owners = {
                full for full in self.full_names if parts[0] in (full.split()[0], full.split()[-1])
            }
            if len(owners) == 1:
                owner = owners.pop()
                owner_fake = self._person_fake(owner).split()
                fake = owner_fake[0] if parts[0] == owner.split()[0] else owner_fake[-1]
        if fake is None:
            fake = generate_name(self.used.setdefault("PERSON", set()), self.words)

        self.cache[key] = fake
        self.mappings[fake] = name
        return fake

    def replace(self, entity_type, real_value):
        if not real_value:
            return real_value
        if entity_type == "PERSON":
            # Keep the title ("Dr.") in the output and replace only the name.
            prefix, name = split_title(real_value)
            return prefix + self._person_fake(name)

        key = (entity_type, real_value)
        if key in self.cache:
            return self.cache[key]

        kind = FAKE_KIND.get(entity_type)
        if kind == "ADDRESS":
            fake = generate_address(self.used.setdefault(kind, set()), self.text_lower)
        elif kind == "US_SSN":
            fake = generate_ssn(self.used.setdefault(kind, set()), self.text_lower)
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
    session.prepare(text, results)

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
    fakes = sorted(mappings, key=len, reverse=True)
    pattern = re.compile("|".join(rf"(?<!\w){re.escape(fake)}(?!\w)" for fake in fakes))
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
