import json

import pytest

from pii_anonymizer import core

DOC = (
    "John Doe has SSN 123-45-6789 and lives at 123 Main St. "
    "Reach him at john.doe@email.com. Later, John Doe signed the form."
)


def test_round_trip_restores_original_text():
    anonymized, doc_id = core.anonymize_text(DOC, "doc")
    assert anonymized != DOC
    assert core.deanonymize_text(anonymized, doc_id) == DOC


def test_real_values_do_not_leak():
    anonymized, _ = core.anonymize_text(DOC, "doc")
    for secret in ["John Doe", "123-45-6789", "123 Main St", "john.doe@email.com"]:
        assert secret not in anonymized


def test_same_name_gets_same_fake_everywhere():
    anonymized, doc_id = core.anonymize_text(DOC, "doc")
    fakes = {
        fake for fake, real in core.load_store()[doc_id]["mappings"].items() if real == "John Doe"
    }
    assert len(fakes) == 1
    assert anonymized.count(fakes.pop()) == 2


def test_mapping_stores_the_true_original_for_every_type():
    _, doc_id = core.anonymize_text(DOC, "doc")
    reals = set(core.load_store()[doc_id]["mappings"].values())
    assert {"John Doe", "123-45-6789", "123 Main St", "john.doe@email.com"} <= reals


def test_two_documents_do_not_overwrite_each_other():
    text_a = "Alice Walker lives at 5 Oak Street."
    text_b = "Bob Stone lives at 9 Pine Road."
    anon_a, id_a = core.anonymize_text(text_a, "a")
    anon_b, id_b = core.anonymize_text(text_b, "b")
    assert id_a != id_b
    assert core.deanonymize_text(anon_a, id_a) == text_a
    assert core.deanonymize_text(anon_b, id_b) == text_b


def test_deanonymize_is_audited():
    anonymized, doc_id = core.anonymize_text(DOC, "doc")
    core.deanonymize_text(anonymized, doc_id)
    events = [json.loads(line) for line in core.LOG_PATH.read_text().splitlines()]
    assert any(e.get("event") == "deanonymize" and e["doc_id"] == doc_id for e in events)


def test_unknown_document_id_raises_and_is_audited():
    with pytest.raises(KeyError):
        core.deanonymize_text("anything", "does-not-exist")
    events = [json.loads(line) for line in core.LOG_PATH.read_text().splitlines()]
    assert any(e.get("event") == "deanonymize_failed" for e in events)


def test_partially_overlapping_detections_do_not_corrupt_text():
    text = "Patient lives at 123 Main St. and was seen on Monday."
    anonymized, doc_id = core.anonymize_text(text, "doc")
    assert "123 Main" not in anonymized
    assert core.deanonymize_text(anonymized, doc_id) == text


def test_every_value_type_round_trips_in_a_realistic_note():
    text = (
        "Patient John Doe (SSN 123-45-6789) lives at 123 Main St.\n"
        "Email: john.doe@email.com, phone 555-123-4567.\n"
        "John Doe was discharged on Monday.\n"
    )
    anonymized, doc_id = core.anonymize_text(text, "note")
    assert core.deanonymize_text(anonymized, doc_id) == text
