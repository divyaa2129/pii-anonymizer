import pytest

from pii_anonymizer import core


def person_spans(text):
    return {
        text[r.start : r.end] for r in core.get_detected_results(text) if r.entity_type == "PERSON"
    }


@pytest.mark.parametrize(
    "text, expected",
    [
        ("Dr. Patel treated the patient in Room 4.", "Dr. Patel"),
        ("The sample was reviewed by Ms. Nguyen yesterday.", "Ms. Nguyen"),
        ("A note stated that the patient was seen by Dr. Adams.", "Dr. Adams"),
    ],
)
def test_title_is_part_of_the_person_span(text, expected):
    assert expected in person_spans(text)


def test_split_title():
    assert core.split_title("Dr. Patel") == ("Dr. ", "Patel")
    assert core.split_title("Prof. Ana Ruiz") == ("Prof. ", "Ana Ruiz")
    assert core.split_title("Patel") == ("", "Patel")
    assert core.split_title("Mr Chen") == ("Mr ", "Chen")


def test_title_is_kept_and_name_is_replaced():
    text = "Dr. Patel treated the patient."
    anonymized, doc_id = core.anonymize_text(text, "doc")
    assert anonymized.startswith("Dr. ")
    assert "Patel" not in anonymized
    assert core.deanonymize_text(anonymized, doc_id) == text


def test_fake_name_never_reuses_a_real_name():
    # "Riley Patel" and "Casey Nguyen" are in the fake-name pool; they must not be picked
    # when "Patel" and "Nguyen" are the real surnames.
    text = "The sample was reviewed by Dr. Patel and Ms. Nguyen."
    for _ in range(25):
        anonymized, _ = core.anonymize_text(text, "doc")
        assert "Patel" not in anonymized
        assert "Nguyen" not in anonymized


def test_surname_is_linked_to_the_full_name():
    text = "Dr. John Patel examined the patient. Later, Dr. Patel signed the chart."
    anonymized, doc_id = core.anonymize_text(text, "doc")
    mappings = core.load_store()[doc_id]["mappings"]
    full_fake = next(fake for fake, real in mappings.items() if real == "John Patel")
    surname_fake = full_fake.split()[-1]
    assert mappings[surname_fake] == "Patel"
    assert anonymized.count(surname_fake) == 2
    assert "Patel" not in anonymized
    assert core.deanonymize_text(anonymized, doc_id) == text


def test_different_titles_for_the_same_person_share_one_fake():
    text = "Mr. Patel arrived. Later Dr. Patel left."
    anonymized, doc_id = core.anonymize_text(text, "doc")
    fakes = {
        fake for fake, real in core.load_store()[doc_id]["mappings"].items() if real == "Patel"
    }
    assert len(fakes) == 1
    assert core.deanonymize_text(anonymized, doc_id) == text


def test_restore_does_not_touch_longer_words():
    mappings_text = "Dr. Patel visited Leeds."
    anonymized, doc_id = core.anonymize_text(mappings_text, "doc")
    assert core.deanonymize_text(anonymized, doc_id) == mappings_text
