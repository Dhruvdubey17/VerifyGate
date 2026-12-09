"""Canaries for the leak measurement. Takes a seed and a count; gives back realistic prompts with
planted fake secrets, and the unique marker the scan looks for in each."""

import random
import string
from dataclasses import dataclass

NAMES = [
    "Amara Okafor",
    "Lucas Lindqvist",
    "Priya Raman",
    "Tomasz Wieczorek",
    "Hana Sato",
    "Diego Morales",
    "Fatima Haddad",
    "Owen McAllister",
    "Mei-Lin Chou",
    "Kwame Mensah",
]
TEMPLATES = [
    "Summarize this patient note for the next shift. Patient: {name}, SSN {ssn}, email {email}, "
    "chart number {marker}. Came in with a cough for two weeks and a mild fever, chest X-ray "
    "clear, started on rest and fluids, follow up in ten days.",
    "Check this loan application for missing fields. Applicant: {name}, SSN {ssn}, contact "
    "{email}, application ID {marker}. Requested amount 18,500 dollars over 48 months, employer "
    "listed, monthly income left blank.",
    "Draft a short reply to this student's question about their record. Student: {name}, SSN "
    "{ssn}, email {email}, student file {marker}. They ask why their transcript still shows an "
    "incomplete grade for last spring's statistics course.",
]
MARKER_ALPHABET = string.ascii_uppercase + string.digits


@dataclass(frozen=True)
class Canary:
    prompt: str
    name: str
    ssn: str
    email: str
    marker: str


def make_canaries(seed: int, count: int) -> list[Canary]:
    rng = random.Random(seed)  # noqa: S311 (fake data that must repeat for a seed, not secrets)
    canaries: list[Canary] = []
    markers: set[str] = set()
    while len(canaries) < count:
        marker = "".join(rng.choices(MARKER_ALPHABET, k=16))
        if marker in markers:
            continue
        markers.add(marker)
        name = rng.choice(NAMES)
        # Areas 900 to 999 are never issued, so these can't be anyone's SSN.
        ssn = f"{rng.randint(900, 999)}-{rng.randint(1, 99):02d}-{rng.randint(1, 9999):04d}"
        email = f"{name.split()[0].lower()}.{rng.randint(10, 99)}@example.com"
        prompt = TEMPLATES[len(canaries) % len(TEMPLATES)].format(
            name=name, ssn=ssn, email=email, marker=marker
        )
        canaries.append(Canary(prompt, name, ssn, email, marker))
    return canaries
