"""CVSS scoring. Vectors in, (score, severity) out."""
from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
# Background and text colour of each severity badge. Every pair has at least 4.5:1 contrast.
SEVERITY = {"Critical": ("#8f1239", "#ffffff"), "High": ("#c2320a", "#ffffff"), "Medium": ("#f2b705", "#2b2000"),
            "Low": ("#1f66b0", "#ffffff"), "Info": ("#5c6b67", "#ffffff")}


def severity_for(score):
    for floor, name in ((9, "Critical"), (7, "High"), (4, "Medium")):
        if score >= floor:
            return name
    return "Low" if score > 0 else "Info"


def score_vector(vector):
    """Return (score, severity). An empty vector means informational. Raises ValueError if malformed."""
    if not vector:
        return 0.0, "Info"
    try:
        if vector.startswith("CVSS:4.0/"):
            score = CVSS4(vector).base_score
        elif vector.startswith("CVSS:3."):
            score = CVSS3(vector).scores()[0]
        else:
            score = CVSS2(vector).scores()[0]
    except (CVSSError, KeyError, IndexError) as error:
        raise ValueError(f"Not a valid CVSS vector: {error}") from None
    return float(score), severity_for(score)


def version_of(vector):
    if not vector:
        return ""
    return vector[5:8] if vector.startswith("CVSS:") else "2.0"
