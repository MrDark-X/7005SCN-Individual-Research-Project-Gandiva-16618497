"""Project Gandiva canonical package and Detection Matrix metadata."""

PROJECT_VERSION = "2.1"
DETECTION_MATRIX_VERSION = "2.1"
WEB_UI_VERSION = "1.1"
AUTHOR = "Yaswanth Surya Chalamalasetty"
RULE_CATEGORIES = {
    "Network": 21,
    "Web": 37,
    "TLS": 16,
    "Traffic": 26,
    "Correlation": 20,
}
RULE_COUNT = sum(RULE_CATEGORIES.values())
