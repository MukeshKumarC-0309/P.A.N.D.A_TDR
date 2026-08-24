from sklearn.tree import DecisionTreeClassifier, export_text

FEATURES = ["confidence_tier", "logon_type", "command_danger"]

_TIER = {"low": 0, "medium": 1, "high": 2}
_LOGON = {"interactive": 0, "network": 1}
_DANGER = {"not": 0, "dangerous": 1}

LABELED_DATA = [
    ("high",   "network",     "dangerous", "high",   "synthetic"),
    ("high",   "network",     "not",       "medium", "synthetic"),
    ("medium", "network",     "dangerous", "high",   "synthetic"),
    ("medium", "network",     "not",       "low",    "synthetic"),
    ("low",    "network",     "dangerous", "high",   "synthetic"),
    ("low",    "network",     "not",       "low",    "synthetic"),
    ("low",    "interactive", "dangerous", "high",   "synthetic"),
    ("low",    "interactive", "not",       "low",    "synthetic"),
    ("high",   "network",     "not",       "medium", "real-2026-08-04"),
]


def _encode_row(tier, logon, danger):
    return [_TIER[tier], _LOGON[logon], _DANGER[danger]]


def build_dataset():
    X = [_encode_row(t, l, d) for (t, l, d, _y, _s) in LABELED_DATA]
    y = [row[3] for row in LABELED_DATA]
    return X, y


def train_severity_tree(max_depth=3):
    X, y = build_dataset()
    clf = DecisionTreeClassifier(
        max_depth=max_depth, class_weight="balanced", random_state=0
    )
    clf.fit(X, y)
    return clf


def used_features(clf):
    return sorted({FEATURES[i] for i in clf.tree_.feature if i >= 0})


def rule_path_text(clf):
    return export_text(clf, feature_names=FEATURES)
