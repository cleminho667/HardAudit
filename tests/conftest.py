"""Réglages communs : les tests n'écrivent jamais dans le vrai dossier d'historique."""

import pytest


@pytest.fixture(autouse=True)
def historique_temporaire(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("HARDAUDIT_EXCEPTIONS", str(tmp_path_factory.mktemp("exceptions") / "exceptions.json"))
    monkeypatch.setenv("HARDAUDIT_HISTORIQUE", str(tmp_path_factory.mktemp("historique")))
