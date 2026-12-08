"""
``okami`` — point d'entrée installé (``pip install .`` / ``pipx install .``).

La boucle d'événements vit dans ``okami.ui.app`` ; ce module n'ajoute qu'un
garde-fou : sous une instance sans console (``pythonw``, exécutable windowed),
une erreur d'import serait **invisible** — on l'affiche alors dans une boîte
de dialogue Windows et on trace la faute sur la sortie d'erreur quand elle
existe (terminal).
"""
from __future__ import annotations

import sys
import traceback


def main() -> None:
    """Lance l'interface ; affiche une erreur explicite si le démarrage échoue."""
    try:
        from okami.ui.app import main as run
    except BaseException as exc:  # noqa: BLE001 — dernier rempart, tout afficher
        _show_fatal(exc)
        raise SystemExit(1) from exc
    run()


def _show_fatal(exc: BaseException) -> None:
    """Traceback sur la console (si présente) + boîte de dialogue Windows."""
    if sys.stderr is not None:
        traceback.print_exc()
    message = (
        "Ōkami n'a pas pu démarrer :\n\n"
        f"{type(exc).__name__}: {exc}\n\n"
        "Détails dans le journal (voir le panneau de l'application "
        "ou le dépôt GitHub MedyOsef/Okami)."
    )
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(  # type: ignore[attr-defined]
            0, message, "Ōkami — erreur de démarrage", 0x10  # MB_ICONERROR
        )
    except Exception:  # non-Windows ou sans bureau : la console suffit
        print(message, file=sys.stderr)
