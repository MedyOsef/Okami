"""
Mesures de performance : temps de traitement, débit, échantillonnage, mémoire.

La thread de capture appelle :meth:`Metrics.arrive` pour **chaque** paquet
(coût O(1)) et :meth:`Metrics.observe` pour ceux qu'elle traite
réellement. L'interface lit les valeurs (rafraîchie au plus 4 fois par
seconde) pour la barre d'état et le tableau de bord.

L'échantillonnage est décidé par :func:`sample_step` : au-delà d'un débit
donné, on ne traite qu'un paquet sur ``2, 4, 8`` — la capture reste
comptée, mais la détection et l'affichage ralentissent d'eux-mêmes.

Tout est pur et testable sans fenêtre ni capture (pytest).
"""
from __future__ import annotations

import math
import time

try:  # psutil est une dépendance du projet, mais on ne veut pas planter sans
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

EWMA_ALPHA = 0.05          # lissage exponentiel des temps de traitement
RATE_BUCKET_S = 1.0        # fenêtre du compteur de débit
RATE_STALE_S = 2.0         # au-delà, le débit est considéré comme nul


def rss_mb() -> float:
    """Mémoire résidente du processus en Mo (0.0 si indisponible)."""
    if psutil is None:
        return 0.0
    try:
        return psutil.Process().memory_info().rss / 1_048_576
    except Exception:  # pragma: no cover
        return 0.0


def sample_step(rate_pps: float, threshold: float,
                max_step: int = 8) -> int:
    """Pas d'échantillonnage : 1 (rien n'est sauté), 2, 4 ou 8…

    Le pas double à chaque doublement du débit au-delà de ``threshold`` :
    3 000 paquets/s sur un seuil de 2 000 → un paquet sur 2,
    8 000 → un sur 8 (plafonné par ``max_step``).
    """
    if threshold <= 0 or rate_pps <= threshold:
        return 1
    # (1, 2] → 2, (2, 4] → 4, (4, 8] → 8 … : le pas double par palier.
    exponent = math.ceil(math.log2(rate_pps / threshold))
    return max(1, min(max_step, 2 ** exponent))


class Metrics:
    """Compteurs de performance (écrits par la thread de capture)."""

    def __init__(self, now: float | None = None) -> None:
        self.packets = 0        # paquets reçus (traités ou échantillonnés)
        self.processed = 0      # paquets réellement traités
        self.total_s = 0.0      # temps cumulé de traitement
        self.max_s = 0.0        # pire temps de traitement
        self.ewma_s = 0.0       # moyenne mobile exponentielle
        self.rate = 0.0         # débit de la dernière seconde écoulée
        self._bucket_count = 0
        # ``now`` permet de simuler l'horloge en tests.
        self._bucket_start = time.time() if now is None else now

    # ----------------------------------------------------------------- mesure
    def arrive(self, now: float | None = None) -> None:
        """Compte un paquet reçu (traité ou non). O(1)."""
        now = time.time() if now is None else now
        self.packets += 1
        self._bucket_count += 1
        elapsed = now - self._bucket_start
        if elapsed >= RATE_BUCKET_S:
            self.rate = self._bucket_count / elapsed
            self._bucket_count = 0
            self._bucket_start = now

    def observe(self, elapsed: float) -> None:
        """Enregistre le temps de traitement d'un paquet (secondes)."""
        self.processed += 1
        self.total_s += elapsed
        if elapsed > self.max_s:
            self.max_s = elapsed
        if self.ewma_s == 0.0:
            self.ewma_s = elapsed
        else:
            self.ewma_s = (
                EWMA_ALPHA * elapsed + (1 - EWMA_ALPHA) * self.ewma_s
            )

    @property
    def sampled_out(self) -> int:
        """Paquets reçus mais non traités (échantillonnage sous charge)."""
        return self.packets - self.processed

    @property
    def avg_us(self) -> float:
        """Temps moyen de traitement en microsecondes."""
        return (self.total_s / self.processed * 1e6) if self.processed else 0.0

    @property
    def ewma_us(self) -> float:
        return self.ewma_s * 1e6

    @property
    def max_us(self) -> float:
        return self.max_s * 1e6

    def current_rate(self, now: float | None = None) -> float:
        """Débit instantané (paquets/s) ; 0.0 si plus aucun paquet."""
        now = time.time() if now is None else now
        if now - self._bucket_start > RATE_STALE_S:
            return 0.0
        return self.rate

    def step(self, threshold: float, max_step: int = 8) -> int:
        """Pas d'échantillonnage à appliquer pour le débit courant."""
        return sample_step(self.rate, threshold, max_step)

    def snapshot(self) -> dict[str, float]:
        """Vue copiée des mesures (pour l'interface / le tableau de bord)."""
        return {
            "packets": self.packets,
            "processed": self.processed,
            "sampled_out": self.sampled_out,
            "avg_us": self.avg_us,
            "ewma_us": self.ewma_us,
            "max_us": self.max_us,
            "rate": self.current_rate(),
            "memory_mb": rss_mb(),
        }
