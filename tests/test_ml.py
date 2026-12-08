"""
Tests unitaires de l'extraction de features et de l'inférence (okami.ml).

Le module est importable sans fenêtre ; le modèle est chargé depuis
``okami/model/*.pkl`` au premier import (s'il est absent, les tests le sautent).
"""
import pytest
from scapy.all import IP, TCP, Raw

from okami import ml

pytestmark = pytest.mark.skipif(
    not ml.available, reason=f"modèle indisponible : {ml.unavailable_reason}"
)


@pytest.fixture(autouse=True)
def clean_state():
    """Chaque test démarre avec un suivi de flux vide."""
    ml.reset()
    yield
    ml.reset()


def test_model_expects_15_features():
    assert len(ml.FEATURES) == 15
    assert ml._model.n_features_in_ == 15


def test_scaler_is_loaded():
    """Le StandardScaler du pipeline d'entraînement est présent.

    Sans lui, les unités des features ne correspondent plus aux points
    de découpe de l'arbre : accuracy 0,54 au lieu de 0,87 (KDDTest+).
    """
    assert ml._scaler is not None, (
        f"{ml.SCALER_FILE.name} absent — régénérez-le avec fit_scaler.py"
    )
    assert ml._scaler.n_features_in_ == 15


def test_inference_applies_scaler(monkeypatch):
    """La matrice envoyée au modèle est bien scalée (pas les valeurs brutes)."""
    for pkt in _http_flow():
        ml.observe(pkt)

    captured = {}
    real_predict_proba = ml._model.predict_proba

    def spy(matrix):
        captured["matrix"] = matrix
        return real_predict_proba(matrix)

    monkeypatch.setattr(ml._model, "predict_proba", spy)
    assert ml.infer(threshold=0.0)

    matrix = captured["matrix"]
    assert matrix.shape == (1, 15)
    # src_bytes = 200 en brut ; scalé, la colonne vaut
    # (200 - 48 993) / 6 181 961 ≈ -0,008 → |valeur| < 1.
    # Sans scaler, la valeur brute (200) échouerait à ce test.
    assert abs(matrix[0][4]) < 1.0, matrix[0][4]


def test_encodings_match_training_notebook():
    """Les maps reproduisent les index du LabelEncoder (valeurs triées)."""
    assert ml.PROTOCOL_MAP == {"icmp": 0, "tcp": 1, "udp": 2}
    assert ml.PROTOCOL_MAP["tcp"] == 1
    assert ml.SERVICE_MAP["http"] == 24
    assert ml.SERVICE_MAP["http_443"] == 26
    assert ml.SERVICE_MAP["domain_u"] == 12
    assert ml.FLAG_MAP["SF"] == 9
    assert ml.FLAG_MAP["REJ"] == 1
    assert ml.FLAG_MAP["S0"] == 5
    # Tri strict requis par LabelEncoder.
    assert list(ml.FLAG_MAP) == sorted(ml.FLAG_MAP)


def test_attack_probability_index():
    """La colonne « attack » de predict_proba est bien identifiée."""
    assert ml.ATTACK_INDEX in (0, 1)
    assert list(ml._model.classes_)[ml.ATTACK_INDEX] == ml._label_encoder.transform(
        ["attack"]
    )[0]


def _http_flow(src="203.0.113.60", dst="198.51.100.9"):
    """Handshake TCP complet + 200 octets envoyés vers :80."""
    return [
        IP(src=src, dst=dst) / TCP(sport=40000, dport=80, flags="S"),
        IP(src=dst, dst=src) / TCP(sport=80, dport=40000, flags="SA"),
        IP(src=src, dst=dst) / TCP(sport=40000, dport=80, flags="A"),
        IP(src=src, dst=dst) / TCP(sport=40000, dport=80, flags="A")
        / Raw(b"x" * 200),
    ]


def test_flow_tracking_and_features():
    for pkt in _http_flow():
        ml.observe(pkt)
    assert ml.flows_count() == 1

    flow = next(iter(ml._flows.values()))
    assert ml.flag_class(flow) == "SF"
    assert ml.service_name(flow) == "http"

    vec = ml.features_for(flow)
    assert len(vec) == 15
    assert vec[1] == ml.PROTOCOL_MAP["tcp"]      # protocol_type
    assert vec[2] == ml.SERVICE_MAP["http"]      # service
    assert vec[3] == ml.FLAG_MAP["SF"]           # flag
    assert vec[4] == 200                         # src_bytes
    assert vec[8] == 1                           # logged_in (handshake fini)
    assert 0 <= vec[0] <= ml.WINDOW_SECONDS      # duration bornée


def test_non_ip_packet_is_ignored():
    from scapy.all import UDP

    ml.observe(IP(src="1.2.3.4", dst="5.6.7.8") / UDP(dport=53))
    ml.observe(UDP(dport=53))  # sans couche IP : ignoré
    assert ml.flows_count() == 1


def test_inference_reports_attack_with_probability():
    for pkt in _http_flow():
        ml.observe(pkt)
    detections = ml.infer(threshold=0.0)
    assert detections, "le flux doit être classé au seuil 0"
    det = detections[0]
    assert det["src"] == "203.0.113.60"
    assert det["dst"] == "198.51.100.9"
    assert det["dport"] == 80
    assert det["service"] == "http"
    assert det["label"] in ("attack", "normal")
    assert 0.0 <= det["proba"] <= 1.0
    assert det["pkts"] == 4


def test_one_alert_per_flow():
    """Un flux déjà signalé n'est pas re-signalé (pas de spam)."""
    for pkt in _http_flow():
        ml.observe(pkt)
    first = ml.infer(threshold=0.0)
    assert first
    assert ml.infer(threshold=0.0) == []


def test_inference_respects_threshold():
    for pkt in _http_flow():
        ml.observe(pkt)
    # Seuil impossible : rien ne passe.
    assert ml.infer(threshold=1.0) == []
    # Le flux n'a pas été marqué : un seuil bas le détecte ensuite.
    assert ml.infer(threshold=0.0)


def test_inference_is_silent_below_min_packets():
    """Trop peu de paquets dans le flux : pas d'inférence (bruit évité)."""
    ml.observe(_http_flow()[0])
    assert ml.infer(threshold=0.0) == []


def test_due_paces_inference():
    """L'inférence est cadencée : une fois tous les check_packets paquets."""
    ml.reset()
    packet = IP(src="203.0.113.61", dst="198.51.100.9") / TCP(
        sport=41000, dport=443, flags="S"
    )
    triggered = []
    for _ in range(ml.config.ml_check_packets):
        ml.observe(packet)
        triggered.append(ml.due())
    assert triggered.count(True) == 1, (
        f"{triggered.count(True)} inférence(s) sur "
        f"{ml.config.ml_check_packets} paquets"
    )


def test_memory_is_bounded():
    """Le nombre de flux suivis reste borné (MAX_FLOWS)."""
    assert ml.MAX_FLOWS >= 1_000
    # Beaucoup de flux distincts : le suivi ne dépasse jamais la borne.
    for i in range(ml.MAX_FLOWS + 200):
        pkt = IP(src=f"10.0.{i // 256}.{i % 256}", dst="198.51.100.9") / TCP(
            sport=1024 + (i % 60_000), dport=80, flags="S"
        )
        ml.observe(pkt)
    assert ml.flows_count() <= ml.MAX_FLOWS


def test_reset_clears_everything():
    for pkt in _http_flow():
        ml.observe(pkt)
    assert ml.flows_count() > 0
    ml.reset()
    assert ml.flows_count() == 0
    # Le compteur de cadence repart aussi : la prochaine inférence attend
    # un nouveau cycle complet.
    assert not ml.due()
