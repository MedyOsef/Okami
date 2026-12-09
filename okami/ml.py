"""
Détection de menaces par apprentissage automatique (XGBoost).

Le modèle ``okami/model/xgboost_model.pkl`` a été entraîné sur NSL-KDD
(``nsl-kdd/traning.ipynb``) à partir de **15 features « connectivity-based »**.
Ce module reconstruit ces 15 features en temps réel à partir du trafic
capturé, puis lance l'inférence **par flux** (pas par paquet, pour limiter
le coût CPU).

Encodages : le notebook applique ``sklearn.LabelEncoder`` sur chaque
colonne, c'est-à-dire l'index de la valeur dans les classes **triées** —
les maps ci-dessous reproduisent exactement ces index (vérifiés contre
``KDDTrain+.txt``).

Le ``StandardScaler`` du notebook **est** appliqué à l'inférence
(``model/standard_scaler.pkl``, régénérable par ``fit_scaler.py``) : le
modèle a été entraîné sur des features scalées, dont les points de
découpe de l'arbre portent les unités scalées. Sans scaler, les
prédictions sont faussées (mesuré : accuracy 0,54 au lieu de 0,87 sur
KDDTest+). L'invariance des arbres par transformation affine ne vaut
qu'en appliquant la **même** transformation à l'entraînement et à
l'inférence.
"""
from __future__ import annotations

import logging
import time
import warnings
from collections import deque

import joblib
import numpy as np
from scapy.layers.inet import ICMP, IP, TCP, UDP

from . import config

# ---------------------------------------------------------------------------
# Modèle
# ---------------------------------------------------------------------------
MODEL_FILE = config.PACKAGE_DIR / "model" / "xgboost_model.pkl"
LABEL_FILE = config.PACKAGE_DIR / "model" / "label_encoder.pkl"
SCALER_FILE = config.PACKAGE_DIR / "model" / "standard_scaler.pkl"

_model = None
_label_encoder = None
_scaler = None
available = False
unavailable_reason = ""


def _load_pickle(path):
    """Charge un pickle du modèle en filtrant les warnings de version connus.

    Les artefacts ont été sérialisés avec d'anciennes versions (xgboost du
    notebook, sklearn 1.4.2) : leur désérialisation émet un ``UserWarning``
    xgboost et un ``InconsistentVersionWarning`` sklearn à chaque lancement.
    Le modèle fonctionne (métriques vérifiées sur KDDTest+), ce sont de
    simples avis de compatibilité — on les filtre, mais uniquement eux :
    une incompatibilité réelle lèverait une exception au chargement et
    ``available`` resterait False avec la raison affichée dans l'interface.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore", message=".*serialized model.*", category=UserWarning,
        )
        warnings.filterwarnings(
            "ignore", message=".*older version of XGBoost.*",
            category=UserWarning,
        )
        try:
            from sklearn.exceptions import InconsistentVersionWarning
        except Exception:  # sklearn sans cette catégorie : rien à filtrer
            pass
        else:
            warnings.filterwarnings(
                "ignore", category=InconsistentVersionWarning,
            )
        return joblib.load(path)


try:
    _model = _load_pickle(MODEL_FILE)
    _label_encoder = _load_pickle(LABEL_FILE)
    available = True
except Exception as exc:  # xgboost absent, fichier manquant, pickle corrompu
    unavailable_reason = str(exc)

# StandardScaler du pipeline d'entraînement : sans lui, les unités des
# features ne correspondent plus aux points de découpe du modèle.
if available:
    try:
        _scaler = _load_pickle(SCALER_FILE)
    except Exception:
        _scaler = None
        unavailable_reason = (
            f"StandardScaler absent ({SCALER_FILE.name}) : "
            "prédictions faussées — régénérez-le avec fit_scaler.py"
        )
        logging.getLogger("okami").warning(unavailable_reason)

# Le notebook binarise la cible (« normal » vs « attack ») puis applique un
# LabelEncoder : attack=0, normal=1. On retrouve la colonne de probabilité
# correspondante dans predict_proba.
ATTACK_INDEX = 0
if available and _model is not None and _label_encoder is not None:
    try:
        attack_value = _label_encoder.transform(["attack"])[0]
        columns = list(_model.classes_)
        if attack_value in columns:
            ATTACK_INDEX = columns.index(attack_value)
    except Exception:
        ATTACK_INDEX = 0

enabled = available and config.ml_enabled

# ---------------------------------------------------------------------------
# Encodages (identiques au notebook d'entraînement)
# ---------------------------------------------------------------------------
PROTOCOL_MAP = {"icmp": 0, "tcp": 1, "udp": 2}

FLAG_MAP = {
    "OTH": 0, "REJ": 1, "RSTO": 2, "RSTOS0": 3, "RSTR": 4,
    "S0": 5, "S1": 6, "S2": 7, "S3": 8, "SF": 9, "SH": 10,
}

SERVICE_MAP = {
    "IRC": 0, "X11": 1, "Z39_50": 2, "aol": 3, "auth": 4, "bgp": 5,
    "courier": 6, "csnet_ns": 7, "ctf": 8, "daytime": 9, "discard": 10,
    "domain": 11, "domain_u": 12, "echo": 13, "eco_i": 14, "ecr_i": 15,
    "efs": 16, "exec": 17, "finger": 18, "ftp": 19, "ftp_data": 20,
    "gopher": 21, "harvest": 22, "hostnames": 23, "http": 24,
    "http_2784": 25, "http_443": 26, "http_8001": 27, "imap4": 28,
    "iso_tsap": 29, "klogin": 30, "kshell": 31, "ldap": 32, "link": 33,
    "login": 34, "mtp": 35, "name": 36, "netbios_dgm": 37,
    "netbios_ns": 38, "netbios_ssn": 39, "netstat": 40, "nnsp": 41,
    "nntp": 42, "ntp_u": 43, "other": 44, "pm_dump": 45, "pop_2": 46,
    "pop_3": 47, "printer": 48, "private": 49, "red_i": 50,
    "remote_job": 51, "rje": 52, "shell": 53, "smtp": 54, "sql_net": 55,
    "ssh": 56, "sunrpc": 57, "supdup": 58, "systat": 59, "telnet": 60,
    "tftp_u": 61, "tim_i": 62, "time": 63, "urh_i": 64, "urp_i": 65,
    "uucp": 66, "uucp_path": 67, "vmnet": 68, "whois": 69,
}

# Port de destination -> nom de service NSL-KDD (sinon « other »).
# Règle de repli : le port le plus bas des deux extrémités (le service est
# presque toujours le port bien connu, le client utilisant un port éphémère).
PORT_SERVICE = {
    7: "echo", 9: "discard", 13: "daytime", 20: "ftp_data", 21: "ftp",
    22: "ssh", 23: "telnet", 25: "smtp", 37: "time", 42: "name",
    43: "whois", 69: "tftp_u", 70: "gopher", 79: "finger", 80: "http",
    102: "iso_tsap", 105: "csnet_ns", 109: "pop_2", 110: "pop_3",
    111: "sunrpc", 113: "auth", 119: "nntp", 137: "netbios_ns",
    138: "netbios_dgm", 139: "netbios_ssn", 143: "imap4", 179: "bgp",
    389: "ldap", 443: "http_443", 512: "exec", 513: "login", 514: "shell",
    515: "printer", 540: "uucp", 543: "klogin", 544: "kshell",
    1521: "sql_net", 6667: "IRC",
}

# Ordre exact des 15 features du modèle (cellule « top 15 features »).
FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes",
    "dst_bytes", "wrong_fragment", "hot", "logged_in", "num_compromised",
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
]

# ---------------------------------------------------------------------------
# Fenêtres et limites (mémoire bornée)
# ---------------------------------------------------------------------------
WINDOW_SECONDS = 2.0       # fenêtre « same host / same service » de NSL-KDD
FLOW_TIMEOUT = 120.0       # oublie d'un flux inactif
MAX_FLOWS = 10_000         # flux suivis simultanément
MAX_RECORDS_PER_HOST = 256 # connexions récentes suivies par hôte
MAX_HOSTS = 2_048          # hôtes suivis

# Flags comptés comme « SYN errors » par NSL-KDD (feature serror_rate).
SERR_FLAGS = {"REJ", "RSTO", "RSTOS0", "S0", "S1", "S2", "S3"}

# État partagé : écrit et lu par la thread de capture uniquement.
_flows: dict = {}
_host_records: dict = {}   # ip cible -> deque[(horodatage, flux)]
_since_check = 0


# ---------------------------------------------------------------------------
# Flux
# ---------------------------------------------------------------------------
class Flow:
    """État d'une connexion entre deux points de terminaison (IP, port)."""

    __slots__ = (
        "a", "b", "proto", "host", "service_port", "init_ep",
        "t_start", "t_last", "up_bytes", "down_bytes", "up_pkts",
        "down_pkts", "syn", "synack", "fin", "rst", "icmp_type", "alerted",
    )

    def __init__(self, a, b, proto, host, service_port, init_ep, now,
                 icmp_type=None):
        self.a = a                      # extrémité canonique (la plus petite)
        self.b = b
        self.proto = proto              # "tcp" | "udp" | "icmp"
        self.host = host                # IP cible (destination du 1er paquet)
        self.service_port = service_port
        self.init_ep = init_ep          # extrémité à l'origine du flux
        self.t_start = now
        self.t_last = now
        self.up_bytes = 0               # octets émis par l'initiateur
        self.down_bytes = 0
        self.up_pkts = 0
        self.down_pkts = 0
        self.syn = False
        self.synack = False
        self.fin = False
        self.rst = False
        self.icmp_type = icmp_type
        self.alerted = False            # une seule alerte IA par flux

    @property
    def established(self):
        """La connexion a reçu une réponse du serveur (SYN-ACK ou données)."""
        if self.proto != "tcp":
            return self.down_pkts > 0
        return self.synack or self.down_pkts > 0


def flag_class(f):
    """Classe de drapeau NSL-KDD déduite de l'état du flux (SF, S0, REJ…)."""
    if f.proto != "tcp":
        return "SF" if f.down_pkts else "S0"
    if not f.established:
        # SYN sans réponse (S0) ou rejeté par un RST (REJ).
        return "REJ" if f.rst else "S0"
    if f.rst:
        return "RSTO"
    return "SF"


def service_name(f):
    """Nom de service NSL-KDD du flux (colonne « service »)."""
    if f.proto == "icmp":
        return {0: "ecr_i", 8: "eco_i"}.get(f.icmp_type, "other")
    if f.service_port == 53:
        return "domain" if f.proto == "tcp" else "domain_u"
    return PORT_SERVICE.get(f.service_port, "other")


def features_for(f, now=None):
    """Reconstruit le vecteur des 15 features NSL-KDD pour un flux."""
    now = time.time() if now is None else now
    recent = [
        (t, fl) for t, fl in _host_records.get(f.host, ())
        if now - t <= WINDOW_SECONDS
    ]
    classes = [flag_class(fl) for _, fl in recent]
    srv = [
        (t, fl, c) for (t, fl), c in zip(recent, classes, strict=False)
        if fl.service_port == f.service_port
    ]

    count = len(recent)
    srv_count = len(srv)
    serrors = sum(1 for c in classes if c in SERR_FLAGS)
    srv_serrors = sum(1 for _, _, c in srv if c in SERR_FLAGS)
    rejects = sum(1 for c in classes if c == "REJ")

    return [
        int(now - f.t_start),                              # duration (s)
        PROTOCOL_MAP[f.proto],                             # protocol_type
        SERVICE_MAP[service_name(f)],                      # service
        FLAG_MAP[flag_class(f)],                           # flag
        f.up_bytes,                                        # src_bytes
        f.down_bytes,                                      # dst_bytes
        0,                                                 # wrong_fragment
        0,                                                 # hot
        1 if f.established else 0,                         # logged_in
        0,                                                 # num_compromised
        count,                                             # count
        srv_count,                                         # srv_count
        serrors / count if count else 0.0,                 # serror_rate
        srv_serrors / srv_count if srv_count else 0.0,     # srv_serror_rate
        rejects / count if count else 0.0,                 # rerror_rate
    ]


# ---------------------------------------------------------------------------
# Observation du trafic (thread de capture)
# ---------------------------------------------------------------------------
def _service_port(sport, dport):
    """Port de service du flux : le plus bas des deux (port bien connu)."""
    return min(sport, dport)


def observe(pkt, now=None):
    """Met à l'état le flux du paquet. À appeler pour chaque paquet capturé."""
    global _since_check
    if not enabled or not pkt.haslayer(IP):
        return
    ip = pkt[IP]
    if pkt.haslayer(TCP):
        proto = "tcp"
        l4 = pkt[TCP]
        sport, dport, flags = int(l4.sport), int(l4.dport), int(l4.flags)
        icmp_type = None
    elif pkt.haslayer(UDP):
        proto = "udp"
        l4 = pkt[UDP]
        sport, dport, flags = int(l4.sport), int(l4.dport), 0
        icmp_type = None
    elif pkt.haslayer(ICMP):
        proto = "icmp"
        l4 = pkt[ICMP]
        sport = dport = flags = 0
        icmp_type = int(l4.type)
    else:
        return  # le modèle ne connaît que tcp / udp / icmp

    now = time.time() if now is None else now
    ep1, ep2 = (ip.src, sport), (ip.dst, dport)
    a, b = (ep1, ep2) if ep1 <= ep2 else (ep2, ep1)

    f = _flows.get((proto, a, b))
    if f is None:
        # Initiateur : celui qui envoie le SYN pur, sinon celui qui utilise
        # le port le plus élevé (port éphémère côté client).
        if proto == "tcp" and flags & 0x02 and not flags & 0x10:
            init_ep = ep1
        else:
            init_ep = ep1 if sport > dport else ep2
        f = Flow(
            a, b, proto, ip.dst, _service_port(sport, dport),
            init_ep, now, icmp_type=icmp_type,
        )
        _flows[(proto, a, b)] = f
        if len(_flows) > MAX_FLOWS:
            # Éviction FIFO : mémoire bornée même sous flux de scans.
            _flows.pop(next(iter(_flows)))
    elif f.icmp_type is None and icmp_type is not None:
        f.icmp_type = icmp_type

    # Octets de charge utile (sans en-têtes L4), sens initiateur / réponse.
    try:
        payload_len = len(bytes(l4.payload))
    except Exception:
        payload_len = 0
    if ep1 == f.init_ep:
        f.up_bytes += payload_len
        f.up_pkts += 1
    else:
        f.down_bytes += payload_len
        f.down_pkts += 1

    f.t_last = now
    if proto == "tcp":
        if flags & 0x02 and not flags & 0x10:
            f.syn = True
        if flags & 0x12 == 0x12:            # SYN + ACK
            f.synack = True
        if flags & 0x01:
            f.fin = True
        if flags & 0x04:
            f.rst = True

    # Fenêtre « same host » (2 s) : alimente count / srv_count / rates.
    records = _host_records.get(f.host)
    if records is None:
        records = deque(maxlen=MAX_RECORDS_PER_HOST)
        _host_records[f.host] = records
        if len(_host_records) > MAX_HOSTS:
            _host_records.pop(next(iter(_host_records)))
    records.append((now, f))

    _since_check += 1


def due():
    """True une fois sur ``config.ml_check_packets`` paquets observés."""
    global _since_check
    if _since_check >= config.ml_check_packets:
        _since_check = 0
        return True
    return False


# ---------------------------------------------------------------------------
# Inférence
# ---------------------------------------------------------------------------
def _prune(now):
    """Oublie les flux inactifs et les enregistrements hors fenêtre."""
    for key in [k for k, f in _flows.items() if now - f.t_last > FLOW_TIMEOUT]:
        del _flows[key]
    for records in _host_records.values():
        while records and now - records[0][0] > WINDOW_SECONDS:
            records.popleft()


def infer(threshold=None, now=None):
    """Inférence par flux. Retourne les nouvelles détections au-dessus du seuil.

    Chaque flux n'est signalé qu'une seule fois (``flow.alerted``), mais il
    reste réévalué à chaque passage : sa classification peut évoluer.

    ``now`` permet le rejeu d'un PCAP historique (``okami.core.replay``) :
    les horodatages des flux sont ceux des paquets, pas l'heure murale.
    """
    if not enabled:
        return []
    if threshold is None:
        threshold = config.ml_threshold

    now = time.time() if now is None else now
    _prune(now)

    rows, flows = [], []
    for f in _flows.values():
        if f.up_pkts + f.down_pkts < config.ml_min_packets:
            continue  # pas encore assez de matière pour statuer
        rows.append(features_for(f, now))
        flows.append(f)
    if not rows:
        return []

    matrix = np.asarray(rows, dtype=float)
    if _scaler is not None:
        matrix = _scaler.transform(matrix)
    probas = _model.predict_proba(matrix)[:, ATTACK_INDEX]

    detections = []
    for f, proba in zip(flows, probas, strict=False):
        proba = float(proba)
        if proba >= threshold and not f.alerted:
            f.alerted = True
            detections.append({
                "src": f.init_ep[0],
                "dst": f.host,
                "dport": f.service_port,
                "service": service_name(f),
                "proto": f.proto,
                "label": "attack",
                "proba": proba,
                "duration": int(now - f.t_start),
                "pkts": f.up_pkts + f.down_pkts,
            })
    return detections


def reset():
    """Remet l'état à zéro (nouvelle session de capture)."""
    global _since_check
    _flows.clear()
    _host_records.clear()
    _since_check = 0


def flows_count():
    """Nombre de flux actuellement suivis (affichage dans la barre d'état)."""
    return len(_flows)
