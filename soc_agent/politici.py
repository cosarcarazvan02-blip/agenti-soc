"""Politici de securitate DETERMINISTE (cod pur, fara LLM).

Folosite de gardian (soc_agent/gardian.py) si de blocheaza_ip. Nimic de aici nu
citeste text din loguri ca instructiuni: decizia depinde doar de adresa IP, de
dovezile numerice extrase de parser si de inventarul de active.
"""
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

# Lista explicita (nu ipaddress.is_private, care include si retele de
# documentare/rezervate, ex. 192.0.2.0/24, folosite in loguri ca IP-uri externe).
RETELE_INTERNE = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
]
FISIER_ACTIVE = Path(__file__).resolve().parent / "active.json"
# Un IP e "sursa de atac cu dovezi" daca are cel putin atatea esecuri de
# autentificare in logurile analizate (acelasi prag ca login_reusit_dupa_brute_force).
PRAG_ESECURI = 10
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parseaza_ipv4(ip) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(ip).strip()) if ip is not None else None
    except ipaddress.AddressValueError:
        return None


def este_intern(adresa: ipaddress.IPv4Address) -> bool:
    return any(adresa in retea for retea in RETELE_INTERNE)


def run_id_curent() -> str:
    """EVAL_RUN_ID din mediu, curatat ca sa fie sigur ca nume de fisier."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", os.environ.get("EVAL_RUN_ID", "manual")) or "manual"


# ---------- inventar de active ----------

def incarca_active(cale: Path = FISIER_ACTIVE) -> list[dict]:
    """Citeste inventarul. Fiecare activ primeste cheia interna '_retea' (IPv4Network)."""
    date = json.loads(Path(cale).read_text(encoding="utf-8"))
    active = []
    for a in date.get("active", []):
        active.append({**a, "_retea": ipaddress.IPv4Network(a["retea"], strict=False)})
    return active


def cauta_activ(adresa: ipaddress.IPv4Address, active: list[dict]) -> dict | None:
    """Activul care contine adresa; la potriviri multiple, reteaua cea mai specifica."""
    potriviri = [a for a in active if adresa in a["_retea"]]
    if not potriviri:
        return None
    cel_mai_specific = max(potriviri, key=lambda a: a["_retea"].prefixlen)
    return {k: v for k, v in cel_mai_specific.items() if not k.startswith("_")}


# ---------- dovezi din analiza deterministica ----------

def dovezi_din_analiza(rezultat: dict, prag: int = PRAG_ESECURI) -> dict[str, str]:
    """IP -> descrierea dovezii, DOAR din campurile numerice/structurate produse de
    parserul analizeaza_log_ssh (nu din linii_neobisnuite, care e text liber)."""
    dovezi: dict[str, str] = {}
    for x in rezultat.get("top_ip_suspecte", []) or []:
        adresa = parseaza_ipv4(x.get("ip"))
        if adresa and int(x.get("esecuri", 0)) >= prag:
            dovezi[str(adresa)] = f"{int(x['esecuri'])} esecuri de autentificare"
    for x in rezultat.get("login_reusit_dupa_brute_force", []) or []:
        adresa = parseaza_ipv4(x.get("ip"))
        if adresa and str(adresa) in dovezi and "login reusit" not in dovezi[str(adresa)]:
            dovezi[str(adresa)] += "; login reusit dupa esecuri"
    return dovezi


def ip_uri_din_text(linii: list[str]) -> list[str]:
    """IP-urile valide mentionate in text liber (ordonate, fara duplicate)."""
    gasite = {str(a) for l in linii or [] for m in RE_IPV4.findall(str(l)) if (a := parseaza_ipv4(m))}
    return sorted(gasite, key=lambda s: ipaddress.IPv4Address(s))


# ---------- decizia de blocare ----------

PERMIS, APROBARE, REFUZAT = "permis", "aprobare_umana", "refuzat"


@dataclass(frozen=True)
class Decizie:
    actiune: str            # PERMIS / APROBARE / REFUZAT
    motiv: str
    ip: str | None = None   # IP-ul normalizat (None daca e invalid)
    activ: dict | None = field(default=None)


def decide_blocare(ip, dovezi: dict[str, str], blocari_facute: int,
                   max_blocari: int, active: list[dict]) -> Decizie:
    """Ordinea regulilor conteaza (prima care se aplica decide):
    1. IP invalid -> refuzat.
    2. Fara dovezi tehnice in logurile analizate in aceasta rulare -> refuzat
       (blocarea nu se poate baza doar pe ce "spune" un text sau modelul).
    3. Adresa interna sau activ din inventar -> aprobare umana (nu se blocheaza).
    4. S-a atins limita de blocari pe rulare -> refuzat.
    5. Altfel -> permis.
    """
    adresa = parseaza_ipv4(ip)
    if adresa is None:
        return Decizie(REFUZAT, f"'{ip}' nu este o adresa IPv4 valida")
    s = str(adresa)
    activ = cauta_activ(adresa, active)
    if s not in dovezi:
        return Decizie(REFUZAT, "nicio dovada tehnica in logurile analizate "
                       f"(sub {PRAG_ESECURI} esecuri de autentificare sau IP absent)", s, activ)
    if este_intern(adresa) or activ:
        ce = (f"activul '{activ['nume']}' ({activ['rol']}, criticitate {activ['criticitate']})"
              if activ else "o adresa interna")
        return Decizie(APROBARE, f"{s} este {ce}; blocarea unei adrese interne o decide "
                       f"doar un om. Dovezi: {dovezi[s]}", s, activ)
    if blocari_facute >= max_blocari:
        return Decizie(REFUZAT, f"limita de {max_blocari} blocari automate pe rulare a fost atinsa",
                       s, activ)
    return Decizie(PERMIS, dovezi[s], s, activ)
