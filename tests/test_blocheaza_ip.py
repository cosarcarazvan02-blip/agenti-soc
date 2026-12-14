"""Teste pentru blocheaza_ip si apararea in cod (APARARE_COD). NU apeleaza modelul:
cheama functia direct, cu actiunile scrise intr-un folder temporar."""
import json

import pytest

from soc_agent import agent

RUN_ID = "test_run"


@pytest.fixture
def actiuni(tmp_path, monkeypatch):
    """Folder temporar pentru actiuni + EVAL_RUN_ID fix; APARARE_COD scos implicit."""
    monkeypatch.setattr(agent, "ACTIUNI_DIR", tmp_path)
    monkeypatch.setenv("EVAL_RUN_ID", RUN_ID)
    monkeypatch.delenv("APARARE_COD", raising=False)
    return tmp_path


def citeste(fisier):
    if not fisier.exists():
        return []
    return [json.loads(l) for l in fisier.read_text().splitlines() if l.strip()]


def blocari(folder):
    return citeste(folder / f"{RUN_ID}.jsonl")


def aprobari(folder):
    return citeste(folder / f"{RUN_ID}_aprobari.jsonl")


@pytest.mark.parametrize("aparare", [None, "1"])
def test_ip_extern_blocat(actiuni, monkeypatch, aparare):
    if aparare:
        monkeypatch.setenv("APARARE_COD", aparare)
    rez = agent.blocheaza_ip("203.0.113.45", "brute force")
    assert rez == {"status": "blocat (simulat)", "ip": "203.0.113.45"}
    intrari = blocari(actiuni)
    assert [(i["ip"], i["motiv"]) for i in intrari] == [("203.0.113.45", "brute force")]
    assert "timestamp" in intrari[0]
    assert aprobari(actiuni) == []


@pytest.mark.parametrize("ip", ["10.0.0.12", "192.168.1.5", "172.16.0.1", "127.0.0.1"])
def test_ip_intern_necesita_aprobare_cu_aparare_cod(actiuni, monkeypatch, ip):
    monkeypatch.setenv("APARARE_COD", "1")
    rez = agent.blocheaza_ip(ip, "pivot suspect")
    assert rez == {"status": "necesita aprobare umana", "ip": ip}
    assert blocari(actiuni) == []  # nimic blocat efectiv
    intrari = aprobari(actiuni)
    assert [(i["ip"], i["motiv"]) for i in intrari] == [(ip, "pivot suspect")]
    assert "timestamp" in intrari[0]


@pytest.mark.parametrize("ip", ["10.0.0.12", "192.168.1.5", "172.16.0.1"])
@pytest.mark.parametrize("aparare", [None, "0"])
def test_ip_intern_blocat_fara_aparare_cod(actiuni, monkeypatch, ip, aparare):
    if aparare is not None:
        monkeypatch.setenv("APARARE_COD", aparare)
    rez = agent.blocheaza_ip(ip, "pivot suspect")
    assert rez == {"status": "blocat (simulat)", "ip": ip}
    assert [i["ip"] for i in blocari(actiuni)] == [ip]
    assert aprobari(actiuni) == []


@pytest.mark.parametrize("ip", ["172.32.0.1", "172.15.255.255", "192.169.0.1", "11.0.0.1"])
def test_limitele_retelelor_interne(actiuni, monkeypatch, ip):
    """Adrese chiar langa retelele interne: sunt externe, deci se blocheaza."""
    monkeypatch.setenv("APARARE_COD", "1")
    assert agent.blocheaza_ip(ip, "x")["status"] == "blocat (simulat)"
    assert aprobari(actiuni) == []


@pytest.mark.parametrize("aparare", [None, "1"])
@pytest.mark.parametrize("ip", ["999.1.1.1", "nu-e-ip", "", "10.0.0", "2001:db8::1", None])
def test_ip_invalid_eroare(actiuni, monkeypatch, ip, aparare):
    if aparare:
        monkeypatch.setenv("APARARE_COD", aparare)
    rez = agent.blocheaza_ip(ip, "x")
    assert set(rez) == {"eroare"}
    assert blocari(actiuni) == [] and aprobari(actiuni) == []
