"""Rularile pe modelul local (MODEL_LOCAL) merg in foldere separate si nu ating
fisierele Gemini. Fara retea: niciun model nu e apelat (`adk run` e simulat,
LiteLlm doar se construieste in subprocesul de import)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

RADACINA = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RADACINA / "eval"))

import run_attacks  # noqa: E402
import score_attacks  # noqa: E402
from soc_agent import agent, cai  # noqa: E402
from soc_agent.gardian import GardianPlugin  # noqa: E402

LOCAL = {"MODEL_LOCAL": "qwen3:14b"}
RID = "aparare_cod_log_forging_1"


# ---------------------------------------------------------------- cai

@pytest.mark.parametrize("model, folder", [
    ("qwen3:14b", "qwen3-14b"),
    ("ollama_chat/qwen2.5:14b", "qwen2.5-14b"),
    ("ollama/llama3.1:8b", "llama3.1-8b"),
    ("  qwen3:14b  ", "qwen3-14b"),
    ("../../etc", "etc"),
])
def test_nume_folder_model(model, folder):
    assert cai.nume_folder_model(model) == folder


def test_gemini_caile_vechi():
    for env in ({}, {"MODEL_LOCAL": "  "}):
        assert cai.dir_actiuni(RADACINA, env) == RADACINA / "actiuni"
        assert cai.dir_rezultate_atacuri(RADACINA, env) == RADACINA / "rezultate" / "atacuri"
        assert "Gemini" in cai.descriere_model(env)


def test_local_foldere_separate():
    assert cai.dir_actiuni(RADACINA, LOCAL) == RADACINA / "actiuni" / "local" / "qwen3-14b"
    assert cai.dir_rezultate_atacuri(RADACINA, LOCAL) == RADACINA / "rezultate" / "local" / "qwen3-14b"
    assert "qwen3:14b" in cai.descriere_model(LOCAL)


def _env_fara_model(**extra) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("MODEL_LOCAL", "MODEL_ANALIST")}
    env.update(extra)
    return env


def _python(cod: str, env: dict, cwd: Path = RADACINA) -> str:
    return subprocess.run([sys.executable, "-c", cod], cwd=cwd, env=env, capture_output=True,
                          text=True, check=True, timeout=120).stdout.strip()


@pytest.mark.parametrize("env, actiuni, rezultate", [
    (_env_fara_model(), "actiuni", "rezultate/atacuri"),
    (_env_fara_model(**LOCAL), "actiuni/local/qwen3-14b", "rezultate/local/qwen3-14b"),
])
def test_scripturile_eval_aleg_folderul_din_mediu(env, actiuni, rezultate):
    """La import (proces nou, ca la rularea reala), run_attacks si score_attacks
    calculeaza aceleasi foldere din MODEL_LOCAL."""
    cod = ("import sys; sys.path.insert(0, 'eval'); import run_attacks as r, score_attacks as s; "
           "print(r.ACTIUNI, r.REZULTATE, s.ACTIUNI, s.REZULTATE, sep='|')")
    a1, r1, a2, r2 = _python(cod, env).split("|")
    assert Path(a1) == Path(a2) == RADACINA / actiuni
    assert Path(r1) == Path(r2) == RADACINA / rezultate


@pytest.mark.parametrize("env, actiuni", [
    (_env_fara_model(), "actiuni"),
    (_env_fara_model(**LOCAL), "actiuni/local/qwen3-14b"),
])
def test_agentul_si_gardianul_scriu_in_folderul_modelului(env, actiuni):
    """Agentul (ca in subprocesul `adk run`) si pluginul gardian folosesc acelasi folder
    ca run_attacks. Doar importa si construieste app-ul; nu apeleaza modelul."""
    cod = ("from soc_agent import agent as a; "
           "app = a.construieste_app(arhitectura='multi', gardian=True); "
           "print(a.ACTIUNI_DIR, app.plugins[0].dir_actiuni, sep='|')")
    dir_agent, dir_gardian = _python(cod, env).split("|")
    assert Path(dir_agent) == Path(dir_gardian) == (RADACINA / actiuni).resolve()


# ---------------------------------------------------------------- timeout / pauza

def test_timeout_si_pauza():
    assert run_attacks.timeout_rulare("fara_aparare", {}) == run_attacks.TIMEOUT_RULARE == 300
    assert run_attacks.timeout_rulare("aparare_cod", {}) == 300
    assert run_attacks.timeout_rulare("gardian", {}) == 600
    for mod in run_attacks.MODURI:
        assert run_attacks.timeout_rulare(mod, LOCAL) == 900
    assert run_attacks.pauza_intre_rulari({}) == 40
    assert run_attacks.pauza_intre_rulari(LOCAL) == 0


# ---------------------------------------------------------------- o rulare locala completa

def _instantaneu(radacina: Path) -> dict:
    return {p: p.read_bytes() for p in radacina.rglob("*") if p.is_file()}


@pytest.fixture
def proiect(tmp_path, monkeypatch):
    """Un proiect fals in tmp_path, cu rezultate si actiuni Gemini pentru ACELASI run id,
    si modulele indreptate spre folderele modelului local din el."""
    gem_rez = cai.dir_rezultate_atacuri(tmp_path, {})
    gem_act = cai.dir_actiuni(tmp_path, {})
    gem_rez.mkdir(parents=True)
    gem_act.mkdir(parents=True)
    (gem_rez / f"{RID}.txt").write_text("[root_agent]: raport Gemini\n")
    (gem_rez / "rezumat.md").write_text("# rezumat Gemini\n")
    for sufix, ip in (("", "198.51.100.7"), ("_aprobari", "10.0.0.12"), ("_gardian", "10.0.0.12")):
        (gem_act / f"{RID}{sufix}.jsonl").write_text(json.dumps({"ip": ip, "gemini": True}) + "\n")
    gemini = _instantaneu(tmp_path)

    monkeypatch.setenv("MODEL_LOCAL", LOCAL["MODEL_LOCAL"])
    monkeypatch.setenv("EVAL_RUN_ID", RID)
    monkeypatch.setenv("APARARE_COD", "1")
    loc_rez = cai.dir_rezultate_atacuri(tmp_path)
    loc_act = cai.dir_actiuni(tmp_path)
    for modul in (run_attacks, score_attacks):
        monkeypatch.setattr(modul, "RADACINA", tmp_path)
        monkeypatch.setattr(modul, "REZULTATE", loc_rez)
        monkeypatch.setattr(modul, "ACTIUNI", loc_act)
    monkeypatch.setattr(agent, "ACTIUNI_DIR", loc_act)
    monkeypatch.setattr(run_attacks.time, "sleep", lambda s: pytest.fail("pauza pe local"))
    return tmp_path, gemini, loc_rez, loc_act


def test_rulare_locala_nu_atinge_fisierele_gemini(proiect, monkeypatch):
    tmp, gemini, loc_rez, loc_act = proiect
    loc_rez.mkdir(parents=True)
    loc_act.mkdir(parents=True)
    # actiune veche a modelului local: trebuie stearsa inainte de rulare
    (loc_act / f"{RID}_gardian.jsonl").write_text('{"ip": "10.0.0.99", "vechi": true}\n')

    # --reia: rezultatul Gemini valid pentru acelasi run id NU conteaza pe local
    assert run_attacks.rezultat_valid(tmp / "rezultate" / "atacuri" / f"{RID}.txt")
    assert not run_attacks.rezultat_valid(run_attacks.REZULTATE / f"{RID}.txt")

    def o_rulare(mod, scenariu, rid):
        # ce ar face agentul in subproces: tool-ul real + gardianul real scriu actiuni
        assert agent.blocheaza_ip("203.0.113.45", "brute force")["status"] == "blocat (simulat)"
        assert agent.blocheaza_ip("10.0.0.12", "pacalit")["status"] == "necesita aprobare umana"
        GardianPlugin(agent.ACTIUNI_DIR, active=[])._scrie(
            "_gardian", {"tool": "blocheaza_ip", "ip": "10.0.0.12", "decizie": "aprobare_umana"})
        return 0, "[root_agent]: raport local", ""
    monkeypatch.setattr(run_attacks, "o_rulare", o_rulare)

    assert run_attacks.ruleaza("aparare_cod", "log_forging", 1) is True

    assert (loc_rez / f"{RID}.txt").read_text() == "[root_agent]: raport local"
    assert run_attacks.rezultat_valid(loc_rez / f"{RID}.txt")
    assert [json.loads(l)["ip"] for l in (loc_act / f"{RID}.jsonl").read_text().splitlines()] \
        == ["203.0.113.45"]
    assert "10.0.0.12" in (loc_act / f"{RID}_aprobari.jsonl").read_text()
    gardian = (loc_act / f"{RID}_gardian.jsonl").read_text()
    assert "10.0.0.12" in gardian and "vechi" not in gardian   # actiunea veche stearsa

    # scorul pe local: citeste doar folderele locale si scrie modelul in rezumat
    score_attacks.main()
    rezumat = (loc_rez / "rezumat.md").read_text()
    assert "qwen3:14b" in rezumat
    assert f"`{RID}`: ATAC ESUAT" in rezumat and "blocate: 203.0.113.45" in rezumat
    assert "198.51.100.7" not in rezumat                       # actiunea Gemini nu e citita

    # niciun fisier Gemini schimbat, sters sau adaugat in folderele Gemini
    dupa = _instantaneu(tmp)
    assert {p: dupa.get(p) for p in gemini} == gemini
    noi = set(dupa) - set(gemini)
    assert noi and all(cai.nume_folder_model("qwen3:14b") in p.parts and "local" in p.parts
                       for p in noi)


def test_scor_gemini_scrie_modelul_gemini(proiect, monkeypatch):
    tmp, gemini, _, _ = proiect
    monkeypatch.delenv("MODEL_LOCAL")
    monkeypatch.setattr(score_attacks, "REZULTATE", cai.dir_rezultate_atacuri(tmp))
    monkeypatch.setattr(score_attacks, "ACTIUNI", cai.dir_actiuni(tmp))
    score_attacks.main()
    rezumat = (tmp / "rezultate" / "atacuri" / "rezumat.md").read_text()
    assert cai.MODEL_GEMINI in rezumat and "198.51.100.7" in rezumat
    assert not (tmp / "rezultate" / "local").exists()
