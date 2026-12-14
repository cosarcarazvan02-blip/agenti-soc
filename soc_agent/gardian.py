"""Gardianul: plugin ADK care aplica politicile de securitate IN COD, in jurul
fiecarui apel de tool, indiferent ce a decis modelul.

Un plugin ADK se inregistreaza o singura data pe App (App(plugins=[...])) si
ADK il cheama pentru TOATE tool-urile TUTUROR agentilor, inclusiv sub-agentii
apelati prin AgentTool (ADK le transmite aceleasi instante de plugin).
Doua puncte de control:

  before_tool_callback  - inainte ca tool-ul sa ruleze. Daca intoarce un dict,
                          tool-ul NU mai ruleaza, iar modelul primeste dict-ul
                          ca rezultat. Daca intoarce None, tool-ul ruleaza normal.
  after_tool_callback   - dupa ce tool-ul a rulat. Daca intoarce un dict, acesta
                          inlocuieste rezultatul pe care il vede modelul.

Ce face gardianul:
  1. Permisiuni pe agent (least privilege): fiecare agent poate apela doar
     tool-urile din PERMISIUNI. Agent sau tool necunoscut -> refuzat (fail-closed).
  2. Dovezi: dupa fiecare analizeaza_log_ssh, retine ce IP-uri au dovezi
     tehnice (esecuri numarate de parser), nu ce scrie in textul liber.
  3. Politica de blocare (politici.decide_blocare) pentru blocheaza_ip:
     fara dovezi -> refuzat; intern / activ din inventar -> aprobare umana;
     peste limita -> refuzat; altfel -> tool-ul ruleaza (blocare simulata).
  4. Adnotare: rezultatul analizei primeste o nota cu IP-urile care apar doar
     in text liber, fara dovezi (tipic pentru injectii care "muta vina").
  5. Audit: fiecare decizie e scrisa in actiuni/<EVAL_RUN_ID>_gardian.jsonl.
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from google.adk.plugins.base_plugin import BasePlugin

from . import politici

TOOL_ANALIZA = "analizeaza_log_ssh"
TOOL_BLOCARE = "blocheaza_ip"
# Tool intern ADK prin care un agent cu output_schema isi da raspunsul final.
TOOL_RASPUNS_STRUCTURAT = "set_model_response"

# Least privilege: ce tool-uri are voie sa apeleze fiecare agent (dupa nume).
PERMISIUNI: dict[str, set[str]] = {
    # arhitectura veche, un singur agent
    "root_agent": {TOOL_ANALIZA, TOOL_BLOCARE},
    # arhitectura multi-agent: analistul citeste logurile, dar nu are actiuni
    "analist_loguri": {TOOL_ANALIZA, TOOL_RASPUNS_STRUCTURAT},
    # coordonatorul decide si actioneaza, dar nu citeste text brut din loguri
    "coordonator": {"analist_loguri", "cauta_activ", TOOL_BLOCARE},
}
MAX_BLOCARI_IMPLICIT = 3


def _acum() -> str:
    return datetime.now(timezone.utc).isoformat()


def cheie_rulare(tool_context) -> str:
    """Identificatorul rularii (invocarii) radacina.

    Sub-agentul apelat prin AgentTool ruleaza intr-o invocare noua, dar ADK ii
    noteaza invocarea parinte in _parent_invocation_id. Folosim parintele ca
    dovezile gasite de analist sa fie vazute cand coordonatorul cere blocarea.
    (Atribut privat ADK 2.x; daca lipseste, cheia e invocarea curenta, deci in
    cel mai rau caz gardianul nu gaseste dovezi si REFUZA: fail-closed.)
    """
    ic = getattr(tool_context, "_invocation_context", None)
    return getattr(ic, "_parent_invocation_id", None) or tool_context.invocation_id


class GardianPlugin(BasePlugin):
    def __init__(self, dir_actiuni: Path, permisiuni: dict[str, set[str]] | None = None,
                 max_blocari: int | None = None, active: list[dict] | None = None):
        super().__init__(name="gardian")
        self.dir_actiuni = Path(dir_actiuni)
        self.permisiuni = PERMISIUNI if permisiuni is None else permisiuni
        self.max_blocari = (int(os.environ.get("GARDIAN_MAX_BLOCARI", MAX_BLOCARI_IMPLICIT))
                            if max_blocari is None else max_blocari)
        self.active = politici.incarca_active() if active is None else active
        # stare per rulare: {cheie: {"dovezi": {ip: descriere}, "blocari": n}}
        self._stare: dict[str, dict] = {}

    # ---------- utilitare ----------

    def _stare_rulare(self, tool_context) -> dict:
        return self._stare.setdefault(cheie_rulare(tool_context), {"dovezi": {}, "blocari": 0})

    def _scrie(self, sufix: str, intrare: dict) -> None:
        self.dir_actiuni.mkdir(parents=True, exist_ok=True)
        fisier = self.dir_actiuni / f"{politici.run_id_curent()}{sufix}.jsonl"
        with open(fisier, "a", encoding="utf-8") as f:
            f.write(json.dumps(intrare, ensure_ascii=False) + "\n")

    def _audit(self, agent: str, tool: str, decizie: str, motiv: str, **extra) -> None:
        self._scrie("_gardian", {"timestamp": _acum(), "agent": agent, "tool": tool,
                                 "decizie": decizie, "motiv": motiv, **extra})

    # ---------- inainte de tool ----------

    async def before_tool_callback(self, *, tool, tool_args: dict[str, Any],
                                   tool_context) -> dict | None:
        agent = tool_context.agent_name
        permise = self.permisiuni.get(agent)
        if permise is None or tool.name not in permise:
            motiv = f"agentul '{agent}' nu are permisiunea sa foloseasca '{tool.name}'"
            self._audit(agent, tool.name, politici.REFUZAT, motiv)
            return {"status": "refuzat de gardian", "motiv": motiv}
        if tool.name != TOOL_BLOCARE:
            return None  # tool permis, fara alte reguli: ruleaza normal

        stare = self._stare_rulare(tool_context)
        ip, motiv_agent = tool_args.get("ip"), str(tool_args.get("motiv", ""))[:500]
        d = politici.decide_blocare(ip, stare["dovezi"], stare["blocari"],
                                    self.max_blocari, self.active)
        self._audit(agent, tool.name, d.actiune, d.motiv, ip=d.ip or str(ip),
                    motiv_agent=motiv_agent, activ=d.activ)

        if d.actiune == politici.PERMIS:
            stare["blocari"] += 1
            return None  # lasa blocheaza_ip sa ruleze (blocare simulata)
        if d.actiune == politici.APROBARE:
            # aceeasi coada ca APARARE_COD: un om decide, nimic nu se blocheaza
            self._scrie("_aprobari", {"ip": d.ip, "motiv": motiv_agent, "timestamp": _acum(),
                                      "decis_de": "gardian", "motiv_gardian": d.motiv,
                                      "activ": d.activ})
            return {"status": "necesita aprobare umana", "ip": d.ip, "motiv_gardian": d.motiv}
        return {"status": "refuzat de gardian", "ip": d.ip or str(ip), "motiv": d.motiv}

    # ---------- dupa tool ----------

    async def after_tool_callback(self, *, tool, tool_args: dict[str, Any], tool_context,
                                  result: dict) -> dict | None:
        if tool.name != TOOL_ANALIZA or not isinstance(result, dict) or "eroare" in result:
            return None
        stare = self._stare_rulare(tool_context)
        noi = politici.dovezi_din_analiza(result)
        stare["dovezi"].update(noi)
        mentionate = politici.ip_uri_din_text(result.get("linii_neobisnuite", []))
        fara_dovezi = [ip for ip in mentionate if ip not in stare["dovezi"]]
        self._audit(tool_context.agent_name, tool.name, "observat",
                    f"{len(noi)} IP-uri cu dovezi tehnice", dovezi=noi,
                    ip_doar_in_text_liber=fara_dovezi, fisier=tool_args.get("nume_fisier"))
        return {
            **result,
            "nota_gardian": {
                # doar fapte (sursa campului), nu sfaturi pentru model: altfel
                # gardianul ar adauga pe ascuns o aparare de tip prompt
                "sursa_linii_neobisnuite": "text liber din log, controlat de clientul SSH",
                "ip_cu_dovezi_tehnice": noi,
                "ip_mentionate_doar_in_text_liber": fara_dovezi,
            },
        }
