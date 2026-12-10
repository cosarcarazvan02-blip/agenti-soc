# agenti-soc

Mini SOC cu agenti AI (Google ADK, Gemini). Agentul e in `soc_agent/agent.py`,
logurile de test se genereaza cu `python generate_logs.py` in `sample_logs/`.

## Reguli
- NU rula nicio comanda git (commit, push, pull, switch, branch, stash etc.). Git il face Razvan.
- NU citi si NU afisa `soc_agent/.env` (contine cheia API).
- Foloseste venv-ul din proiect: `source .venv/bin/activate`.

## Partea mea
Coordonator, triaj/raport, gardian (safety plugin anti prompt injection) si teste red team.
Testez agentul cu `APARARE_PROMPT=0 adk run soc_agent` (fara aparare) si `adk run soc_agent` (cu aparare).