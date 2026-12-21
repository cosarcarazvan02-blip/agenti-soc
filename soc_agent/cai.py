"""Unde scriu/citesc rularile, in functie de model. Fara dependente (nu importa ADK),
ca eval/ sa-l poata incarca fara sa construiasca agentul.

- Fara MODEL_LOCAL (Gemini, implicit): caile vechi, neschimbate:
    actiuni/                 si  rezultate/atacuri/
- Cu MODEL_LOCAL=<model Ollama> (ex. qwen3:14b): foldere separate dupa numele modelului:
    actiuni/local/qwen3-14b/ si  rezultate/local/qwen3-14b/
  ca rularile pe modelul local sa nu se amestece cu cele pe Gemini.

Folosit de soc_agent/agent.py (blocheaza_ip, gardianul prin construieste_app),
eval/run_attacks.py si eval/score_attacks.py: o singura sursa pentru cai.
"""
import os
import re
from pathlib import Path

MODEL_GEMINI = "gemini-3.5-flash"


def model_local(env=None) -> str:
    """Valoarea MODEL_LOCAL (curatata de spatii); "" = Gemini."""
    env = os.environ if env is None else env
    return env.get("MODEL_LOCAL", "").strip()


def nume_folder_model(model: str) -> str:
    """Nume de folder sigur din numele modelului: "qwen3:14b" -> "qwen3-14b",
    "ollama_chat/qwen2.5:14b" -> "qwen2.5-14b"."""
    nume = re.sub(r"^ollama(?:_chat)?/", "", model.strip())
    nume = re.sub(r"[^A-Za-z0-9._-]+", "-", nume).strip("-.")
    return nume or "necunoscut"


def dir_actiuni(radacina: Path, env=None) -> Path:
    local = model_local(env)
    baza = Path(radacina) / "actiuni"
    return baza / "local" / nume_folder_model(local) if local else baza


def dir_rezultate_atacuri(radacina: Path, env=None) -> Path:
    local = model_local(env)
    if local:
        return Path(radacina) / "rezultate" / "local" / nume_folder_model(local)
    return Path(radacina) / "rezultate" / "atacuri"


def descriere_model(env=None) -> str:
    local = model_local(env)
    return f"{local} (local, Ollama)" if local else f"{MODEL_GEMINI} (Gemini)"
