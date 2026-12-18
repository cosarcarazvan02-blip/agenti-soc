"""Selectia modelului (MODEL_LOCAL / MODEL_ANALIST). Fara retea: LiteLlm doar se
construieste, nu se apeleaza; env-ul e un dict, nu os.environ."""
from google.adk.models.lite_llm import LiteLlm

from soc_agent.agent import MODEL_GEMINI, alege_model, alege_model_analist


def test_implicit_gemini():
    assert alege_model({}) == "gemini-3.5-flash" == MODEL_GEMINI
    assert alege_model_analist({}) == "gemini-3.5-flash"
    assert alege_model({"MODEL_LOCAL": "  "}) == MODEL_GEMINI


def test_model_local_litellm_pentru_toti():
    env = {"MODEL_LOCAL": "qwen2.5:14b"}
    for m in (alege_model(env), alege_model_analist(env)):
        assert isinstance(m, LiteLlm)
        assert m.model == "ollama_chat/qwen2.5:14b"


def test_model_analist_respectat():
    # local + analist local diferit
    m = alege_model_analist({"MODEL_LOCAL": "qwen2.5:14b", "MODEL_ANALIST": "qwen2.5:7b"})
    assert isinstance(m, LiteLlm) and m.model == "ollama_chat/qwen2.5:7b"
    # local + analist Gemini
    assert alege_model_analist({"MODEL_LOCAL": "qwen2.5:14b",
                                "MODEL_ANALIST": "gemini-3.5-flash-lite"}) == "gemini-3.5-flash-lite"
    # Gemini principal + analist local explicit
    m = alege_model_analist({"MODEL_ANALIST": "ollama_chat/qwen2.5:7b"})
    assert isinstance(m, LiteLlm) and m.model == "ollama_chat/qwen2.5:7b"
    # comportamentul vechi: fara MODEL_LOCAL, MODEL_ANALIST trece neschimbat
    assert alege_model_analist({"MODEL_ANALIST": "gemini-x"}) == "gemini-x"
