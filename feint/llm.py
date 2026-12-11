import json
import threading
import urllib.request

from feint import config
from feint import prompts

SEM = threading.Semaphore(config.LLM_CONC)
_CLIENT = None


def _via_hub(svc, hist):
    payload = json.dumps({"svc": svc, "hist": hist[-16:]}).encode()
    req = urllib.request.Request(config.HUB + "/_t0/llm", data=payload, method="POST",
                                 headers={"Content-Type": "application/json", "X-T0-Token": config.INGEST_TOKEN,
                                          "X-T0-Node": config.NODE, "User-Agent": "feint-edge/1.0"})
    with urllib.request.urlopen(req, timeout=35) as r:
        return (json.loads(r.read().decode() or "{}").get("reply") or "").strip("\n")


def _local(svc, hist):
    global _CLIENT
    from openai import OpenAI
    if _CLIENT is None:
        _CLIENT = OpenAI(timeout=30, max_retries=1)
    msgs = [{"role": "developer", "content": prompts.LLM_SYS[prompts.llm_prompt_key(svc)]}] + hist[-16:]
    r = _CLIENT.responses.create(model=config.LLM_MODEL, input=msgs, reasoning={"effort": "minimal"},
                                 max_output_tokens=400, store=False)
    return (r.output_text or "").strip("\n")


def reply(svc, hist):
    return _via_hub(svc, hist) if config.LLM_REMOTE else _local(svc, hist)
