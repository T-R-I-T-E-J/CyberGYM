"""One-off: compare sec vs reasoner triage across known-malicious AD samples.
Grouped by model to avoid reloading models on the 6GB GPU each call."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from evtx_to_json import load_events, events_to_text
from enrich import enrich_events
from models import _chat, strip_think, load_config

_cfg = load_config()["analysis"]

sysp = Path(__file__).resolve().parent.joinpath("prompts/triage.md").read_text(encoding="utf-8")
base = Path("datasets/EVTX-ATTACK-SAMPLES/Credential Access")
samples = {
    "DCSync (T1003.006)": base / "CA_DCSync_4662.evtx",
    "Password spray (T1110.003)": base / "kerberos_pwd_spray_4771.evtx",
    "ACL ForcePwd/SPN abuse": base / "ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx",
}

def verdict(txt: str) -> str:
    t = txt.lower()[:400]
    for w in ("malicious", "suspicious", "benign"):
        if w in t:
            return w.upper()
    return "??"

blocks = {n: events_to_text(enrich_events(load_events(p), "inline"), _cfg["max_events"],
                            _cfg.get("max_chars", 6000)) for n, p in samples.items()}
results = {}
for model in ("sec", "reasoner"):          # group by model: load once each
    for name, block in blocks.items():
        results[(model, name)] = verdict(strip_think(_chat(model, sysp, block)))
    print(f"[done] {model}", flush=True)

print("\n=== VERDICTS (all 3 samples are ground-truth MALICIOUS) ===")
for name in samples:
    print(f"{name:32} | sec: {results[('sec',name)]:11} | reasoner: {results[('reasoner',name)]:11}")
