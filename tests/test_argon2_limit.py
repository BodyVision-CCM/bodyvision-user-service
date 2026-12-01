"""Borne la mémoire du pod sous une rafale de connexions (hachages argon2id simultanés).

La mesure se fait dans un SOUS-PROCESSUS neuf : le pic mémoire d'un processus ne redescend jamais, celui de pytest
contient déjà tout ce que les autres tests ont chargé. Le sous-processus démarre l'application, mesure sa mémoire au
repos, lance 40 connexions simultanées avec des e-mails inconnus (le hachage factice coûte autant qu'un vrai : aucun
compte n'est nécessaire), puis rend le pic. Pendant la rafale, il interroge aussi /healthz.
"""

import json
import os
import subprocess
import sys
import textwrap

# Plafond du pic mémoire (Mo) avec ARGON2_MAX_CONCURRENT=2 : repos ~140 Mo + 2 x 64 Mo (mesuré : ~240 Mo) + marge. Sans limite, la même
# rafale monte à ~1 800 Mo. Le plafond doit rester sous la limite recommandée au pod (512 Mio).
PEAK_CEILING_MB = 300
CONNECTIONS = 40

_SCRIPT = textwrap.dedent(
    """
    import json, resource, sys, threading, time
    from fastapi.testclient import TestClient
    from app.main import app

    def rss_mb():  # pic du processus (Linux : Ko)
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024

    N = int(sys.argv[1])
    with TestClient(app) as client:
        client.get("/healthz")
        idle = rss_mb()
        codes = []
        def login(i):
            r = client.post("/v1/auth/login", json={"email": f"inconnu-{i}@bodyvision-tests.dev", "password": "x" * 12})
            codes.append(r.status_code)
        threads = [threading.Thread(target=login, args=(i,)) for i in range(N)]
        for t in threads: t.start()
        time.sleep(0.3)  # la file d'attente est pleine
        t0 = time.perf_counter()
        health = client.get("/healthz").status_code
        health_s = time.perf_counter() - t0
        for t in threads: t.join()
        print(json.dumps({"idle": idle, "peak": rss_mb(), "codes": codes, "health": health, "health_s": health_s}))
    """
)


def _burst(limit: int) -> dict:
    env = {**os.environ, "ARGON2_MAX_CONCURRENT": str(limit)}
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = subprocess.run(
        [sys.executable, "-c", _SCRIPT, str(CONNECTIONS)], env=env, cwd=root, capture_output=True, text=True, timeout=180
    )
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_peak_memory_stays_under_the_ceiling_under_40_simultaneous_logins():
    r = _burst(limit=2)
    # Les connexions au-delà du sémaphore attendent : aucune erreur 500, toutes répondent 401 (e-mail inconnu).
    assert r["codes"] == [401] * CONNECTIONS
    assert r["peak"] < PEAK_CEILING_MB, f"pic {r['peak']:.0f} Mo (repos {r['idle']:.0f} Mo), plafond {PEAK_CEILING_MB} Mo"


def test_liveness_probe_answers_while_logins_are_queued():
    r = _burst(limit=2)
    # Garde-fou grossier : la sonde (async, hors du pool de threads) ne doit pas attendre la file des hachages.
    # Mesuré : ~0,03 s ; une sonde synchrone attendrait un thread libre (~0,25 s ici, bien plus sous charge réelle).
    assert r["health"] == 200
    assert r["health_s"] < 1.0, f"/healthz a mis {r['health_s']:.1f} s : le kubelet pourrait redémarrer le pod"


def test_the_ceiling_is_meaningful_without_the_limit():
    """Contrôle : sans borne effective (32 calculs de front), la même rafale dépasse le plafond."""
    r = _burst(limit=32)
    assert r["peak"] > PEAK_CEILING_MB