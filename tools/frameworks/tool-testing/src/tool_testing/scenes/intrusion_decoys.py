"""One decoy with made-up content: its configuration, its bundle, the service without a network, and the register that reads its files."""
import json
from datetime import timedelta
from pathlib import Path

import yaml

from inspection_runtime.state_store import today
from intrusion_decoys import contact_alerts, decoy_bundle, decoy_service

WORDS = "amber basil cedar delphi ember fennel garnet hazel indigo juniper kelp lichen maple nettle onyx poplar quartz russet sage thistle umber violet willow yarrow zinc alder birch clover dahlia elm fern gorse".split()


def config(name="paper-room", view="internal", url="https://paper.firm.test", known=(), **look) -> dict:
    return {"name": name, "view": view, "url": url, "known": [{"source": s, "who": "夜间扫描", "until": (today() + timedelta(days=d)).isoformat()} for s, d in known],
            "look": {"title": "Paper Room", "server": "nginx/1.18.0", "paths": {"notes": "howto", "config": "settings.bak", "inner": "backstage", "list": "runs", "maze": "rescue"},
                     "fields": ["run", "team", "phase", "sum"], "words": WORDS, "key_header": "X-Paper-Key", "key_prefix": "ppr_", "gateway_host": "gw.firm.test", "database_host": "db.firm.test",
                     "not_found": "Nothing here", "delay_seconds": [0, 0]} | look}


class Scene:
    """`now` is the time, for the register too. `jump`: how wrong the clock of the decoy is."""

    def __init__(self, folder: Path, now: float, **settings):
        self.jump, self.now, self.events, self.file, self.out = 0, now, folder / "events", folder / "decoy.yaml", folder / "bundle.json"
        self.events.mkdir(parents=True)
        self.file.write_text(yaml.safe_dump(config(**settings), allow_unicode=True), "utf-8")
        self.build()

    def build(self) -> None:
        self.site = decoy_bundle.load(self.file)
        decoy_bundle.bundle(self.site, self.out)
        self.start()

    def start(self) -> None:
        self.bundle = decoy_service.load(self.out)
        self.decoy = decoy_service.Decoy(self.bundle, self.events)
        self.decoy.clock, self.decoy.counts.monotonic = lambda: self.now + self.jump, lambda: self.now
        self.pages = self.decoy.pages
        self.key = self.bundle["shown"]["gateway-key"]

    def ask(self, target="/", source="10.1.2.3", method="GET", key="", body=b"", client="", pause=1.0):
        """One request, after `pause` seconds. The answer, or None when the connection is closed."""
        from intrusion_decoys.credential_marks import marks
        self.now += pause
        path, _, query = target.partition("?")
        r = decoy_service.Request(method, path, query, source, frozenset(marks("\n".join([target, key, body.decode("latin-1")]))), client, body)
        return self.decoy.decide(r)[0]

    def collect(self, probed=True):
        if probed:
            self.ask(self.bundle["probe"], pause=0)
        self.decoy.counts.dirty = True
        self.decoy.tick()
        return contact_alerts.collect(self.site, self.events, self.now)

    def state(self) -> dict:
        return json.loads((self.events / "state.json").read_text("utf-8"))
