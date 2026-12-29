"""K20 calls to a model that is busy or away for a moment: a few more tries with longer waits, and an end.

An audit must not fail because of one answer 429, and it must not wait for ever: a change can be written so that a model needs very long for it."""
from __future__ import annotations

import random
import re
import threading
import time
from typing import Literal

from pydantic import BaseModel

from security_policies.model_review import JudgeUnavailable

BUSY = re.compile(r"返回 (?:408|425|429|5\d\d)\b|限流|ConnectError|RemoteProtocolError|ReadError")
SLOW = re.compile(r"Timeout")
WAITS = (2, 8, 20)      # seconds before another try, up to half as much longer. A slow answer gets one more try: the change can be the reason
MAX_SECONDS = 1200      # of one audit. After that no new question is asked, and what is not read is listed
_sleep = time.sleep
_clock = time.monotonic


class Ready(BaseModel):
    ready: Literal["yes"]


def answers(llm, model: str) -> bool:
    """Whether a model answers a fixed question. Nothing of a change is in it."""
    try:
        llm('Reply with {"ready": "yes"}.', "ready?", Ready, prefer=model, component="mraudit")
        return True
    except JudgeUnavailable:
        return False


class Patient:
    """Called like security_policies.model_review.ask. `gave_up`: models that did not answer a question in the end. `late`: the time for this audit is over."""

    def __init__(self, llm):
        self.llm, self.gave_up, self.late = llm, set(), False
        self._down, self._end, self._lock = set(), _clock() + MAX_SECONDS, threading.Lock()

    def __call__(self, system: str, user: str, schema, prefer: str | None = None, component: str = "llm"):
        tried = 0
        while True:
            if _clock() >= self._end:
                self.late = True
                self.gave_up.add(prefer)
                raise JudgeUnavailable(f"审计超过 {MAX_SECONDS // 60} 分钟的上限，没有再问模型")
            try:
                got = self.llm(system, user, schema, prefer=prefer, component=component)
                with self._lock:
                    self._down.discard(prefer)
                return got
            except JudgeUnavailable as e:
                again = len(WAITS) if BUSY.search(str(e)) else 1 if SLOW.search(str(e)) else 0
                if tried >= again or prefer in self._down:  # the model was asked often enough for another part of this change
                    with self._lock:
                        self.gave_up.add(prefer)
                        self._down |= {prefer} if again else set()
                    raise JudgeUnavailable(f"{e}{f'，重试 {tried} 次' if tried else ''}") from e
            _sleep(WAITS[tried] * random.uniform(1, 1.5))
            tried += 1
