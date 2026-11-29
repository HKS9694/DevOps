from app.llm import LLMResult


def good(category="software", confidence=0.9, summary="User reports a software problem.",
         reply="Thanks, IT will take a look.", **extra):
    return {"category": category, "confidence": confidence, "summary": summary,
            "suggested_reply": reply, **extra}


class FakeLLM:
    """Scripted LLM. Items are dicts (returned as the model's JSON) or exceptions (raised).
    The last item repeats. Records every prompt it receives."""
    model = "fake-model"

    def __init__(self, *script, tokens=(100, 20)):
        self.script = list(script) or [good()]
        self.tokens = tokens
        self.calls: list[dict] = []

    def complete_json(self, system, user, schema, max_tokens=1024):
        self.calls.append({"system": system, "user": user, "schema": schema,
                           "max_tokens": max_tokens})
        item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(item, Exception):
            raise item
        return LLMResult(item, self.tokens[0], self.tokens[1], self.model)

    @property
    def prompts(self) -> str:
        return "\n".join(c["system"] + "\n" + c["user"] for c in self.calls)


def qa_good(correctness="correct", tone=5, rationale="The note addresses the request."):
    return {"correctness": correctness, "tone_score": tone, "rationale": rationale}
