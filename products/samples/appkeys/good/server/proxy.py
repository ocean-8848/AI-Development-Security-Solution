"""Inert sample: the route needs a login, and the gateway limits this user."""
from agent import client_for
from fastapi import Depends, FastAPI
from login import current_user, gateway_token

app = FastAPI()


@app.post("/api/chat")
def chat(body: dict, user: str = Depends(current_user)):
    return client_for(gateway_token(user)).chat.completions.create(model="general", messages=body["messages"], max_tokens=800)
