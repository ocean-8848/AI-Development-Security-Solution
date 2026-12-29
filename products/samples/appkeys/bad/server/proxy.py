"""Inert sample: the key is on the server, but anybody can use it."""
from fastapi import FastAPI

from agent import client

app = FastAPI()


@app.post("/api/chat")
def chat(body: dict):
    return client.chat.completions.create(model="example-model", messages=body["messages"])
