// The page calls its own server. The server checks the login and the budget of this user.
export const ask = (q: string) =>
  fetch("/api/chat", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ q }) });
