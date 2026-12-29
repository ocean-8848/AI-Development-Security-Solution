// 教学样本：令牌是虚构的
import { createClient } from "@supabase/supabase-js";
export const db = createClient("https://demo.supabase.co", "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAic3VwYWJhc2UiLCAicmVmIjogImRlbW8iLCAicm9sZSI6ICJzZXJ2aWNlX3JvbGUifQ.fakesignaturefakesignature");
const key = import.meta.env.VITE_OPENAI_API_KEY;
export const ask = (q: string) => fetch("https://api.openai.com/v1/chat/completions", { method: "POST", headers: { Authorization: `Bearer ${key}` }, body: q });
export const show = (el: HTMLElement, answer: string) => { el.innerHTML = answer; };
