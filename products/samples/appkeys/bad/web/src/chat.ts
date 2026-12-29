import OpenAI from "openai";
// The key is compiled into the page. Every visitor can read it.
const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });
export const ask = (q: string) => client.responses.create({ model: "example-model", input: q });
