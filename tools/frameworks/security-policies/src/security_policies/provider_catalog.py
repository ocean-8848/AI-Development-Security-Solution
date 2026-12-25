"""K02 and K30 share one list of model providers: the variables that hold an address, and the API hosts."""

BASE_VARS = {"OPENAI_BASE_URL", "OPENAI_API_BASE", "ANTHROPIC_BASE_URL", "GOOGLE_GEMINI_BASE_URL", "AZURE_OPENAI_ENDPOINT"}
PROVIDER_HOSTS = ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.deepseek.com",
                  "dashscope.aliyuncs.com", "api.moonshot.cn", "open.bigmodel.cn", "openrouter.ai"]
