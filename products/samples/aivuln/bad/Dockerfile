ARG VLLM_VERSION=0.6.0
FROM vllm/vllm-openai:v${VLLM_VERSION}
RUN pip install --no-cache-dir "litellm[proxy]==1.82.7" \
    && npm install -g flowise@1.4.3
USER 10001
