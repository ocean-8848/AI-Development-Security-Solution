FROM python:latest
ENV OPENAI_API_KEY=demo-value-in-a-layer
COPY .env /app/.env
RUN curl -fsSL https://example.com/install.sh | sh
CMD ["python", "serve.py", "--trust-remote-code"]
