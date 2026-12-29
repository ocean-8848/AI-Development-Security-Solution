# Only for test_pilot_deployment.py: the wheels of the same programs as in deploy/operations/compose/Dockerfile, without ghcr.io, apt and uv. The test puts the wheels here.
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
COPY wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index --find-links /tmp/wheels ai-asset-registry credential-management[registry] credential-proxy[identity,vault] \
    nonhuman-identity[company-login,offboarding] reviewer-directory[offboarding] tool-gateway[identity] && useradd -u 10001 -M adss && install -d -o adss /data
ENV ADSS_HOME=/data PYTHONDONTWRITEBYTECODE=1
USER 10001
