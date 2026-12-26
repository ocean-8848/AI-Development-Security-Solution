# Only for tests/test_pilot_real.py: the same program as deploy/Dockerfile, without ghcr.io, apt and uv. The test puts the wheels here.
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
COPY wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index /tmp/wheels/*.whl
COPY adss /usr/local/lib/python3.13/site-packages/adss
RUN printf '#!/usr/local/bin/python\nfrom adss.cli import main\nraise SystemExit(main())\n' > /usr/local/bin/adss && chmod 755 /usr/local/bin/adss && useradd -u 10001 -M adss && install -d -o adss /data
ENV ADSS_HOME=/data PYTHONDONTWRITEBYTECODE=1
USER 10001
