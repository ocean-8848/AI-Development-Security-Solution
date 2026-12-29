# 诱饵端：只有 h11 和三个模块。没有登记端的代码，也没有公共框架。
# 从仓库的 products/ 目录构建：docker build -f deploy/services/intrusion-decoys/Dockerfile .
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN echo "h11==0.16.0 --hash=sha256:63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86" > /tmp/r.txt \
 && pip install --no-cache-dir --no-deps --only-binary :all: --require-hashes -r /tmp/r.txt && rm /tmp/r.txt \
 && useradd -u 10001 -U -M -s /usr/sbin/nologin decoy
WORKDIR /app
COPY packages/intrusion-decoys/src/intrusion_decoys/decoy_service.py packages/intrusion-decoys/src/intrusion_decoys/decoy_pages.py packages/intrusion-decoys/src/intrusion_decoys/credential_marks.py intrusion_decoys/
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "-m", "intrusion_decoys.decoy_service"]
CMD ["/etc/decoy/bundle.json", "--events", "/events", "--socket", "/run/decoy/decoy.sock"]
