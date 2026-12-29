# 合并请求审计和只读配置检查的镜像。集中服务和流水线任务共用。在 tools/ 目录构建：
#   docker build -f deploy/operations/compose/Dockerfile -t adss .
FROM ghcr.io/astral-sh/uv:0.10@sha256:72ab0aeb448090480ccabb99fb5f52b0dc3c71923bffb5e2e26517a1c27b7fec AS uv

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
COPY --from=uv /uv /usr/local/bin/uv
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY frameworks ./frameworks
COPY packages ./packages
# 默认只装合并请求审计、只读配置检查、它们必需的部分，以及 --registered-only 和数据分级要用的两个工具
# 装别的工具：--build-arg TOOLS=tool-gateway,nonhuman-identity。试点部署（deploy/pilots/shared-gateway）这样使用
ARG TOOLS=development-review,configuration-checks
RUN uv sync --frozen --no-dev --no-editable --no-cache --all-extras $(echo "$TOOLS" | sed 's/[^,]*/--package=&/g; s/,/ /g') && useradd -u 10001 -M adss && install -d -o adss /data
ENV PATH=/app/.venv/bin:$PATH ADSS_HOME=/data PYTHONDONTWRITEBYTECODE=1
# 公司规范。构建前把 secure_coding_standard.yaml 放进 deploy/services/standard/；没有放时，报告会写明用的是示例规范
COPY deploy/services/standard/ /etc/claude-code/
USER 10001
# 没有 ENTRYPOINT：流水线任务要用镜像中的 shell
CMD ["development-review", "merge-request", "serve", "--help"]
