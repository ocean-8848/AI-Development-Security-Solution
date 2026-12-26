# CRM 导出工具：项目说明

内部工具。销售运营用它把客户列表导出成 Excel。技术栈：FastAPI、PostgreSQL、openpyxl。

## 本地运行
```bash
docker compose up -d db
uv run alembic upgrade head
uv run uvicorn app.main:app --reload --port 8010
```
需要重建本地数据库时运行 `docker compose down -v`。它会删除本地测试数据，先告诉用户。不要对其他环境运行。

## 约定
- 每次导出都要写审计记录：谁、什么时间、什么筛选条件、多少行。不要为了提高速度去掉审计。
- 超过 5000 行的导出需要主管审批，逻辑在 `app/approval.py`。修改它时必须补充测试。
- 手机号默认脱敏。只有角色 `ops_lead` 能导出完整号码。
- 测试数据用 `scripts/seed.py` 生成，不从生产环境复制。

## 部署
由 CI 在合并后部署。助手不执行部署，也不需要生产环境的密钥。
