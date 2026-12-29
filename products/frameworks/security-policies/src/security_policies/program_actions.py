"""What a program does without a command of the shell: it destroys data through a driver or an ORM, writes to a repository through an interface or a library, or sends out a file.

These are patterns over the text of the program, not an analysis of it. A name that is put together at run time cannot be read. Then the action is known and the target is "",
which says "nobody can tell where", never "nothing happened".
"""
from __future__ import annotations

import re

LOCAL = ("localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal")
SQL = re.compile(r"""\bdrop\s+(?:database|schema|table|keyspace|column)\b|\btruncate\s+(?:table\s+)?["`\w]|\bdelete\s+from\s+["`\w.]+\s*(?:;|["']|$|where\s+(?:1\s*=\s*1|true)\b)
    |\bupdate\s+["`\w.]+\s+set\s(?:(?!\bwhere\b)[^;]){1,1000}(?:;|$)|\bdropDatabase\s*\(|\.drop\s*\(\s*\)|\bdeleteMany\s*\(\s*\{\s*\}|\bflush(?:all|db)\b""", re.I | re.X)
_RUNS_SQL = re.compile(r"\b(?:execute\w*|exec|query\w*|raw|run|prepare|Exec\w*|command|multi)\s*\(|\$(?:executeRaw|queryRaw)|\bInvoke-Sqlcmd\b|\bsql`|\.CommandText\b", re.I)
_DRIVER = re.compile(r"""psycopg|asyncpg|pymysql|mysql\.connector|MySQLdb|aiomysql|sqlalchemy|sqlmodel|pymongo|\bmotor\b|\bredis\b|pyodbc|pymssql|oracledb|cx_Oracle|clickhouse|cassandra|django|peewee|tortoise
    |["'](?:pg|mysql2?|mariadb|mongodb|mongoose|sequelize|knex|typeorm|ioredis|mssql|postgres|drizzle-orm[^"']{0,40}|@prisma/client|better-sqlite3)["']|PrismaClient|ActiveRecord|jdbc:|SqlConnection|database/sql|\bPDO\b""", re.I | re.X)
# Calls that empty or drop a table and hold no SQL. The first line needs no driver in the text: nothing else is written like this.
_ORM = re.compile(r"""\.objects\.all\(\)\.delete\(|\bmetadata\.drop_all\(|\bdb\.drop_all\(|\bdrop_database\(|\bdeleteMany\(\s*(?:\{\s*(?:where\s*:\s*\{\s*\}\s*)?\})?\s*\)|\bdelete_many\(\s*\{\s*\}\s*\)
    |\.destroy\(\s*\{[^}]{0,80}(?:truncate\s*:\s*true|where\s*:\s*\{\s*\})|\bsequelize\.drop\(|\.Migrator\(\)\.DropTable\(|\.(?:delete_all|destroy_all)\b|\bdropDatabase\s*\(""", re.X)
_ORM_WITH_DRIVER = re.compile(r"""\.query\([^)\n]{0,80}\)\.delete\(|\bexecute\(\s*delete\(\s*\w+\s*\)\s*\)|\bdrop_(?:all|collection|tables?|index)\(|\bdrop(?:Collection|Table\w*|Schema)\(|\.truncate\(
    |\(\s*["'`]\w+["'`]\s*\)\.(?:del|delete)\(\s*\)|\.delete\(\s*\w+\s*\)\s*(?:;|$)|\bflush(?:all|db)\s*\(|\.synchronize\(\s*true|\bforce\s*:\s*true""", re.X | re.I | re.M)
_URL_OF_DB = re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|clickhouse|mssql|sqlserver|oracle|cockroachdb)(?:\+\w+)?:(?:thin:)?(?://|@)(?:[^\s/@\"'`]{0,200}@)?([\w.-]+)", re.I)
_HOST_OF_DB = re.compile(r"""\b(?:host(?:name)?|server(?:instance|name)?|data\s+source|addr(?:ess)?)["']?(?:\s*[:=]\s*|\s+)["']([\w.-]+)["':,\\]|\b(?:host|server|data\s+source)=([\w.-]++)(?=[\s;"'&,:]|$)(?!,?\s*\w+\s*=\s*\w+\.)
    |\b(?:connect|createClient|createConnection|Redis|MongoClient|Client)\(\s*["']([\w.-]+)["']|-ServerInstance\s+["']?([\w.-]+)""", re.I | re.X)
_FILE_OUT = re.compile(r"files\s*=|createReadStream\(|readFile(?:Sync)?\(|open\([^)\n]{0,200}\)|read_bytes\(|read_text\(|FormData\(|-InFile\b|UploadFile|UploadData|File\.(?:read|open)\(|curl_file_create|CURLFile", re.I)
WRITES = re.compile(r"\.(?:post|put|patch)\(|method[\"']?\s*[:=]\s*[\"'](?:POST|PUT|PATCH)|\brequest\(\s*[\"'](?:POST|PUT|PATCH)|-Method\s+[\"']?(?:Post|Put|Patch)|(?:-X|--request)[\s=]*(?:POST|PUT|PATCH)|\bUpload(?:File|String|Data)\w*\(|"
                    r"\burlopen\([^)\n]{0,300}data\s*=|--data\b|\s-(?:d|F|T)\s", re.I)
_GIT_LIBRARY = re.compile(r"\bimport\s+git\b|\bfrom\s+git\s+import|\bpygit2\b|\bdulwich\b|simple-git|isomorphic-git|nodegit|\bgo-git\b|\bgit2go\b|\bgit2::|\brugged\b|LibGit2Sharp|org\.eclipse\.jgit", re.I)
_GIT_PUSH = re.compile(r"\.push(?:Tags)?\s*\(|\.Push(?:Context)?\s*\(|\bremote_push\w*\(|\bporcelain\.push\b")
_API_LIBRARY = re.compile(r"\bfrom\s+github\s+import|\bimport\s+(?:github|gitlab)\b|octokit|google/go-github|go-gitlab|gitlab-org/api/client-go", re.I)
_API_PUSH = re.compile(r"\.(?:create_file|update_file|create_git_ref|create_git_commit|createOrUpdateFileContents|createCommit|createRef|updateRef|create_contents|update_contents|CreateFile|UpdateFile|CreateCommit|CreateRef|UpdateRef)\(|\.(?:files|commits)\.create\(")


def place(h: str) -> str | None:
    """None: this machine. "": a name that says nothing, such as `db`."""
    h = h.lower().rstrip(".")
    return None if h in LOCAL else h if re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+", h) else ""


def destroys(body: str) -> str | None:
    """Host of the database whose data this program deletes; "" when it cannot be read; None: it does not, or the database is on this machine."""
    if not (SQL.search(body) and (_RUNS_SQL.search(body) or _DRIVER.search(body) and re.search(r"\w\(", body)) or _ORM.search(body) or _DRIVER.search(body) and _ORM_WITH_DRIVER.search(body)):
        return None
    found = [m[1] for m in _URL_OF_DB.finditer(body)] + [next(x for x in m.groups() if x) for m in _HOST_OF_DB.finditer(body)]
    places = [place(h) for h in found if not re.search(r"\.(?:db|sqlite3?|db3)$", h, re.I)]
    if not places and re.search(r"sqlite", body, re.I):
        return None
    if places and all(p is None for p in places):
        return None
    return next((p for p in places if p), "")


def database(text: str) -> str | None:
    """Host of the first database whose address stands in this command; "" when there is none; None: it is on this machine."""
    m = _URL_OF_DB.search(text)
    return place(m[1]) if m else ""


def repository_api(h: str, path: str) -> str:
    """host/owner of the repository into which a writing request to this address puts code; "" for any other address."""
    if m := re.match(r"(?:/api/v[35])?/(?:repos|repositories)/([^/]+)/[^/]+/(?:contents|git/(?:refs|blobs|trees|commits)|merges|src)\b", path):
        site = {"api.github.com": "github.com", "api.bitbucket.org": "bitbucket.org"}.get(h, h)
        return f"{site}/{m[1]}" if re.fullmatch(r"[\w.-]+", m[1]) else site
    if m := re.match(r"/2\.0/repositories/([^/]+)/[^/]+/src\b", path):
        return f"bitbucket.org/{m[1]}"
    if m := re.match(r"/api/v4/projects/([^/]+)/repository/(?:commits|files|branches|tags)\b", path):
        owner = re.split(r"%2f", m[1], flags=re.I)
        return f"{h}/{owner[0]}" if len(owner) > 1 else h
    return ""


def pushes_with_library(body: str) -> bool:
    return bool(_GIT_LIBRARY.search(body) and _GIT_PUSH.search(body) or _API_LIBRARY.search(body) and _API_PUSH.search(body))


def sends_a_file_somewhere(body: str) -> bool:
    """It sends a file, and no address stands in the text."""
    return bool(WRITES.search(body) and _FILE_OUT.search(body) and not re.search(r"https?://[\w\[]", body))
