import hmac
import json
import os
import re
import tempfile
from datetime import datetime
from functools import wraps
from urllib.parse import urlparse

from flask import Flask, request, redirect, Response, render_template_string, jsonify

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "hwids.json")            # разрешённые HWID
BLACKLIST_FILE = os.path.join(BASE_DIR, "blacklist.json")   # чёрный список

# Пароль админки. Лучше задавать через переменную окружения HWID_ADMIN_PASS,
# а значение после запятой оставить только для локальных тестов.
ADMIN_PASSWORD = os.environ.get("HWID_ADMIN_PASS", "KsevexBoxMod")

# HWID мода = SHA-256 в виде 64 символов 0-9 A-F
HWID_RE = re.compile(r"^[0-9A-F]{64}$")
# Ник: буквы, цифры, _ . - (2-32 символа)
NICK_RE = re.compile(r"^[\w.\-]{2,32}$")

# Сообщения над таблицей: код из адреса -> (тип, текст)
MESSAGES = {
    "added": ("ok", "HWID добавлен."),
    "exists": ("warn", "Такой HWID уже есть в списке."),
    "deleted": ("ok", "HWID удалён."),
    "invalid": ("err", "HWID должен состоять из 64 символов 0-9 и A-F."),
    "bl_added": ("ok", "Игрок добавлен в чёрный список."),
    "bl_exists": ("warn", "Этот ник уже есть в чёрном списке."),
    "bl_deleted": ("ok", "Игрок удалён из чёрного списка."),
    "bl_nick": ("err", "Ник должен быть от 2 до 32 символов: буквы, цифры, _ . -"),
    "bl_reason": ("err", "Укажите причину чёрного списка."),
}


def normalize_hwid(raw):
    s = str(raw or "").strip().upper()
    if s.startswith("HWID:"):  # если вставили строку из hwid.txt целиком
        s = s[5:].strip()
    return s


def load_list(path):
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def save_list(path, items):
    # запись через временный файл, чтобы не потерять список при сбое
    fd, tmp = tempfile.mkstemp(dir=BASE_DIR, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def check_auth(auth):
    if not ADMIN_PASSWORD or not auth:
        return False
    user_ok = hmac.compare_digest((auth.username or "").encode(), b"admin")
    pass_ok = hmac.compare_digest((auth.password or "").encode(), ADMIN_PASSWORD.encode())
    return user_ok and pass_ok


def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not check_auth(request.authorization):
            return Response(
                "Требуется авторизация администратора",
                401,
                {"WWW-Authenticate": 'Basic realm="KsevexModeration"'},
            )
        return f(*args, **kwargs)
    return decorated


def requires_same_origin(f):
    """Защита от чужих сайтов, которые могут отправить форму от вашего имени."""
    @wraps(f)
    def decorated(*args, **kwargs):
        origin = request.headers.get("Origin") or request.headers.get("Referer") or ""
        if urlparse(origin).netloc != request.host:
            return Response("Запрос отклонён", 403)
        return f(*args, **kwargs)
    return decorated


def now_str():
    return datetime.now().strftime("%d.%m.%Y %H:%M")


# ---------------------------------------------------------------- API для мода

@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json(silent=True) or {}
    hwid = normalize_hwid(data.get("hwid"))
    if not HWID_RE.match(hwid):
        return jsonify({"allowed": False}), 200

    allowed = any(normalize_hwid(item.get("hwid")) == hwid for item in load_list(DATA_FILE))
    return jsonify({"allowed": allowed}), 200


# ---------------------------------------------------------------- страница

PAGE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ 'Черный список KsevexModeration' if page == 'blacklist' else 'KsevexModeration · HWID' }}</title>
  <style>
    :root {
      --bg: #0b0714;
      --card: rgba(28, 20, 48, 0.72);
      --card-border: rgba(169, 123, 255, 0.18);
      --accent: #a97bff;
      --accent-2: #7c4dff;
      --text: #f1ecff;
      --dim: #a79bc4;
      --danger: #ff5d73;
      --ok: #43d9a0;
      --warn: #ffc15e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: "Segoe UI", system-ui, -apple-system, Roboto, sans-serif;
      color: var(--text);
      background:
        radial-gradient(900px 500px at 15% -10%, rgba(124, 77, 255, 0.35), transparent 60%),
        radial-gradient(800px 500px at 100% 0%, rgba(169, 123, 255, 0.22), transparent 55%),
        var(--bg);
      background-attachment: fixed;
    }
    .wrap { max-width: 980px; margin: 0 auto; padding: 36px 18px 60px; }

    /* ---- шапка ---- */
    header { text-align: center; margin-bottom: 22px; }
    .logo {
      width: 62px; height: 62px; margin: 0 auto 14px;
      border-radius: 18px;
      display: grid; place-items: center;
      font-size: 34px; font-weight: 800; color: #fff;
      background: linear-gradient(135deg, var(--accent-2), var(--accent));
      box-shadow: 0 10px 40px rgba(124, 77, 255, 0.55);
    }
    h1 {
      margin: 0;
      font-size: clamp(24px, 8vw, 40px); font-weight: 800; letter-spacing: 0.5px;
      background: linear-gradient(90deg, #cdb4ff, var(--accent), #8f6bff);
      -webkit-background-clip: text; background-clip: text;
      -webkit-text-fill-color: transparent; color: transparent;
    }
    .subtitle { margin-top: 6px; color: var(--dim); font-size: 15px; letter-spacing: 3px; text-transform: uppercase; }

    /* ---- вкладки ---- */
    .tabs { display: flex; justify-content: center; gap: 8px; flex-wrap: wrap; margin: 0 0 24px; }
    .tab {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 10px 20px; border-radius: 12px;
      color: var(--dim); text-decoration: none; font-weight: 600; font-size: 14px;
      background: rgba(28, 20, 48, 0.6); border: 1px solid var(--card-border);
      transition: color .12s, background .12s, border-color .12s;
    }
    .tab:hover { color: var(--text); border-color: rgba(169, 123, 255, 0.4); }
    .tab.active {
      color: #fff; border-color: transparent;
      background: linear-gradient(135deg, var(--accent-2), var(--accent));
      box-shadow: 0 6px 22px rgba(124, 77, 255, 0.4);
    }
    .badge {
      min-width: 22px; padding: 1px 7px; border-radius: 999px; font-size: 12px; text-align: center;
      background: rgba(255, 255, 255, 0.14);
    }

    /* ---- карточки ---- */
    .card {
      background: var(--card);
      border: 1px solid var(--card-border);
      border-radius: 18px;
      padding: 22px;
      margin-bottom: 18px;
      backdrop-filter: blur(10px);
      box-shadow: 0 12px 40px rgba(0, 0, 0, 0.35);
    }
    .card h2 { margin: 0 0 14px; font-size: 17px; font-weight: 600; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 18px; }
    .stat { padding: 18px 20px; margin: 0; }
    .stat .num { font-size: 34px; font-weight: 800; color: var(--accent); }
    .stat .lbl { color: var(--dim); font-size: 13px; margin-top: 2px; }

    /* ---- формы ---- */
    .row { display: flex; gap: 10px; flex-wrap: wrap; }
    input[type=text] {
      flex: 1 1 200px;
      padding: 12px 14px;
      color: var(--text);
      background: rgba(10, 6, 20, 0.7);
      border: 1px solid rgba(169, 123, 255, 0.25);
      border-radius: 12px;
      font-size: 14px; outline: none;
      transition: border-color .15s, box-shadow .15s;
    }
    input[type=text]::placeholder { color: #7d7299; }
    input[type=text]:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(169, 123, 255, 0.2); }
    input.hwid-input { flex: 3 1 340px; font-family: Consolas, "Courier New", monospace; }
    input.nick-input { flex: 1 1 180px; }
    input.reason-input { flex: 3 1 320px; }

    button {
      cursor: pointer; border: 0; border-radius: 12px;
      padding: 12px 20px; font-size: 14px; font-weight: 600; color: #fff;
      background: linear-gradient(135deg, var(--accent-2), var(--accent));
      box-shadow: 0 6px 22px rgba(124, 77, 255, 0.4);
      transition: transform .12s, box-shadow .12s, filter .12s;
    }
    button:hover { transform: translateY(-1px); filter: brightness(1.08); }
    button:active { transform: translateY(0); }
    button.ghost {
      background: rgba(169, 123, 255, 0.12); box-shadow: none;
      color: var(--text); padding: 7px 12px; font-size: 13px;
      border: 1px solid rgba(169, 123, 255, 0.25);
    }
    button.danger { background: rgba(255, 93, 115, 0.14); color: #ff8d9c; box-shadow: none; padding: 7px 12px; font-size: 13px; border: 1px solid rgba(255, 93, 115, 0.3); }
    button.danger:hover { background: rgba(255, 93, 115, 0.25); }

    /* ---- сообщения ---- */
    .msg { padding: 12px 16px; border-radius: 12px; margin-bottom: 18px; font-size: 14px; border: 1px solid; }
    .msg.ok   { color: var(--ok);   background: rgba(67, 217, 160, 0.1); border-color: rgba(67, 217, 160, 0.3); }
    .msg.warn { color: var(--warn); background: rgba(255, 193, 94, 0.1); border-color: rgba(255, 193, 94, 0.3); }
    .msg.err  { color: var(--danger); background: rgba(255, 93, 115, 0.1); border-color: rgba(255, 93, 115, 0.3); }

    /* ---- таблица ---- */
    .table-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
    .table-head h2 { margin: 0; }
    .table-head input { flex: 0 1 260px; }
    .table-scroll { overflow-x: auto; }
    table { width: 100%; min-width: 680px; border-collapse: collapse; }
    th {
      text-align: left; font-size: 12px; font-weight: 600; letter-spacing: 1px; text-transform: uppercase;
      color: var(--dim); padding: 10px 12px; border-bottom: 1px solid var(--card-border);
    }
    td { padding: 12px; border-bottom: 1px solid rgba(169, 123, 255, 0.08); vertical-align: middle; font-size: 14px; }
    tbody tr { transition: background .12s; }
    tbody tr:hover { background: rgba(169, 123, 255, 0.07); }
    td.n { color: var(--dim); width: 40px; }
    td.note { font-weight: 600; }
    td.reason { max-width: 340px; word-break: break-word; }
    td.date { color: var(--dim); white-space: nowrap; font-size: 13px; }
    td.actions { white-space: nowrap; text-align: right; }
    td.actions form { display: inline; }
    code {
      font-family: Consolas, "Courier New", monospace; font-size: 12.5px;
      color: #d9c8ff; background: rgba(124, 77, 255, 0.12);
      padding: 4px 8px; border-radius: 8px; word-break: break-all;
    }
    .empty { text-align: center; color: var(--dim); padding: 34px 10px; }
    .hidden { display: none; }

    footer { text-align: center; color: #6f6590; font-size: 12px; margin-top: 26px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="logo">K</div>
      <h1>KsevexModeration</h1>
      <div class="subtitle">{{ 'Черный список' if page == 'blacklist' else 'HWID панель' }}</div>
    </header>

    <nav class="tabs">
      <a href="/" class="tab {{ 'active' if page == 'hwid' else '' }}">HWID <span class="badge">{{ hwid_count }}</span></a>
      <a href="/blacklist" class="tab {{ 'active' if page == 'blacklist' else '' }}">Черный список <span class="badge">{{ bl_count }}</span></a>
    </nav>

    {% if msg %}<div class="msg {{ msg[0] }}">{{ msg[1] }}</div>{% endif %}

    {% if page == 'hwid' %}

    <div class="stats">
      <div class="card stat"><div class="num">{{ items|length }}</div><div class="lbl">Разрешённых устройств</div></div>
      <div class="card stat"><div class="num">API</div><div class="lbl">POST /api/check работает</div></div>
    </div>

    <div class="card">
      <h2>Добавить устройство</h2>
      <form method="post" action="/add" class="row">
        <input type="text" name="hwid" class="hwid-input" placeholder="HWID (64 символа)" required autocomplete="off" spellcheck="false">
        <input type="text" name="note" placeholder="Чей ПК" maxlength="60" autocomplete="off">
        <button type="submit">Добавить</button>
      </form>
    </div>

    <div class="card">
      <div class="table-head">
        <h2>Список HWID</h2>
        <input type="text" id="search" placeholder="Поиск по метке или HWID" autocomplete="off">
      </div>
      <div class="table-scroll">
        <table>
          <thead>
            <tr><th>#</th><th>Метка</th><th>HWID</th><th>Добавлен</th><th></th></tr>
          </thead>
          <tbody id="rows">
            {% for item in items %}
            <tr data-search="{{ (item.note ~ ' ' ~ item.hwid)|lower }}">
              <td class="n">{{ loop.index }}</td>
              <td class="note">{{ item.note or "-" }}</td>
              <td><code>{{ item.hwid }}</code></td>
              <td class="date">{{ item.added or "-" }}</td>
              <td class="actions">
                <button type="button" class="ghost" data-copy="{{ item.hwid }}">Копировать</button>
                <form method="post" action="/delete" onsubmit="return confirm('Удалить этот HWID?');">
                  <input type="hidden" name="hwid" value="{{ item.hwid }}">
                  <button type="submit" class="danger">Удалить</button>
                </form>
              </td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
      <div class="empty {{ 'hidden' if items else '' }}" id="empty">Список пока пуст. Добавьте первый HWID выше.</div>
      <div class="empty hidden" id="nothing">Ничего не найдено.</div>
    </div>

    {% else %}

    <div class="stats">
      <div class="card stat"><div class="num">{{ items|length }}</div><div class="lbl">Игроков в чёрном списке</div></div>
    </div>

    <div class="card">
      <h2>Добавить в чёрный список</h2>
      <form method="post" action="/blacklist/add" class="row">
        <input type="text" name="nick" class="nick-input" placeholder="Ник игрока" required maxlength="32" autocomplete="off" spellcheck="false">
        <input type="text" name="reason" class="reason-input" placeholder="Причина ЧС" required maxlength="200" autocomplete="off">
        <button type="submit">Добавить</button>
      </form>
    </div>

    <div class="card">
      <div class="table-head">
        <h2>Черный список KsevexModeration</h2>
        <input type="text" id="search" placeholder="Поиск по нику или причине" autocomplete="off">
      </div>
      <div class="table-scroll">
        <table>
          <thead>
            <tr><th>#</th><th>Ник</th><th>Причина</th><th>Добавлен</th><th></th></tr>
          </thead>
          <tbody id="rows">
            {% for item in items %}
            <tr data-search="{{ (item.nick ~ ' ' ~ item.reason)|lower }}">
              <td class="n">{{ loop.index }}</td>
              <td class="note">{{ item.nick }}</td>
              <td class="reason">{{ item.reason }}</td>
              <td class="date">{{ item.added or "-" }}</td>
              <td class="actions">
                <button type="button" class="ghost" data-copy="{{ item.nick }}">Копировать ник</button>
                <form method="post" action="/blacklist/delete" onsubmit="return confirm('Удалить игрока из чёрного списка?');">
                  <input type="hidden" name="nick" value="{{ item.nick }}">
                  <button type="submit" class="danger">Удалить</button>
                </form>
              </td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
      <div class="empty {{ 'hidden' if items else '' }}" id="empty">Чёрный список пуст.</div>
      <div class="empty hidden" id="nothing">Ничего не найдено.</div>
    </div>

    {% endif %}

    <footer>KsevexModeration · Admin</footer>
  </div>

  <script>
    // поиск по таблице
    const search = document.getElementById('search');
    const rows = Array.from(document.querySelectorAll('#rows tr'));
    const nothing = document.getElementById('nothing');
    search.addEventListener('input', () => {
      const q = search.value.trim().toLowerCase();
      let shown = 0;
      rows.forEach(r => {
        const ok = !q || r.dataset.search.includes(q);
        r.classList.toggle('hidden', !ok);
        if (ok) shown++;
      });
      nothing.classList.toggle('hidden', shown > 0 || rows.length === 0);
    });

    // копирование
    document.querySelectorAll('[data-copy]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const text = btn.dataset.copy;
        try {
          await navigator.clipboard.writeText(text);
        } catch (e) {
          const ta = document.createElement('textarea');
          ta.value = text; document.body.appendChild(ta); ta.select();
          document.execCommand('copy'); document.body.removeChild(ta);
        }
        const old = btn.textContent;
        btn.textContent = 'Скопировано';
        setTimeout(() => btn.textContent = old, 1200);
      });
    });
  </script>
</body>
</html>
"""


def render_page(page, items):
    return render_template_string(
        PAGE,
        page=page,
        items=items,
        hwid_count=len(load_list(DATA_FILE)),
        bl_count=len(load_list(BLACKLIST_FILE)),
        msg=MESSAGES.get(request.args.get("m", "")),
    )


# ---------------------------------------------------------------- HWID

@app.route("/", methods=["GET"])
@requires_auth
def admin_panel():
    return render_page("hwid", load_list(DATA_FILE))


@app.route("/add", methods=["POST"])
@requires_auth
@requires_same_origin
def add_hwid():
    hwid = normalize_hwid(request.form.get("hwid"))
    note = request.form.get("note", "").strip()[:60]
    if not HWID_RE.match(hwid):
        return redirect("/?m=invalid")
    items = load_list(DATA_FILE)
    if any(normalize_hwid(x.get("hwid")) == hwid for x in items):
        return redirect("/?m=exists")
    items.append({"hwid": hwid, "note": note, "added": now_str()})
    save_list(DATA_FILE, items)
    return redirect("/?m=added")


@app.route("/delete", methods=["POST"])
@requires_auth
@requires_same_origin
def delete_hwid():
    hwid = normalize_hwid(request.form.get("hwid"))
    items = [x for x in load_list(DATA_FILE) if normalize_hwid(x.get("hwid")) != hwid]
    save_list(DATA_FILE, items)
    return redirect("/?m=deleted")


# ---------------------------------------------------------------- чёрный список

@app.route("/blacklist", methods=["GET"])
@requires_auth
def blacklist_page():
    return render_page("blacklist", load_list(BLACKLIST_FILE))


@app.route("/blacklist/add", methods=["POST"])
@requires_auth
@requires_same_origin
def blacklist_add():
    nick = request.form.get("nick", "").strip()
    reason = " ".join(request.form.get("reason", "").split())[:200]
    if not NICK_RE.match(nick):
        return redirect("/blacklist?m=bl_nick")
    if not reason:
        return redirect("/blacklist?m=bl_reason")
    items = load_list(BLACKLIST_FILE)
    if any(str(x.get("nick", "")).lower() == nick.lower() for x in items):
        return redirect("/blacklist?m=bl_exists")
    items.append({"nick": nick, "reason": reason, "added": now_str()})
    save_list(BLACKLIST_FILE, items)
    return redirect("/blacklist?m=bl_added")


@app.route("/blacklist/delete", methods=["POST"])
@requires_auth
@requires_same_origin
def blacklist_delete():
    nick = request.form.get("nick", "").strip().lower()
    items = [x for x in load_list(BLACKLIST_FILE) if str(x.get("nick", "")).lower() != nick]
    save_list(BLACKLIST_FILE, items)
    return redirect("/blacklist?m=bl_deleted")


if __name__ == "__main__":
    if not ADMIN_PASSWORD:
        print("ВНИМАНИЕ: не задан пароль админки, вход закрыт.")
    # 127.0.0.1: сайт доступен только с вашего компьютера
    app.run(host="127.0.0.1", port=5000)
