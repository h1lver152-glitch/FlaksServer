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
DATA_FILE = os.path.join(BASE_DIR, "hwids.json")
BLACKLIST_FILE = os.path.join(BASE_DIR, "blacklist.json")

# Пароль админки. Лучше задавать через переменную окружения HWID_ADMIN_PASS,
# а значение после запятой оставить только для локальных тестов.
ADMIN_PASSWORD = os.environ.get("HWID_ADMIN_PASS", "KsevexBoxMod")

# HWID мода = SHA-256 в виде 64 символов 0-9 A-F
HWID_RE = re.compile(r"^[0-9A-F]{64}$")

# Сообщения над таблицей: код из адреса -> (тип, текст)
MESSAGES = {
    "added": ("ok", "HWID добавлен."),
    "exists": ("warn", "Такой HWID уже есть в списке."),
    "deleted": ("ok", "HWID удалён."),
    "invalid": ("err", "HWID должен состоять из 64 символов 0-9 и A-F."),
    "bl_added": ("ok", "Запись добавлена в Чёрный список KsevexModeration."),
    "bl_exists": ("warn", "Этот человек или HWID уже есть в чёрном списке."),
    "bl_deleted": ("ok", "Запись удалена из чёрного списка."),
    "bl_invalid_hwid": ("err", "Если указываете HWID для ЧС, он должен состоять из 64 символов 0-9 и A-F."),
    "bl_missing": ("err", "Укажите имя/ник человека или HWID для чёрного списка."),
}


def normalize_hwid(raw):
    s = str(raw or "").strip().upper()
    if s.startswith("HWID:"):  # если вставили строку из hwid.txt целиком
        s = s[5:].strip()
    return s


def load_json_list(filepath):
    if not os.path.exists(filepath):
        return []
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def save_json_list(filepath, items):
    # запись через временный файл, чтобы не потерять список при сбое
    fd, tmp = tempfile.mkstemp(dir=BASE_DIR, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)
    os.replace(tmp, filepath)


def load_data():
    return load_json_list(DATA_FILE)


def save_data(items):
    save_json_list(DATA_FILE, items)


def load_blacklist():
    return load_json_list(BLACKLIST_FILE)


def save_blacklist(items):
    save_json_list(BLACKLIST_FILE, items)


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


@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json(silent=True) or {}
    hwid = normalize_hwid(data.get("hwid"))
    if not HWID_RE.match(hwid):
        return jsonify({"allowed": False, "blacklisted": False}), 200

    blacklisted_entry = next(
        (item for item in load_blacklist() if normalize_hwid(item.get("hwid")) == hwid),
        None,
    )
    if blacklisted_entry:
        return jsonify({
            "allowed": False,
            "blacklisted": True,
            "reason": blacklisted_entry.get("reason") or "",
        }), 200

    allowed = any(normalize_hwid(item.get("hwid")) == hwid for item in load_data())
    return jsonify({"allowed": allowed, "blacklisted": False}), 200


@app.route("/api/blacklist/check", methods=["POST"])
def api_blacklist_check():
    data = request.get_json(silent=True) or {}
    hwid = normalize_hwid(data.get("hwid"))
    target = str(data.get("person") or data.get("user") or "").strip().lower()

    for item in load_blacklist():
        item_hwid = normalize_hwid(item.get("hwid"))
        item_person = str(item.get("person") or "").strip().lower()
        if (hwid and item_hwid == hwid) or (target and item_person == target):
            return jsonify({
                "blacklisted": True,
                "person": item.get("person") or "",
                "hwid": item_hwid,
                "reason": item.get("reason") or "",
            }), 200

    return jsonify({"blacklisted": False}), 200


PAGE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>KsevexModeration · Панель</title>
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
    .wrap { max-width: 1040px; margin: 0 auto; padding: 36px 18px 60px; }

    /* ---- шапка ---- */
    header { text-align: center; margin-bottom: 24px; }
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
    .tabs {
      display: flex;
      gap: 10px;
      justify-content: center;
      flex-wrap: wrap;
      margin-bottom: 22px;
    }
    .tab-btn {
      background: var(--card);
      color: var(--dim);
      border: 1px solid var(--card-border);
      box-shadow: none;
      padding: 11px 20px;
      border-radius: 14px;
      font-size: 14px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }
    .tab-btn:hover { color: var(--text); border-color: rgba(169, 123, 255, 0.42); }
    .tab-btn.active {
      color: #fff;
      background: linear-gradient(135deg, var(--accent-2), var(--accent));
      border-color: transparent;
      box-shadow: 0 8px 24px rgba(124, 77, 255, 0.45);
    }
    .tab-badge {
      background: rgba(10, 6, 20, 0.45);
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 12px;
    }
    .tab-panel.hidden { display: none; }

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
    .stat .num.danger-num { color: var(--danger); }
    .stat .lbl { color: var(--dim); font-size: 13px; margin-top: 2px; }

    /* ---- формы ---- */
    .row { display: flex; gap: 10px; flex-wrap: wrap; }
    input[type=text] {
      flex: 1 1 190px;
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
    input.hwid-input { flex: 3 1 320px; font-family: Consolas, "Courier New", monospace; }
    input.reason-input { flex: 2 1 240px; }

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
    button.danger {
      background: rgba(255, 93, 115, 0.14); color: #ff8d9c; box-shadow: none;
      padding: 7px 12px; font-size: 13px; border: 1px solid rgba(255, 93, 115, 0.3);
    }
    button.danger:hover { background: rgba(255, 93, 115, 0.25); }
    button.ban-btn {
      background: linear-gradient(135deg, #d63653, var(--danger));
      box-shadow: 0 6px 22px rgba(255, 93, 115, 0.32);
    }

    /* ---- сообщения ---- */
    .msg { padding: 12px 16px; border-radius: 12px; margin-bottom: 18px; font-size: 14px; border: 1px solid; }
    .msg.ok   { color: var(--ok);   background: rgba(67, 217, 160, 0.1); border-color: rgba(67, 217, 160, 0.3); }
    .msg.warn { color: var(--warn); background: rgba(255, 193, 94, 0.1); border-color: rgba(255, 193, 94, 0.3); }
    .msg.err  { color: var(--danger); background: rgba(255, 93, 115, 0.1); border-color: rgba(255, 93, 115, 0.3); }

    /* ---- таблица ---- */
    .table-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
    .table-head h2 { margin: 0; }
    .table-head input { flex: 0 1 280px; }
    .table-scroll { overflow-x: auto; }
    table { width: 100%; min-width: 720px; border-collapse: collapse; }
    th {
      text-align: left; font-size: 12px; font-weight: 600; letter-spacing: 1px; text-transform: uppercase;
      color: var(--dim); padding: 10px 12px; border-bottom: 1px solid var(--card-border);
    }
    td { padding: 12px; border-bottom: 1px solid rgba(169, 123, 255, 0.08); vertical-align: middle; font-size: 14px; }
    tbody tr { transition: background .12s; }
    tbody tr:hover { background: rgba(169, 123, 255, 0.07); }
    td.n { color: var(--dim); width: 40px; }
    td.note { font-weight: 600; }
    td.reason { color: #ffb3be; max-width: 260px; }
    td.date { color: var(--dim); white-space: nowrap; font-size: 13px; }
    td.actions { white-space: nowrap; text-align: right; }
    td.actions form { display: inline; }
    code {
      font-family: Consolas, "Courier New", monospace; font-size: 12.5px;
      color: #d9c8ff; background: rgba(124, 77, 255, 0.12);
      padding: 4px 8px; border-radius: 8px; word-break: break-all;
    }
    .reason-badge {
      display: inline-block;
      background: rgba(255, 93, 115, 0.13);
      border: 1px solid rgba(255, 93, 115, 0.28);
      color: #ff9aa8;
      padding: 4px 10px;
      border-radius: 8px;
      font-size: 13px;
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
      <div class="subtitle">Панель модерации и HWID</div>
    </header>

    <div class="tabs" role="tablist">
      <button type="button" class="tab-btn {{ 'active' if active_tab != 'blacklist' else '' }}" data-tab="hwid">
        HWID доступ <span class="tab-badge">{{ items|length }}</span>
      </button>
      <button type="button" class="tab-btn {{ 'active' if active_tab == 'blacklist' else '' }}" data-tab="blacklist">
        Чёрный список KsevexModeration <span class="tab-badge">{{ blacklist|length }}</span>
      </button>
    </div>

    {% if msg %}<div class="msg {{ msg[0] }}">{{ msg[1] }}</div>{% endif %}

    <!-- ВКЛАДКА 1: HWID -->
    <section id="panel-hwid" class="tab-panel {{ 'hidden' if active_tab == 'blacklist' else '' }}">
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
          <input type="text" id="search-hwid" placeholder="Поиск по метке или HWID" autocomplete="off">
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>#</th><th>Метка</th><th>HWID</th><th>Добавлен</th><th></th></tr>
            </thead>
            <tbody id="rows-hwid">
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
        <div class="empty {{ 'hidden' if items else '' }}" id="empty-hwid">Список пока пуст. Добавьте первый HWID выше.</div>
        <div class="empty hidden" id="nothing-hwid">Ничего не найдено.</div>
      </div>
    </section>

    <!-- ВКЛАДКА 2: ЧЁРНЫЙ СПИСОК KSEVEXMODERATION -->
    <section id="panel-blacklist" class="tab-panel {{ 'hidden' if active_tab != 'blacklist' else '' }}">
      <div class="stats">
        <div class="card stat"><div class="num danger-num">{{ blacklist|length }}</div><div class="lbl">Записей в ЧС KsevexModeration</div></div>
        <div class="card stat"><div class="num">ЧС</div><div class="lbl">Чёрный список KsevexModeration</div></div>
      </div>

      <div class="card">
        <h2>Добавить человека в Чёрный список KsevexModeration</h2>
        <form method="post" action="/blacklist/add" class="row">
          <input type="text" name="person" placeholder="Ник / Имя человека" maxlength="80" autocomplete="off">
          <input type="text" name="hwid" class="hwid-input" placeholder="HWID (64 символа, необязательно)" autocomplete="off" spellcheck="false">
          <input type="text" name="reason" class="reason-input" placeholder="Причина ЧС" maxlength="160" required autocomplete="off">
          <button type="submit" class="ban-btn">В чёрный список</button>
        </form>
      </div>

      <div class="card">
        <div class="table-head">
          <h2>Чёрный список KsevexModeration</h2>
          <input type="text" id="search-bl" placeholder="Поиск по человеку, HWID или причине" autocomplete="off">
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr><th>#</th><th>Человек</th><th>HWID</th><th>Причина ЧС</th><th>Дата</th><th></th></tr>
            </thead>
            <tbody id="rows-bl">
              {% for entry in blacklist %}
              <tr data-search="{{ (entry.person ~ ' ' ~ entry.hwid ~ ' ' ~ entry.reason)|lower }}">
                <td class="n">{{ loop.index }}</td>
                <td class="note">{{ entry.person or "-" }}</td>
                <td>
                  {% if entry.hwid %}
                    <code>{{ entry.hwid }}</code>
                  {% else %}
                    -
                  {% endif %}
                </td>
                <td class="reason"><span class="reason-badge">{{ entry.reason or "-" }}</span></td>
                <td class="date">{{ entry.added or "-" }}</td>
                <td class="actions">
                  {% if entry.hwid %}
                    <button type="button" class="ghost" data-copy="{{ entry.hwid }}">Копировать</button>
                  {% endif %}
                  <form method="post" action="/blacklist/delete" onsubmit="return confirm('Удалить запись из чёрного списка?');">
                    <input type="hidden" name="id" value="{{ entry.id }}">
                    <button type="submit" class="danger">Удалить</button>
                  </form>
                </td>
              </tr>
              {% endfor %}
            </tbody>
          </table>
        </div>
        <div class="empty {{ 'hidden' if blacklist else '' }}" id="empty-bl">Чёрный список KsevexModeration пуст.</div>
        <div class="empty hidden" id="nothing-bl">Ничего не найдено.</div>
      </div>
    </section>

    <footer>KsevexModeration · HWID & Blacklist Admin</footer>
  </div>

  <script>
    // переключение вкладок
    const tabBtns = Array.from(document.querySelectorAll('.tab-btn'));
    const panels = {
      hwid: document.getElementById('panel-hwid'),
      blacklist: document.getElementById('panel-blacklist'),
    };
    tabBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        const target = btn.dataset.tab;
        tabBtns.forEach(b => b.classList.toggle('active', b === btn));
        Object.entries(panels).forEach(([key, el]) => {
          el.classList.toggle('hidden', key !== target);
        });
        const url = new URL(window.location.href);
        url.searchParams.set('tab', target);
        history.replaceState(null, '', url);
      });
    });

    // поиск по таблице HWID
    const searchHwid = document.getElementById('search-hwid');
    const rowsHwid = Array.from(document.querySelectorAll('#rows-hwid tr'));
    const nothingHwid = document.getElementById('nothing-hwid');
    if (searchHwid) {
      searchHwid.addEventListener('input', () => {
        const q = searchHwid.value.trim().toLowerCase();
        let shown = 0;
        rowsHwid.forEach(r => {
          const ok = !q || r.dataset.search.includes(q);
          r.classList.toggle('hidden', !ok);
          if (ok) shown++;
        });
        nothingHwid.classList.toggle('hidden', shown > 0 || rowsHwid.length === 0);
      });
    }

    // поиск по таблице чёрного списка
    const searchBl = document.getElementById('search-bl');
    const rowsBl = Array.from(document.querySelectorAll('#rows-bl tr'));
    const nothingBl = document.getElementById('nothing-bl');
    if (searchBl) {
      searchBl.addEventListener('input', () => {
        const q = searchBl.value.trim().toLowerCase();
        let shown = 0;
        rowsBl.forEach(r => {
          const ok = !q || r.dataset.search.includes(q);
          r.classList.toggle('hidden', !ok);
          if (ok) shown++;
        });
        nothingBl.classList.toggle('hidden', shown > 0 || rowsBl.length === 0);
      });
    }

    // копирование HWID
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


@app.route("/", methods=["GET"])
@requires_auth
def admin_panel():
    msg_code = request.args.get("m", "")
    active_tab = request.args.get("tab")
    if active_tab not in ("hwid", "blacklist"):
        active_tab = "blacklist" if msg_code.startswith("bl_") else "hwid"

    return render_template_string(
        PAGE,
        items=load_data(),
        blacklist=load_blacklist(),
        msg=MESSAGES.get(msg_code),
        active_tab=active_tab,
    )


@app.route("/add", methods=["POST"])
@requires_auth
@requires_same_origin
def add_hwid():
    hwid = normalize_hwid(request.form.get("hwid"))
    note = request.form.get("note", "").strip()[:60]
    if not HWID_RE.match(hwid):
        return redirect("/?m=invalid&tab=hwid")
    items = load_data()
    if any(normalize_hwid(x.get("hwid")) == hwid for x in items):
        return redirect("/?m=exists&tab=hwid")
    items.append({"hwid": hwid, "note": note, "added": datetime.now().strftime("%d.%m.%Y %H:%M")})
    save_data(items)
    return redirect("/?m=added&tab=hwid")


@app.route("/delete", methods=["POST"])
@requires_auth
@requires_same_origin
def delete_hwid():
    hwid = normalize_hwid(request.form.get("hwid"))
    items = [x for x in load_data() if normalize_hwid(x.get("hwid")) != hwid]
    save_data(items)
    return redirect("/?m=deleted&tab=hwid")


@app.route("/blacklist/add", methods=["POST"])
@requires_auth
@requires_same_origin
def add_blacklist():
    person = request.form.get("person", "").strip()[:80]
    raw_hwid = str(request.form.get("hwid") or "").strip()
    hwid = normalize_hwid(raw_hwid) if raw_hwid else ""
    reason = request.form.get("reason", "").strip()[:160]

    if not person and not hwid:
        return redirect("/?m=bl_missing&tab=blacklist")
    if hwid and not HWID_RE.match(hwid):
        return redirect("/?m=bl_invalid_hwid&tab=blacklist")

    entries = load_blacklist()
    for x in entries:
        same_hwid = bool(hwid) and normalize_hwid(x.get("hwid")) == hwid
        same_person = bool(person) and str(x.get("person") or "").strip().lower() == person.lower()
        if same_hwid or same_person:
            return redirect("/?m=bl_exists&tab=blacklist")

    next_id = str(max([int(x.get("id", 0)) for x in entries if str(x.get("id", "")).isdigit()] + [0]) + 1)
    entries.append({
        "id": next_id,
        "person": person,
        "hwid": hwid,
        "reason": reason or "Не указана",
        "added": datetime.now().strftime("%d.%m.%Y %H:%M"),
    })
    save_blacklist(entries)
    return redirect("/?m=bl_added&tab=blacklist")


@app.route("/blacklist/delete", methods=["POST"])
@requires_auth
@requires_same_origin
def delete_blacklist():
    entry_id = str(request.form.get("id") or "").strip()
    entries = [x for x in load_blacklist() if str(x.get("id") or "") != entry_id]
    save_blacklist(entries)
    return redirect("/?m=bl_deleted&tab=blacklist")


if __name__ == "__main__":
    if not ADMIN_PASSWORD:
        print("ВНИМАНИЕ: не задан пароль админки, вход закрыт.")
    # 127.0.0.1: сайт доступен только с вашего компьютера
    app.run(host="127.0.0.1", port=5000)